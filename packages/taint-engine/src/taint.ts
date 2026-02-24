import { parse } from "@typescript-eslint/typescript-estree"
import fs from "fs"
import crypto from "crypto"

import type { HttpMethod, Finding } from "@vulnguard/shared/types"
import type { RouteDefinition } from "@vulnguard/core/route-extractor"

import { getPayloadForRule } from "@vulnguard/core/payloads"
import { generateAIAnalysis } from "@vulnguard/core/ai"
import { getRules, Rule } from "@vulnguard/rule-engine/rules"

const DEBUG = process.env.DEBUG === "true"

function debugLog(message: string) {
  if (DEBUG) {
    console.log("[TAINT DEBUG]", message)
  }
}

// ------------------------------------------------------------
// MAIN ENTRY
// ------------------------------------------------------------

export function runTaintAnalysis(
  filePath: string,
  routes: RouteDefinition[] = []
): Finding[] {
  const findings: Finding[] = []

  const code = fs.readFileSync(filePath, "utf-8")

  const ast = parse(code, {
    loc: true,
    sourceType: "module"
  })

  const rules: Rule[] = getRules()
  const taintedVariables = new Set<string>()

  // ------------------------------------------------------------
  // USER INPUT DETECTION
  // ------------------------------------------------------------

  function isUserInput(node: any): boolean {
    if (!node) return false

    if (
      node.type === "MemberExpression" &&
      node.object?.type === "MemberExpression" &&
      node.object.object?.type === "Identifier" &&
      node.object.object.name === "req" &&
      node.object.property?.type === "Identifier" &&
      ["query", "body", "params"].includes(node.object.property.name)
    ) {
      return true
    }

    if (
      node.type === "MemberExpression" &&
      node.object?.type === "Identifier" &&
      node.object.name === "req"
    ) {
      return true
    }

    return false
  }

  // ------------------------------------------------------------
  // TAINT PROPAGATION
  // ------------------------------------------------------------

  function isTainted(node: any): boolean {
    if (!node) return false

    if (isUserInput(node)) return true

    if (node.type === "Identifier") {
      return taintedVariables.has(node.name)
    }

    for (const key of Object.keys(node)) {
      const child = node[key]

      if (Array.isArray(child)) {
        if (child.some((c: any) => isTainted(c))) return true
      } else if (typeof child === "object" && child !== null) {
        if (isTainted(child)) return true
      }
    }

    return false
  }

  // ------------------------------------------------------------
  // ROUTE MATCHING
  // ------------------------------------------------------------

  function getRouteForFinding(line: number): RouteDefinition | undefined {
    if (routes.length === 0) return undefined

    const sorted = [...routes].sort(
      (a, b) => a.startLine - b.startLine
    )

    let matched: RouteDefinition | undefined

    for (const route of sorted) {
      if (route.startLine <= line) {
        matched = route
      }
    }

    return matched ?? routes[0]
  }

  // ------------------------------------------------------------
  // AST WALK
  // ------------------------------------------------------------

  function traverse(node: any): void {
    if (!node || typeof node !== "object") return

    // ----------------------------
    // SOURCE TRACKING
    // ----------------------------

    if (node.type === "VariableDeclarator") {
      const varName =
        node.id?.type === "Identifier" ? node.id.name : undefined

      if (varName && node.init && isTainted(node.init)) {
        taintedVariables.add(varName)
        debugLog(`Tainted variable detected: ${varName}`)
      }
    }

    if (node.type === "AssignmentExpression") {
      if (
        node.left?.type === "Identifier" &&
        isTainted(node.right)
      ) {
        taintedVariables.add(node.left.name)
        debugLog(`Tainted assignment: ${node.left.name}`)
      }
    }

    // ----------------------------
    // SINK DETECTION
    // ----------------------------

    if (node.type === "CallExpression") {
      let sinkName: string | null = null

      const callee = node.callee

      if (callee.type === "Identifier") {
        sinkName = callee.name
      }

      if (
        callee.type === "MemberExpression" &&
        callee.property?.type === "Identifier"
      ) {
        sinkName = callee.property.name
      }

      if (sinkName) {
        const rule = rules.find(
          (r) =>
            sinkName === r.sinkType ||
            sinkName.endsWith(`.${r.sinkType}`)
        )

        if (rule) {
          const isAnyArgTainted = node.arguments.some((arg: any) =>
            isTainted(arg)
          )

          if (isAnyArgTainted) {
            debugLog(`Sink matched: ${sinkName}`)

            const lineNumber = node.loc?.start.line ?? 0
            const payload = getPayloadForRule(rule.id)

            const fingerprint = crypto
              .createHash("md5")
              .update(`${rule.id}:${filePath}:${lineNumber}`)
              .digest("hex")

            const finding: Finding = {
              ruleId: rule.id,
              title: rule.title,
              description: rule.description,
              file: filePath,
              line: lineNumber,
              severity: rule.severity,
              owasp: rule.owasp,
              cvssScore: rule.cvssScore,
              cvssVector: rule.vector,
              fingerprint
            }

            // --------------------------------------------------
            // ROUTE-AWARE MANUAL VERIFICATION
            // --------------------------------------------------

            const matchedRoute = getRouteForFinding(lineNumber)

            let endpoint: string | undefined
            let method: HttpMethod | undefined

            if (matchedRoute) {
              endpoint = matchedRoute.path
              method = matchedRoute.method
            }

            finding.manualVerification = {
              payload,
              testHint:
                "Send this request to validate the vulnerability.",
              endpoint,
              method,
              testUrl: endpoint
                ? `http://localhost:3000${endpoint}`
                : undefined
            }

            // --------------------------------------------------
            // AI ANALYSIS
            // --------------------------------------------------

            finding.aiAnalysis = generateAIAnalysis(finding)

            findings.push(finding)
            debugLog(`Finding created: ${rule.id} @ ${lineNumber}`)
          }
        }
      }
    }

    // ----------------------------
    // RECURSIVE WALK
    // ----------------------------

    for (const key of Object.keys(node)) {
      const child = (node as any)[key]

      if (Array.isArray(child)) {
        child.forEach(traverse)
      } else if (child && typeof child === "object") {
        traverse(child)
      }
    }
  }

  traverse(ast)

  return findings
}
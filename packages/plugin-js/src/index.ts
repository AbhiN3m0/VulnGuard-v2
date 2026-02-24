import fs from "fs"
import { parse } from "@typescript-eslint/typescript-estree"

import { IRGraph } from "@vulnguard/ir/graph"
import { EdgeType } from "@vulnguard/ir/edge"
import { getRules } from "@vulnguard/rule-engine/rules"

// -------------------------------------------
// Dynamic sink list from rule engine
// -------------------------------------------

const SINKS = getRules().map(r => r.sinkType)

// -------------------------------------------
// Express Source Detection
// -------------------------------------------

function isExpressSource(node: any): boolean {
  if (!node || node.type !== "MemberExpression") return false

  return (
    node.object?.type === "MemberExpression" &&
    node.object.object?.type === "Identifier" &&
    node.object.object.name === "req" &&
    node.object.property?.type === "Identifier" &&
    ["body", "query", "params", "headers", "cookies"].includes(
      node.object.property.name
    )
  )
}

// -------------------------------------------
// Extract callee name safely
// -------------------------------------------

function extractCalleeName(node: any): string {
  if (!node) return ""

  if (node.type === "Identifier") {
    return node.name
  }

  if (node.type === "MemberExpression") {
    const objectName = extractCalleeName(node.object)
    const propertyName =
      node.property?.type === "Identifier"
        ? node.property.name
        : ""

    return objectName
      ? `${objectName}.${propertyName}`
      : propertyName
  }

  return ""
}

// -------------------------------------------
// MAIN IR BUILDER
// -------------------------------------------

export function buildJSIR(filePath: string, graph: IRGraph): void {
  const code = fs.readFileSync(filePath, "utf-8")

  const ast = parse(code, {
    loc: true,
    sourceType: "module"
  })

  // Variable → Source Node ID mapping
  const variableMap = new Map<string, string>()

  // -------------------------------------------
  // Recursive source discovery
  // -------------------------------------------

  function findSources(node: any, collected: Set<string>): void {
    if (!node || typeof node !== "object") return

    // Direct Express source
    if (isExpressSource(node)) {
      const sourceId = graph.addNode({
        type: "Source",
        file: filePath,
        line: node.loc?.start.line ?? 0,
        column: node.loc?.start.column ?? 0,
        properties: { origin: "req" }
      })

      collected.add(sourceId)
      return
    }

    // Identifier propagation
    if (node.type === "Identifier") {
      const mapped = variableMap.get(node.name)
      if (mapped) {
        collected.add(mapped)
      }
    }

    // Traverse children
    for (const key of Object.keys(node)) {
      const child = (node as any)[key]

      if (Array.isArray(child)) {
        child.forEach(c => findSources(c, collected))
      } else {
        findSources(child, collected)
      }
    }
  }

  // -------------------------------------------
  // AST Traversal
  // -------------------------------------------

  function traverse(node: any): void {
    if (!node || typeof node !== "object") return

    // -----------------------------
    // Variable propagation
    // -----------------------------

    if (node.type === "VariableDeclarator") {
      const varName =
        node.id?.type === "Identifier" ? node.id.name : undefined

      if (varName && node.init) {
        const sources = new Set<string>()
        findSources(node.init, sources)

        if (sources.size > 0) {
          variableMap.set(varName, [...sources][0])
        }
      }
    }

    // -----------------------------
    // Assignment propagation
    // -----------------------------

    if (
      node.type === "AssignmentExpression" &&
      node.left?.type === "Identifier"
    ) {
      const varName = node.left.name
      const sources = new Set<string>()

      findSources(node.right, sources)

      if (sources.size > 0) {
        variableMap.set(varName, [...sources][0])
      }
    }

    // -----------------------------
    // Sink detection
    // -----------------------------

    if (node.type === "CallExpression") {
      const calleeName = extractCalleeName(node.callee)

      // Normalize sink matching
      const matchedSink = SINKS.find(sink =>
        calleeName.endsWith(sink) || calleeName === sink
      )

      if (matchedSink) {
        const sinkId = graph.addNode({
          type: "Sink",
          file: filePath,
          line: node.loc?.start.line ?? 0,
          column: node.loc?.start.column ?? 0,
          properties: { callee: calleeName }
        })

        node.arguments.forEach((arg: any) => {
          const sources = new Set<string>()
          findSources(arg, sources)

          sources.forEach(sourceId => {
            graph.addEdge("DATA_FLOW" as EdgeType, sourceId, sinkId)
          })
        })
      }
    }

    // Continue traversal
    for (const key of Object.keys(node)) {
      const child = (node as any)[key]

      if (Array.isArray(child)) {
        child.forEach(traverse)
      } else {
        traverse(child)
      }
    }
  }

  traverse(ast)
}
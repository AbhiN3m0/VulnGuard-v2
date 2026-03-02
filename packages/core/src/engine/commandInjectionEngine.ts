import { AnalysisEngine } from "./engineContract"
import { AnalysisContext } from "./context"
import { Logger } from "../logger"
import { Finding } from "@vulnguard/shared/types"
import fs from "fs"
import { parse } from "@babel/parser"
import traverse from "@babel/traverse"
import * as t from "@babel/types"
import { TaintTracker } from "./taint/taintTracker"

export class CommandInjectionEngine implements AnalysisEngine {

  name = "Command Injection Engine"

  async run(
    context: AnalysisContext,
    logger: Logger
  ): Promise<Finding[]> {

    logger.info("Running command injection analysis...")

    const findings: Finding[] = []

    for (const filePath of context.files) {

      try {

        const code = fs.readFileSync(filePath, "utf-8")

        const ast = parse(code, {
          sourceType: "unambiguous",
          plugins: ["typescript", "jsx"]
        })

        const tracker = new TaintTracker()

        traverse(ast, {

          VariableDeclarator(path) {
            const id = path.node.id
            const init = path.node.init

            if (
              t.isIdentifier(id) &&
              init &&
              tracker.containsTaint(init)
            ) {
              tracker.markTainted(id.name)
            }

            if (
              t.isIdentifier(id) &&
              init &&
              tracker.isSource(init)
            ) {
              tracker.markTainted(id.name)
            }
          },

          AssignmentExpression(path) {
            if (
              t.isIdentifier(path.node.left) &&
              tracker.containsTaint(path.node.right)
            ) {
              tracker.markTainted(path.node.left.name)
            }
          },

          CallExpression(path) {

            const callee = path.node.callee

            if (!t.isMemberExpression(callee)) return
            if (!t.isIdentifier(callee.property)) return

            const method = callee.property.name

            const sinks = ["exec", "execSync", "spawn"]

            if (!sinks.includes(method)) return

            const arg = path.node.arguments[0]

            if (tracker.containsTaint(arg)) {

              const lineNumber = path.node.loc?.start.line || 0
              const fingerprint =
                `${filePath}:${lineNumber}:VG-011`

              findings.push({
                ruleId: "VG-011",
                title: "Command Injection (User-Controlled Input)",
                description:
                  "User input flows into system command execution.",
                severity: "CRITICAL",
                file: filePath,
                line: lineNumber,
                fingerprint,
                cvssScore: 9.8,
                cvssVector:
                  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                owasp: "A03:2021 Injection",
                manualVerification: {
                  payload: "; whoami",
                  testHint:
                    "Inject shell control operators."
                }
              })
            }
          }
        })

      } catch {
        logger.debug(`Command injection failed for ${filePath}`)
      }
    }

    return findings
  }
}
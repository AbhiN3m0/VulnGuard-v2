import { AnalysisEngine } from "./engineContract"
import { AnalysisContext } from "./context"
import { Logger } from "../logger"
import { Finding } from "@vulnguard/shared/types"
import fs from "fs"
import { parse } from "@babel/parser"
import traverse from "@babel/traverse"
import * as t from "@babel/types"
import { TaintTracker } from "./taint/taintTracker"

export class SSRFEngine implements AnalysisEngine {

  name = "SSRF Engine"

  async run(
    context: AnalysisContext,
    logger: Logger
  ): Promise<Finding[]> {

    logger.info("Running SSRF analysis...")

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
            let methodName: string | undefined

            if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
              methodName = callee.property.name
            } else if (t.isIdentifier(callee)) {
              methodName = callee.name
            }

            const networkSinks = ["get", "post", "request", "fetch"]

            if (!methodName || !networkSinks.includes(methodName)) return

            const arg = path.node.arguments[0]

            if (tracker.containsTaint(arg)) {

              const lineNumber = path.node.loc?.start.line || 0
              const fingerprint =
                `${filePath}:${lineNumber}:VG-010`

              findings.push({
                ruleId: "VG-010",
                title: "SSRF (User-Controlled URL)",
                description:
                  "User input flows into outbound HTTP request.",
                severity: "HIGH",
                file: filePath,
                line: lineNumber,
                fingerprint,
                cvssScore: 8.2,
                cvssVector:
                  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                owasp: "A10:2021 Server-Side Request Forgery",
                manualVerification: {
                  payload: "http://169.254.169.254/latest/meta-data/",
                  testHint:
                    "Test internal metadata endpoint injection."
                }
              })
            }
          }
        })

      } catch {
        logger.debug(`SSRF scan failed for ${filePath}`)
      }
    }

    return findings
  }
}
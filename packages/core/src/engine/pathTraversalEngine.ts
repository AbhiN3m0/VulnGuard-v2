import { AnalysisEngine } from "./engineContract"
import { AnalysisContext } from "./context"
import { Logger } from "../logger"
import fs from "fs"
import { parse } from "@babel/parser"
import traverse from "@babel/traverse"
import * as t from "@babel/types"
import { TaintTracker } from "./taint/taintTracker"
import { Finding, Confidence } from "@vulnguard/shared/types"

export class PathTraversalEngine implements AnalysisEngine {

  name = "Path Traversal Engine"

  async run(
    context: AnalysisContext,
    logger: Logger
  ): Promise<Finding[]> {

    logger.info("Running path traversal analysis...")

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

          // --------------------------------------------------
          // Variable Tracking
          // --------------------------------------------------
          VariableDeclarator(path) {

            const id = path.node.id
            const init = path.node.init

            if (!t.isIdentifier(id) || !init) return

            // Direct source
            if (tracker.isSource(init)) {
              tracker.markTainted(id.name)
              return
            }

            // Sanitized
            if (tracker.isSanitizerCall(init)) {
              tracker.markSanitized(id.name)
              return
            }

            // Propagated taint
            if (tracker.containsTaint(init)) {
              tracker.markTainted(id.name)
            }
          },

          // --------------------------------------------------
          // Assignment Tracking
          // --------------------------------------------------
          AssignmentExpression(path) {

            if (
              t.isIdentifier(path.node.left) &&
              tracker.containsTaint(path.node.right)
            ) {
              tracker.markTainted(path.node.left.name)
            }
          },

          // --------------------------------------------------
          // Sink Detection
          // --------------------------------------------------
          CallExpression(path) {

            const callee = path.node.callee

            if (!t.isMemberExpression(callee)) return
            if (!t.isIdentifier(callee.object)) return

            const objectName = callee.object.name
            const methodName = (callee.property as any)?.name

            if (objectName !== "fs") return

            const sinks = [
              "readFile",
              "readFileSync",
              "writeFile",
              "writeFileSync",
              "createReadStream",
              "createWriteStream"
            ]

            if (!sinks.includes(methodName)) return

            const arg = path.node.arguments[0]
            if (!arg) return

            const lineNumber = path.node.loc?.start.line || 0
            const fingerprint = `${filePath}:${lineNumber}:VG-009`

            // --------------------------------------------------
            // Confidence Modeling
            // --------------------------------------------------

            const hasTaint = tracker.containsTaint(arg)

            const isSanitized =
              t.isIdentifier(arg) &&
              tracker.isSanitized(arg.name)

            const isDirectSource = tracker.isSource(arg)

            const isDynamic = !t.isStringLiteral(arg)

            let confidence: Confidence = "LOW"

            if (isDirectSource && !isSanitized) {
              confidence = "HIGH"
            }
            else if (hasTaint && !isSanitized) {
              confidence = "MEDIUM"
            }
            else if (isDynamic) {
              confidence = "LOW"
            }
            else {
              return
            }

            // --------------------------------------------------
            // Noise Reduction
            // --------------------------------------------------

            // Skip LOW confidence to reduce noise
            if (confidence === "LOW") return

            findings.push({
              ruleId: "VG-009",
              title: "Path Traversal (User-Controlled File Path)",
              description:
                "User-controlled input flows into filesystem operation without validation.",
              severity: "HIGH",
              confidence,
              confidenceScore:
                confidence === "HIGH" ? 90 :
                confidence === "MEDIUM" ? 70 :
                40,
              file: filePath,
              line: lineNumber,
              fingerprint,
              cvssScore: 8.6,
              cvssVector:
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
              owasp: "A01:2021 Broken Access Control",
              manualVerification: {
                payload: "../../etc/passwd",
                testHint:
                  "Inject traversal payload in file parameter."
              }
            })
          }
        })

      } catch {
        logger.debug(`Path traversal failed for ${filePath}`)
      }
    }

    return findings
  }
}
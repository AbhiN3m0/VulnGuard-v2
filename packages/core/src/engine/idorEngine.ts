import fs from "fs"
import { parse } from "@babel/parser"
import traverse from "@babel/traverse"
import * as t from "@babel/types"

import { AnalysisEngine } from "./engineContract"
import { AnalysisContext } from "./context"
import { Logger } from "../logger"
import { Finding } from "@vulnguard/shared/types"
//import { SeverityRank } from "@vulnguard/shared/types"

// ------------------------------------------------------------
// IDOR Engine
// ------------------------------------------------------------

export class IDOREngine implements AnalysisEngine {

  name = "IDOR Engine"

  async run(
    context: AnalysisContext,
    logger: Logger
  ): Promise<Finding[]> {

    logger.info("Running IDOR analysis...")

    const findings: Finding[] = []

    for (const filePath of context.files) {

      try {

        const code = fs.readFileSync(filePath, "utf-8")

        const ast = parse(code, {
          sourceType: "unambiguous",
          plugins: ["typescript", "jsx"]
        })

        traverse(ast, {

          CallExpression(path) {

            const callee = path.node.callee

            // --------------------------------------------
            // Step 1: Detect DB Access
            // --------------------------------------------

            if (!t.isMemberExpression(callee)) return
            if (!t.isIdentifier(callee.property)) return

            const methodName = callee.property.name

            const dbMethods = [
              "findByPk",
              "findOne",
              "find",
              "findById",
              "findAll"
            ]

            if (!dbMethods.includes(methodName)) return

            const arg = path.node.arguments[0]
            if (!arg) return

            // --------------------------------------------
            // Step 2: Detect user-controlled param usage
            // --------------------------------------------

            const paramUsed = containsRequestParam(arg)

            if (!paramUsed) return

            // --------------------------------------------
            // Step 3: Check for authorization logic
            // --------------------------------------------

            const functionScope = path.getFunctionParent()
            let hasOwnershipCheck = false
            let hasAuthMiddleware = false

            if (functionScope) {

              functionScope.traverse({

                IfStatement(innerPath) {

                  const test = innerPath.node.test

                  if (
                    t.isBinaryExpression(test) &&
                    (
                      includesReqUser(test.left) ||
                      includesReqUser(test.right)
                    )
                  ) {
                    hasOwnershipCheck = true
                  }
                },

                Identifier(innerPath) {

                  if (
                    innerPath.node.name.toLowerCase().includes("auth") ||
                    innerPath.node.name.toLowerCase().includes("role") ||
                    innerPath.node.name.toLowerCase().includes("permission")
                  ) {
                    hasAuthMiddleware = true
                  }
                }
              })
            }

            // --------------------------------------------
            // Step 4: Determine confidence
            // --------------------------------------------

            let confidence: "LOW" | "MEDIUM" | "HIGH" = "LOW"

            if (!hasOwnershipCheck && !hasAuthMiddleware) {
              confidence = "HIGH"
            } else if (!hasOwnershipCheck) {
              confidence = "MEDIUM"
            } else {
              confidence = "LOW"
            }

            const line = path.node.loc?.start.line ?? 0

            findings.push({
              ruleId: "VG-011",
              title: "Insecure Direct Object Reference (IDOR)",
              description:
                "User-controlled identifier used in database query without proper ownership validation.",
              file: filePath,
              line,
              severity: "HIGH",
              owasp: "A01:2021 Broken Access Control",
              cvssScore: 8.1,
              cvssVector:
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
              fingerprint: `${filePath}:${line}:VG-011`,
              confidence
            })
          }
        })

      } catch (err) {
        logger.debug(`IDOR engine failed for ${filePath}`)
      }
    }

    return findings
  }
}

// ------------------------------------------------------------
// Helper: detect req.params / req.query / req.body
// ------------------------------------------------------------

function containsRequestParam(node: t.Node): boolean {

  let found = false

  traverse(node as any, {

    MemberExpression(path) {

      const object = path.node.object
      const property = path.node.property

      if (
        t.isIdentifier(object) &&
        object.name === "req" &&
        t.isIdentifier(property) &&
        ["params", "query", "body"].includes(property.name)
      ) {
        found = true
      }
    }
  })

  return found
}

// ------------------------------------------------------------
// Helper: detect req.user reference
// ------------------------------------------------------------

function includesReqUser(node: t.Node): boolean {

  let found = false

  traverse(node as any, {

    MemberExpression(path) {

      if (
        t.isIdentifier(path.node.object) &&
        path.node.object.name === "req" &&
        t.isIdentifier(path.node.property) &&
        path.node.property.name === "user"
      ) {
        found = true
      }
    }
  })

  return found
}
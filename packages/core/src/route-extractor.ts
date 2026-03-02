import fs from "fs"
import { parse, TSESTree } from "@typescript-eslint/typescript-estree"
import type { HttpMethod } from "@vulnguard/shared/types"

// ------------------------------------------------------------
// Route Model
// ------------------------------------------------------------

export interface RouteDefinition {
  file: string
  method: HttpMethod
  path: string
  startLine: number
  filePath: string
}

const SUPPORTED_METHODS: HttpMethod[] = [
  "GET",
  "POST",
  "PUT",
  "DELETE",
  "PATCH"
]

// ------------------------------------------------------------
// Extract Routes From File
// ------------------------------------------------------------

export function extractRoutes(filePath: string): RouteDefinition[] {

  const routes: RouteDefinition[] = []

  const code = fs.readFileSync(filePath, "utf-8")

  const ast = parse(code, {
    loc: true,
    range: true,
    sourceType: "module",
    ecmaVersion: "latest"
  })

  function isHttpMethod(name: string): name is HttpMethod {
    return SUPPORTED_METHODS.includes(name as HttpMethod)
  }

  function extractLiteralPath(arg: TSESTree.Node | undefined): string | null {
    if (!arg) return null
    if (arg.type === "Literal" && typeof arg.value === "string") {
      return arg.value
    }
    return null
  }

  function isExpressObject(node: TSESTree.Node): boolean {
    return (
      node.type === "Identifier" &&
      (node.name === "app" || node.name === "router")
    )
  }

  function traverse(node: TSESTree.Node | null | undefined): void {
    if (!node) return

    if (node.type === "CallExpression") {
      const callee = node.callee

      // ------------------------------------------------------------
      // CASE 1: app.get("/x")
      // ------------------------------------------------------------
      if (
        callee.type === "MemberExpression" &&
        callee.property.type === "Identifier" &&
        isExpressObject(callee.object)
      ) {
        const methodName = callee.property.name.toUpperCase()

        if (isHttpMethod(methodName)) {
          const path = extractLiteralPath(node.arguments[0])

          if (path && node.loc) {
            routes.push({
              file: filePath,
              method: methodName,
              path,
              startLine: node.loc.start.line,
              filePath: filePath   // ✅ FIXED
            })
          }
        }
      }

      // ------------------------------------------------------------
      // CASE 2: router.route("/x").get(...)
      // ------------------------------------------------------------
      if (
        callee.type === "MemberExpression" &&
        callee.property.type === "Identifier" &&
        isHttpMethod(callee.property.name.toUpperCase())
      ) {
        const methodName =
          callee.property.name.toUpperCase() as HttpMethod

        if (
          callee.object.type === "CallExpression" &&
          callee.object.callee.type === "MemberExpression" &&
          callee.object.callee.property.type === "Identifier" &&
          callee.object.callee.property.name === "route" &&
          isExpressObject(callee.object.callee.object)
        ) {
          const basePath = extractLiteralPath(
            callee.object.arguments[0]
          )

          if (basePath && node.loc) {
            routes.push({
              file: filePath,
              method: methodName,
              path: basePath,
              startLine: node.loc.start.line,
              filePath: filePath   // ✅ FIXED
            })
          }
        }
      }
    }

    // ------------------------------------------------------------
    // Recursive AST Walk
    // ------------------------------------------------------------

    for (const key in node) {
      const child = (node as any)[key]

      if (Array.isArray(child)) {
        child.forEach((c) => {
          if (c && typeof c.type === "string") traverse(c)
        })
      } else if (child && typeof child.type === "string") {
        traverse(child)
      }
    }
  }

  traverse(ast)

  return routes
}
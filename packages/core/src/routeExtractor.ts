import { parse } from "@typescript-eslint/typescript-estree"
import fs from "fs"

export interface RouteDefinition {
  file: string
  method: "GET" | "POST" | "PUT" | "DELETE"
  path: string
}

export function extractRoutesFromFile(filePath: string): RouteDefinition[] {
  const routes: RouteDefinition[] = []

  const code = fs.readFileSync(filePath, "utf-8")

  const ast = parse(code, {
    loc: true,
    sourceType: "module"
  })

  function traverse(node: any) {
    if (!node || typeof node !== "object") return

    if (
      node.type === "CallExpression" &&
      node.callee?.type === "MemberExpression" &&
      node.callee.object?.type === "Identifier" &&
      ["router", "app"].includes(node.callee.object.name) &&
      node.callee.property?.type === "Identifier"
    ) {
      const method = node.callee.property.name.toUpperCase()

      if (["GET", "POST", "PUT", "DELETE"].includes(method)) {
        const firstArg = node.arguments[0]

        if (
          firstArg?.type === "Literal" &&
          typeof firstArg.value === "string" &&
          firstArg.value.startsWith("/")
        ) {
          routes.push({
            file: filePath,
            method: method as any,
            path: firstArg.value
          })
        }
      }
    }

    for (const key of Object.keys(node)) {
      const child = node[key]

      if (Array.isArray(child)) {
        child.forEach(traverse)
      } else {
        traverse(child)
      }
    }
  }

  traverse(ast)

  return routes
}
import { parse } from "@typescript-eslint/typescript-estree"
import fs from "fs"

export interface RouteInfo {
  method: string
  path: string
}

export function extractRoutes(filePath: string): RouteInfo[] {
  const routes: RouteInfo[] = []
  const code = fs.readFileSync(filePath, "utf-8")

  const ast = parse(code, {
    loc: true,
    sourceType: "module"
  })

  function traverse(node: any) {
    if (!node || typeof node !== "object") return

    if (node.type === "CallExpression") {
      if (
        node.callee?.type === "MemberExpression" &&
        node.callee.object?.type === "Identifier" &&
        ["app", "router"].includes(node.callee.object.name) &&
        node.callee.property?.type === "Identifier"
      ) {
        const method = node.callee.property.name.toUpperCase()

        const firstArg = node.arguments[0]

        if (firstArg?.type === "Literal") {
          routes.push({
            method,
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



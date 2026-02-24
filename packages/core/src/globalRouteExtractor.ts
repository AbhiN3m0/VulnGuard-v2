import { parse } from "@typescript-eslint/typescript-estree"
import fs from "fs"
import path from "path"

export interface RouteMap {
  [filePath: string]: {
    method: "GET" | "POST" | "PUT" | "DELETE"
    path: string
  }[]
}

export function buildRouteMap(projectRoot: string): RouteMap {
  const routeMap: RouteMap = {}

  const appFile = path.join(projectRoot, "app.ts")

  if (!fs.existsSync(appFile)) return routeMap

  const code = fs.readFileSync(appFile, "utf-8")

  const ast = parse(code, { loc: true, sourceType: "module" })

  function traverse(node: any) {
    if (!node || typeof node !== "object") return

    if (
      node.type === "CallExpression" &&
      node.callee?.type === "MemberExpression" &&
      node.callee.object?.name === "app" &&
      node.callee.property?.name === "use"
    ) {
      const [pathArg, handlerArg] = node.arguments

      if (
        pathArg?.type === "Literal" &&
        typeof pathArg.value === "string"
      ) {
        if (
          handlerArg?.type === "CallExpression" &&
          handlerArg.callee?.type === "CallExpression"
        ) {
          // require('./routes/login')
          const requireArg =
            handlerArg.callee.arguments?.[0]

          if (
            requireArg?.type === "Literal" &&
            typeof requireArg.value === "string"
          ) {
            const routeFile = path.join(
              projectRoot,
              requireArg.value + ".ts"
            )

            routeMap[routeFile] = [
              {
                method: "GET", // Juice Shop mostly GET/POST
                path: pathArg.value
              }
            ]
          }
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

  return routeMap
}
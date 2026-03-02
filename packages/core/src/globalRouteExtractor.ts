import fs from "fs"
import path from "path"
import { parse } from "@typescript-eslint/typescript-estree"
import { extractRoutes } from "./route-extractor"
import { extractMounts } from "./mount-extractor"

export interface RouteMap {
  [filePath: string]: {
    method: string
    path: string
    startLine: number
  }[]
}

// ------------------------------------------------------------
// Utility
// ------------------------------------------------------------

function joinPaths(base: string, child: string): string {
  return `/${[base, child]
    .map(p => p.replace(/^\/|\/$/g, ""))
    .filter(Boolean)
    .join("/")}`
}

// ------------------------------------------------------------
// Build Global Route Map
// ------------------------------------------------------------

export function buildRouteMap(
  projectRoot: string,
  allFiles: string[]
): RouteMap {

  const routeMap: RouteMap = {}

  // ------------------------------------------------------------
  // 1️⃣ Deterministic entry detection
  // ------------------------------------------------------------

  const entryFile =
    allFiles.find(f => f.endsWith("server.ts")) ||
    allFiles.find(f => f.endsWith("app.ts")) ||
    allFiles.find(f => f.endsWith("index.ts"))

  console.log("ENTRY FILE DETECTED:", entryFile)

  if (!entryFile) return routeMap

  // ------------------------------------------------------------
  // 2️⃣ Parse entry file
  // ------------------------------------------------------------

  const code = fs.readFileSync(entryFile, "utf-8")

  const ast = parse(code, {
    loc: true,
    sourceType: "module",
    ecmaVersion: "latest"
  })

  // ------------------------------------------------------------
  // 3️⃣ Extract mounts (app.use('/base', router))
  // ------------------------------------------------------------

  const mounts = extractMounts(entryFile)
  console.log("MOUNTS FOUND:", mounts)

  // ------------------------------------------------------------
  // 4️⃣ Build import map (router variable → file path)
  // ------------------------------------------------------------

  const importMap: Record<string, string> = {}

  ast.body.forEach(node => {
    if (
      node.type === "ImportDeclaration" &&
      typeof node.source.value === "string"
    ) {
      const sourcePath = node.source.value

      node.specifiers.forEach(spec => {
        if (spec.type === "ImportDefaultSpecifier") {
          const localName = spec.local.name

          const resolvedPath = path.resolve(
            path.dirname(entryFile),
            sourcePath.endsWith(".ts")
              ? sourcePath
              : sourcePath + ".ts"
          )

          importMap[localName] = resolvedPath
        }
      })
    }
  })

  // ------------------------------------------------------------
  // 5️⃣ Process mounted routers
  // ------------------------------------------------------------

  mounts.forEach(mount => {
    const routerFile = importMap[mount.routerVar]

    if (!routerFile || !fs.existsSync(routerFile)) return

    const childRoutes = extractRoutes(routerFile)

    childRoutes.forEach(route => {
      const fullPath = joinPaths(mount.basePath, route.path)

      if (!routeMap[routerFile]) {
        routeMap[routerFile] = []
      }

routeMap[routerFile].push({
  ...route,
  path: fullPath
})
    })
  })

  // ------------------------------------------------------------
  // 6️⃣ ALWAYS include direct routes from entry file
  // ------------------------------------------------------------

  const entryDirectRoutes = extractRoutes(entryFile)

  if (entryDirectRoutes.length > 0) {
    routeMap[entryFile] = [...entryDirectRoutes]
  }

  return routeMap
}
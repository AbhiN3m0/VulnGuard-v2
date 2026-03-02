import fs from "fs"
import { parse } from "@babel/parser"

import {
  RouterNode,
  RouteNode,
  MiddlewareNode
} from "./routerTypes"

import traverse from "@babel/traverse"
import * as t from "@babel/types"

/* ============================================================
   Router Graph Type (EXPORTED)
============================================================ */

export interface RouterGraph {
  rootRouter: RouterNode
  allRouters: RouterNode[]
}

/* ============================================================
   ID Generator
============================================================ */

let idCounter = 0
const nextId = () => `node_${++idCounter}`

/* ============================================================
   Build Router Graph (MULTI-FILE)
============================================================ */

export function buildRouterGraph(files: string[]): RouterGraph {

  const rootRouter: RouterNode = {
    id: nextId(),
    basePath: "",
    middlewares: [],
    children: [],
    routes: []
  }

  const routerMap = new Map<string, RouterNode>()
  routerMap.set("app", rootRouter)

  for (const filePath of files) {

    const code = safeRead(filePath)
    if (!code) continue

    const ast = parse(code, {
      sourceType: "unambiguous",
      plugins: ["typescript", "jsx"]
    })

    traverse(ast, {

      CallExpression(path) {

        const node = path.node

        // Router creation: const router = express.Router()
        if (
          t.isMemberExpression(node.callee) &&
          t.isIdentifier(node.callee.object, { name: "express" }) &&
          t.isIdentifier(node.callee.property, { name: "Router" })
        ) {
          const parent = path.parent
          if (
            t.isVariableDeclarator(parent) &&
            t.isIdentifier(parent.id)
          ) {
            const routerName = parent.id.name

            routerMap.set(routerName, {
              id: nextId(),
              basePath: "",
              middlewares: [],
              children: [],
              routes: []
            })
          }
        }

        // .use() calls
        if (
          t.isMemberExpression(node.callee) &&
          t.isIdentifier(node.callee.property, { name: "use" })
        ) {
          handleUseCall(node, routerMap)
        }

        // Route methods
        if (
          t.isMemberExpression(node.callee) &&
          t.isIdentifier(node.callee.property) &&
          ["get", "post", "put", "delete", "patch"].includes(
            node.callee.property.name
          )
        ) {
          handleRouteCall(node, routerMap, filePath)
        }
      }
    })
  }

  return {
    rootRouter,
    allRouters: Array.from(routerMap.values())
  }
}

/* ============================================================
   Handle .use()
============================================================ */

function handleUseCall(
  node: t.CallExpression,
  routerMap: Map<string, RouterNode>
) {
  if (!t.isMemberExpression(node.callee)) return
  if (!t.isIdentifier(node.callee.object)) return

  const router = routerMap.get(node.callee.object.name)
  if (!router) return

  const args = node.arguments

  // Mounting: app.use("/api", router)
  if (
    args.length === 2 &&
    t.isStringLiteral(args[0]) &&
    t.isIdentifier(args[1])
  ) {
    const child = routerMap.get(args[1].name)
    if (!child) return

    child.basePath = args[0].value
    child.parent = router
    router.children.push(child)
    return
  }

  // Middleware registration
  args.forEach(arg => {
    if (t.isIdentifier(arg)) {
      const middleware: MiddlewareNode = {
        id: nextId(),
        name: arg.name,
        astNode: arg,
        authScore: 0
      }
      router.middlewares.push(middleware)
    }
  })
}

/* ============================================================
   Handle Route Methods
============================================================ */

function handleRouteCall(
  node: t.CallExpression,
  routerMap: Map<string, RouterNode>,
  filePath: string
) {
  if (!t.isMemberExpression(node.callee)) return
  if (!t.isIdentifier(node.callee.object)) return

  const router = routerMap.get(node.callee.object.name)
  if (!router) return

  const method = (node.callee.property as t.Identifier).name
  const args = node.arguments
  if (!args.length || !t.isStringLiteral(args[0])) return

  const path = args[0].value
  const handler = args[args.length - 1]

  const middlewares: MiddlewareNode[] = []

  for (let i = 1; i < args.length - 1; i++) {
    const arg = args[i]
    if (t.isIdentifier(arg)) {
      middlewares.push({
        id: nextId(),
        name: arg.name,
        astNode: arg,
        authScore: 0
      })
    }
  }

  const route: RouteNode = {
    id: nextId(),
    method,
    path,
    fullPath: "", // resolved later
    middlewares,
    inheritedMiddlewares: [],
    handler,
    parentRouter: router,
    filePath
  }

  router.routes.push(route)
}

/* ============================================================
   Utilities
============================================================ */

function safeRead(filePath: string): string | null {
  try {
    return fs.readFileSync(filePath, "utf-8")
  } catch {
    return null
  }
}
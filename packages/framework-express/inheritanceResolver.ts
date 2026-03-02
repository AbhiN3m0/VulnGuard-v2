// packages/framework-express/inheritanceResolver.ts

import { RouterNode, RouteNode, MiddlewareNode } from "./routerTypes"

/* ============================================================
   Resolve Router Tree (Recursive)
============================================================ */

export function resolveRouteInheritance(rootRouter: RouterNode): void {
  resolveRouter(rootRouter, "", [])
}

function resolveRouter(
  router: RouterNode,
  parentPath: string,
  parentInheritedMiddleware: MiddlewareNode[]
): void {

  // Compute this router's full base path
  const currentBase = joinPaths(parentPath, router.basePath)

  // Compute middleware inherited by this router
  const routerInherited = [
    ...parentInheritedMiddleware,
    ...router.middlewares
  ]

  // Resolve routes
  router.routes.forEach(route => {

    route.fullPath = joinPaths(currentBase, route.path)

    route.inheritedMiddlewares = [
      ...routerInherited
    ]
  })

  // Recurse into children
  router.children.forEach(child => {
    resolveRouter(child, currentBase, routerInherited)
  })
}

/* ============================================================
   Utilities
============================================================ */

function joinPaths(base: string, path: string): string {
  const full = `${base}/${path}`
  return full.replace(/\/+/g, "/")
}
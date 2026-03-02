// packages/framework-express/routerTypes.ts

/* ============================================================
   Middleware Node
============================================================ */

export interface MiddlewareNode {
  id: string
  name: string
  astNode: any
  authScore?: number
}

/* ============================================================
   Route Node
============================================================ */

export interface RouteNode {
  id: string
  method: string
  path: string
  fullPath: string

  middlewares: MiddlewareNode[]
  inheritedMiddlewares: MiddlewareNode[]

  handler: any
  parentRouter: RouterNode

  // 🔥 REQUIRED for reporting
  filePath: string
}

/* ============================================================
   Router Node
============================================================ */

export interface RouterNode {
  id: string
  basePath: string

  middlewares: MiddlewareNode[]
  parent?: RouterNode
  children: RouterNode[]
  routes: RouteNode[]
}
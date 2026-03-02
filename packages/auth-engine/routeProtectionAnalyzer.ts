// packages/auth-engine/routeProtectionAnalyzer.ts

import { RouteNode } from "@vulnguard/framework-express"

const AUTH_THRESHOLD = 0.6

export function isRouteProtected(route: RouteNode): boolean {
  const effective = [
    ...route.inheritedMiddlewares,
    ...route.middlewares
  ]

  return effective.some(m => (m.authScore || 0) >= AUTH_THRESHOLD)
}
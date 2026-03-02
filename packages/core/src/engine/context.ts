import fs from "fs"
import { Logger } from "../logger"
import { collectFiles } from "./fileCollector"

import {
  buildRouterGraph,
  RouterGraph
} from "@vulnguard/framework-express/routerGraphBuilder"

import { resolveRouteInheritance }
  from "@vulnguard/framework-express/inheritanceResolver"

import { applyAuthClassification }
  from "@vulnguard/auth-engine/authClassifier"

// ------------------------------------------------------------
// Global Project-Level Taint State
// ------------------------------------------------------------

export interface GlobalTaintState {
  exportedTaint: Map<string, boolean>
}

// ------------------------------------------------------------
// Analysis Context (Shared Across All Engines)
// ------------------------------------------------------------

export interface AnalysisContext {
  targetPath: string
  files: string[]

  // 🔥 Single Source of Truth for routes
  routerGraph: RouterGraph

  debug: boolean
  baseUrl?: string

  // Shared project-level taint state
  globalTaint: GlobalTaintState
}

// ------------------------------------------------------------
// Context Builder
// ------------------------------------------------------------

export function buildContext(
  targetPath: string,
  logger: Logger,
  exclude: string[],
  debug: boolean,
  baseUrl?: string
): AnalysisContext {

  const stats = fs.statSync(targetPath)

  const files = stats.isFile()
    ? [targetPath]
    : collectFiles(targetPath, logger, exclude)

  logger.info(`Collected ${files.length} files`)

  // ------------------------------------------------------------
  // 🔥 Build Global Router Graph (Authoritative Model)
  // ------------------------------------------------------------

  logger.info("Building global router graph...")

  const routerGraph = buildRouterGraph(files)

  // Resolve middleware inheritance tree
  resolveRouteInheritance(routerGraph.rootRouter)

  // Apply authentication classification
  routerGraph.allRouters.forEach(router => {

    applyAuthClassification(router.middlewares)

    router.routes.forEach(route => {
      applyAuthClassification(route.middlewares)
      applyAuthClassification(route.inheritedMiddlewares)
    })
  })

  if (debug) {
    logger.debug("Router graph built successfully")
    logger.debug(`Total routers: ${routerGraph.allRouters.length}`)

    const totalRoutes = routerGraph.allRouters
      .reduce((sum, r) => sum + r.routes.length, 0)

    logger.debug(`Total routes discovered: ${totalRoutes}`)
  }

  // ------------------------------------------------------------
  // Return Context
  // ------------------------------------------------------------

  return {
    targetPath,
    files,
    routerGraph,
    debug,
    baseUrl,
    globalTaint: {
      exportedTaint: new Map<string, boolean>()
    }
  }
}
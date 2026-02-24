import fs from "fs"
import path from "path"

import { runTaintAnalysis } from "@vulnguard/taint-engine/taint"
import { OutputFormat } from "./types"
import { outputResults } from "./output"
import { Logger } from "@vulnguard/core/logger"
import { Finding } from "@vulnguard/shared/types"
import {
  extractRoutes,
  RouteDefinition
} from "./route-extractor"
import { buildRouteMap } from "./globalRouteExtractor"

// --------------------------------------------------
// Default Directories to Ignore
// --------------------------------------------------

const IGNORE_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  "coverage",
  "public",
  "assets",
  "frontend",
  ".angular",
  ".git",
  "test",
  "tests",
  "__tests__",
  "cypress",
  "docs",
  "examples",
  "views",
  "static"
])

// --------------------------------------------------
// Collect JS/TS Files Recursively
// --------------------------------------------------

function collectFiles(
  dir: string,
  logger: Logger,
  exclude: string[]
): string[] {
  const files: string[] = []

  function walk(current: string) {
    let entries: fs.Dirent[]

    try {
      entries = fs.readdirSync(current, { withFileTypes: true })
    } catch (err: any) {
      logger.debug(`Failed to read directory ${current}: ${err.message}`)
      return
    }

    for (const entry of entries) {
      const fullPath = path.join(current, entry.name)

      if (entry.isDirectory()) {
        if (IGNORE_DIRS.has(entry.name) || exclude.includes(entry.name)) {
          logger.debug(`Skipping directory: ${fullPath}`)
          continue
        }

        walk(fullPath)
        continue
      }

      if (
        entry.isFile() &&
        /\.(js|ts)$/.test(entry.name) &&
        !entry.name.startsWith(".") &&
        !entry.name.includes("spec") &&
        !entry.name.includes("test") &&
        !entry.name.includes("config")
      ) {
        files.push(fullPath)
      }
    }
  }

  walk(dir)
  return files
}

// --------------------------------------------------
// ENGINE ENTRY POINT
// --------------------------------------------------

export async function runEngine(
  targetPath: string,
  debug: boolean,
  format: OutputFormat = "text",
  exclude: string[] = []
) {
  const logger = new Logger({
    debug,
    timestamps: true,
    color: true
  })

  logger.info("Starting VulnGuard v2")
  logger.info(`Target: ${targetPath}`)
  logger.info("Scanning project...")

  const stats = fs.statSync(targetPath)

  const files = stats.isFile()
    ? [targetPath]
    : collectFiles(targetPath, logger, exclude)

  logger.info(`Collected ${files.length} files`)
  logger.info("Building global route map...")

  const routeMap = buildRouteMap(targetPath)

  logger.debug("Global Route Map:")
  logger.debug(JSON.stringify(routeMap, null, 2))

  logger.info("Running taint analysis...")

  const allFindings: Finding[] = []

  // --------------------------------------------------
  // File Analysis Loop
  // --------------------------------------------------

  for (const filePath of files) {
    logger.debug(`Analyzing: ${filePath}`)

    try {
      // ----------------------------------------
      // Normalize global routes to RouteDefinition[]
      // ----------------------------------------

      const rawGlobalRoutes = routeMap[filePath] || []

      const globalRoutes: RouteDefinition[] = rawGlobalRoutes.map(
        (r: any) => ({
          file: filePath,
          method: r.method,
          path: r.path,
          startLine: 0 // global routes don't have exact AST location
        })
      )

      if (debug && globalRoutes.length > 0) {
        logger.debug(`Global routes for ${filePath}:`)
        logger.debug(JSON.stringify(globalRoutes, null, 2))
      }

      // ----------------------------------------
      // Extract local AST-based routes
      // ----------------------------------------

      const localRoutes = extractRoutes(filePath)

      if (debug && localRoutes.length > 0) {
        logger.debug(`Local routes for ${filePath}:`)
        logger.debug(JSON.stringify(localRoutes, null, 2))
      }

      // ----------------------------------------
      // Merge route contexts (strict type-safe)
      // ----------------------------------------

      const routes: RouteDefinition[] = [
        ...globalRoutes,
        ...localRoutes
      ]

      // ----------------------------------------
      // Run taint engine
      // ----------------------------------------

      const findings = await runTaintAnalysis(
        filePath,
        routes
      )

      if (findings && findings.length > 0) {
        allFindings.push(...findings)
      }

    } catch (err: any) {
      logger.debug(`Failed to analyze ${filePath}: ${err.message}`)
    }
  }

  logger.info("Generating output...")
  outputResults(allFindings, format)

  logger.info("Scan complete.")
}
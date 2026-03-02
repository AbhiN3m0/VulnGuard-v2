import fs from "fs"
import path from "path"
import { Logger } from "../logger"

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

export function collectFiles(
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
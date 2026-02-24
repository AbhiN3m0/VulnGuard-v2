#!/usr/bin/env node

import path from "path"
import fs from "fs"
import { runEngine } from "@vulnguard/core/engine"
import { OutputFormat } from "@vulnguard/core/types"

// --------------------------------------------------
// CLI Argument Parsing
// --------------------------------------------------

const args = process.argv.slice(2)

function showHelp() {
  console.log(`
VulnGuard v2 - Static Application Security Testing (SAST)

Usage:
  vulnguard <target-path> [options]

Options:
  --debug                Enable debug mode
  --format <type>        Output format: text | json | sarif
  --exclude <dirs>       Comma-separated directories to exclude
  --help                 Show this help message

Examples:
  vulnguard .
  vulnguard ./src --debug
  vulnguard ./project --format json
  vulnguard ./project --format sarif
  vulnguard ./project --exclude test,cypress
`)
}

if (args.includes("--help") || args.length === 0) {
  showHelp()
  process.exit(0)
}

// --------------------------------------------------
// Extract Target Path
// --------------------------------------------------

const targetPathArg = args[0]
const targetPath = path.resolve(process.cwd(), targetPathArg)

if (!fs.existsSync(targetPath)) {
  console.error("❌ Target path does not exist:", targetPath)
  process.exit(1)
}

// --------------------------------------------------
// Debug Flag
// --------------------------------------------------

const debug = args.includes("--debug")

if (debug) {
  process.env.DEBUG = "true"
}

// --------------------------------------------------
// Format Flag
// --------------------------------------------------

let format: OutputFormat = "text"

const formatIndex = args.indexOf("--format")
if (formatIndex !== -1) {
  const value = args[formatIndex + 1]

  if (!value) {
    console.error("❌ --format requires a value: text | json | sarif")
    process.exit(1)
  }

  if (value !== "text" && value !== "json" && value !== "sarif") {
    console.error("❌ Invalid format. Supported: text | json | sarif")
    process.exit(1)
  }

  format = value as OutputFormat
}

// --------------------------------------------------
// Exclude Flag
// --------------------------------------------------

let exclude: string[] = []

const excludeIndex = args.indexOf("--exclude")
if (excludeIndex !== -1) {
  const value = args[excludeIndex + 1]

  if (!value) {
    console.error("❌ --exclude requires comma-separated directories")
    process.exit(1)
  }

  exclude = value.split(",").map(v => v.trim())
}

// --------------------------------------------------
// Execute Engine
// --------------------------------------------------

async function main() {
  try {
    await runEngine(targetPath, debug, format, exclude)
  } catch (error: any) {
    console.error("❌ VulnGuard execution failed:")
    console.error(error.message || error)
    process.exit(1)
  }
}

main()
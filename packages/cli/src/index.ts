#!/usr/bin/env node

import path from "path"
import { Logger } from "@vulnguard/core/logger"
import { buildContext } from "@vulnguard/core/engine/context"
import { runOrchestrator } from "@vulnguard/core/engine/orchestrator"
import { generateOutput } from "@vulnguard/core/output"
import { runExternalVerification } from "@vulnguard/core/engine/externalVerificationEngine"

import {
  OutputFormat,
  Severity,
  Finding
} from "@vulnguard/shared/types"

// ------------------------------------------------------------
// CLI OPTIONS
// ------------------------------------------------------------

interface CLIOptions {
  target: string
  format: OutputFormat
  debug: boolean
  exclude: string[]
  baseUrl?: string
  failOn?: Severity
  verify?: boolean
}

// ------------------------------------------------------------
// ARG PARSER
// ------------------------------------------------------------

function parseArgs(): CLIOptions {

  const args = process.argv.slice(2)

  if (args.length === 0) {
    console.error("❌ Target path required.")
    process.exit(1)
  }

  const target = path.resolve(args[0])

  let format: OutputFormat = "text"
  let debug = false
  let exclude: string[] = []
  let baseUrl: string | undefined
  let failOn: Severity | undefined
  let verify = false

  for (let i = 1; i < args.length; i++) {

    const arg = args[i]

    switch (arg) {

      case "--format":
        format = validateFormat(args[++i])
        break

      case "--debug":
        debug = true
        break

      case "--exclude":
        exclude = args[++i].split(",")
        break

      case "--base-url":
        baseUrl = args[++i]
        break

      case "--fail-on":
        failOn = validateSeverity(args[++i])
        break

      case "--verify":
        verify = true
        break
    }
  }

  return {
    target,
    format,
    debug,
    exclude,
    baseUrl,
    failOn,
    verify
  }
}

// ------------------------------------------------------------
// VALIDATORS
// ------------------------------------------------------------

function validateFormat(value: string): OutputFormat {

  const supported: OutputFormat[] = [
    "text",
    "json",
    "sarif",
    "html",
    "pdf"
  ]

  if (!supported.includes(value as OutputFormat)) {
    console.error(
      `❌ Invalid format. Supported: ${supported.join(" | ")}`
    )
    process.exit(1)
  }

  return value as OutputFormat
}

function validateSeverity(value: string): Severity {

  const allowed: Severity[] = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO"
  ]

  if (!allowed.includes(value as Severity)) {
    console.error(
      `❌ Invalid severity. Supported: ${allowed.join(" | ")}`
    )
    process.exit(1)
  }

  return value as Severity
}

// ------------------------------------------------------------
// CI FAILURE CHECK
// ------------------------------------------------------------

function shouldFail(
  findings: Finding[],
  threshold?: Severity
): boolean {

  if (!threshold) return false

  const order: Record<Severity, number> = {
    CRITICAL: 5,
    HIGH: 4,
    MEDIUM: 3,
    LOW: 2,
    INFO: 1
  }

  const thresholdLevel = order[threshold]

  return findings.some(
    f => order[f.severity] >= thresholdLevel
  )
}

// ------------------------------------------------------------
// MAIN EXECUTION
// ------------------------------------------------------------

async function main() {

  const startTime = Date.now()
  const options = parseArgs()

  const logger = new Logger({
    debug: options.debug
  })

  logger.info("Starting VulnGuard v2")
  logger.info(`Target: ${options.target}`)
  logger.info("Scanning project...")

  const context = buildContext(
    options.target,
    logger,
    options.exclude,
    options.debug,
    options.baseUrl
  )

  const findings = await runOrchestrator(context, logger)

  // 🔥 ACTIVE VERIFICATION (Optional)
  if (options.verify && options.baseUrl) {

    logger.info("Running external verification...")

    await runExternalVerification(
      findings,
      options.baseUrl
    )
  }

  const duration = ((Date.now() - startTime) / 1000).toFixed(2)
  logger.info(`Scan completed in ${duration}s`)

  // CI enforcement
  if (shouldFail(findings, options.failOn)) {
    console.error(
      `❌ CI Failure: Vulnerabilities >= ${options.failOn} detected`
    )
    process.exit(1)
  }

  console.log("")
  await generateOutput(findings, options.format)
}

// ------------------------------------------------------------
// GLOBAL ERROR HANDLER
// ------------------------------------------------------------

main().catch(err => {
  console.error("Fatal error:", err)
  process.exit(1)
})
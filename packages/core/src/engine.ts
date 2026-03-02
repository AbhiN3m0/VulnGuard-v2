import { Logger } from "./logger"
import { generateOutput } from "./output"
import { buildContext } from "./engine/context"
import { runOrchestrator } from "./engine/orchestrator"
import { OutputFormat } from "@vulnguard/shared/types"


export async function runEngine(
  targetPath: string,
  debug: boolean,
  format: OutputFormat = "text",
  exclude: string[] = [],
  baseUrl?: string
) {

  const logger = new Logger({
    debug,
    timestamps: true,
    color: true
  })

  logger.info("Starting VulnGuard v2")
  logger.info(`Target: ${targetPath}`)
  logger.info("Scanning project...")

  const context = buildContext(
    targetPath,
    logger,
    exclude,
    debug,
    baseUrl
  )

  const findings = await runOrchestrator(context, logger)

  logger.info("Generating output...")
  generateOutput(findings, format)

  logger.info("Scan complete.")
}
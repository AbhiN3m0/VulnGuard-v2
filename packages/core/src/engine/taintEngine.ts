import { AnalysisEngine } from "./engineContract"
import { AnalysisContext } from "./context"
import { Logger } from "../logger"
import { Finding } from "@vulnguard/shared/types"
import { runTaintAnalysis } from "@vulnguard/taint-engine/taint"

export class TaintEngine implements AnalysisEngine {

  name = "Taint Engine"

  async run(
    context: AnalysisContext,
    logger: Logger
  ): Promise<Finding[]> {

    logger.info("Running taint analysis...")

    const allFindings: Finding[] = []

    for (const filePath of context.files) {

      if (context.debug) {
        logger.debug(`[${this.name}] Analyzing: ${filePath}`)
      }

      try {

        // 🔥 Pass authoritative RouterGraph
        const findings = runTaintAnalysis(
          filePath,
          context.routerGraph,
          context.baseUrl
        )

        if (context.debug) {
          logger.debug(
            `[${this.name}] Findings in ${filePath}: ${findings.length}`
          )
        }

        if (findings?.length) {
          allFindings.push(...findings)
        }

      } catch (err: any) {

        logger.debug(
          `[${this.name}] Failed to analyze ${filePath}: ${err?.message}`
        )
      }
    }

    if (context.debug) {
      logger.debug(
        `[${this.name}] Total findings: ${allFindings.length}`
      )
    }

    return allFindings
  }
}
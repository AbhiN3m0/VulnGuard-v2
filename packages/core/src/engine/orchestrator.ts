import { Logger } from "../logger"
import { Finding } from "@vulnguard/shared/types"
import { AnalysisContext } from "./context"
import { AnalysisEngine } from "./engineContract"
import { generateOutput } from "@vulnguard/core/output"
import { TaintEngine } from "./taintEngine"
import { PatternEngine } from "./patternEngine"
import { CommandInjectionEngine } from "./commandInjectionEngine"
import { PathTraversalEngine } from "./pathTraversalEngine"
import { SSRFEngine } from "./ssrfEngine"
import { AuthMiddlewareEngine } from "./authMiddlewareEngine"
import { IDOREngine } from "./idorEngine"
import { CryptoEngine } from "./cryptoEngine"
import { buildRouterGraph } from "@vulnguard/framework-express/routerGraphBuilder"
import { resolveRouteInheritance } from "@vulnguard/framework-express/inheritanceResolver"

import { applyAuthClassification } from "@vulnguard/auth-engine/authClassifier"
import { isRouteProtected } from "@vulnguard/auth-engine/routeProtectionAnalyzer"

export async function runOrchestrator(
  context: AnalysisContext,
  logger: Logger
): Promise<Finding[]> {

  const engines: AnalysisEngine[] = [
    new TaintEngine(),
    new PatternEngine(),
    new CommandInjectionEngine(),
    new PathTraversalEngine(),
    new SSRFEngine(),
    new CryptoEngine(),

    // Access Control
    new IDOREngine(),
    new AuthMiddlewareEngine(),
  ]

  logger.info("Running engines in parallel...")

  const results = await Promise.all(
    engines.map(engine => engine.run(context, logger))
  )

  const allFindings = results.flat()

  // Deduplicate by fingerprint
  const unique = new Map<string, Finding>()

  for (const finding of allFindings) {
    unique.set(finding.fingerprint, finding)
  }

  return Array.from(unique.values())
}
// packages/core/src/engine/authMiddlewareEngine.ts

import { AnalysisEngine } from "./engineContract"
import { AnalysisContext } from "./context"
import { Logger } from "../logger"
import { Finding, HttpMethod } from "@vulnguard/shared/types"

import { isRouteProtected }
  from "@vulnguard/auth-engine/routeProtectionAnalyzer"

/* ============================================================
   Auth Middleware Engine (Graph-Based + Method Sensitive)
============================================================ */

export class AuthMiddlewareEngine implements AnalysisEngine {

  name = "Auth Middleware Engine"

  async run(
    context: AnalysisContext,
    logger: Logger
  ): Promise<Finding[]> {

    logger.info("Running auth middleware analysis...")

    const findings: Finding[] = []
    const graph = context.routerGraph
    const baseUrl = context.baseUrl

    if (!graph) {
      logger.debug("No router graph found in context.")
      return findings
    }

    for (const router of graph.allRouters) {

      for (const route of router.routes) {

        // Skip protected routes
        if (isRouteProtected(route)) continue

        const line =
          route.handler?.loc?.start?.line ?? 0

        const severity = calculateSeverity(route)
        const cvss = calculateCVSS(route)
        const confidence = calculateConfidence(route)

        const endpoint =
          route.fullPath || route.path

        const method =
          (route.method || "GET").toUpperCase() as HttpMethod

        const finding: Finding = {
          ruleId: "VG-012",
          title: "Route Missing Authentication Middleware",
          description:
            "HTTP route defined without authentication or authorization middleware.",

          file: route.filePath,
          line,

          severity,
          owasp: "A01:2021 Broken Access Control",

          cvssScore: cvss,
          cvssVector:
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",

          fingerprint:
            `${route.filePath}:${endpoint}:${method}:VG-012`,

          confidence,

          route: endpoint,
          isProtectedRoute: false
        }

        // ====================================================
        // 🔥 Attach Manual Verification (Critical Fix)
        // ====================================================

        finding.manualVerification = {
  payload: "Unauthenticated request",
  testHint:
    "Try accessing this route without authentication to validate exposure.",
  endpoint,
  method,
  testUrl:
    endpoint && baseUrl
      ? `${baseUrl.replace(/\/$/, "")}${endpoint}`
      : undefined
}

        findings.push(finding)
      }
    }

    return findings
  }
}

/* ============================================================
   Risk Helpers
============================================================ */

function calculateSeverity(route: any): "LOW" | "MEDIUM" | "HIGH" {

  const path = route.fullPath?.toLowerCase() || ""
  const method = (route.method || "get").toLowerCase()

  const sensitiveKeywords = [
    "admin",
    "user",
    "account",
    "profile",
    "delete",
    "update",
    "password",
    "settings"
  ]

  const isSensitivePath =
    sensitiveKeywords.some(k => path.includes(k))

  const methodRiskBoost =
    method === "delete" ? 2 :
    method === "put"    ? 1.5 :
    method === "post"   ? 1 :
    method === "patch"  ? 1 :
    0

  if (isSensitivePath && methodRiskBoost >= 1.5)
    return "HIGH"

  if (isSensitivePath || methodRiskBoost >= 1)
    return "MEDIUM"

  return "LOW"
}

function calculateCVSS(route: any): number {

  const severity = calculateSeverity(route)
  const method = (route.method || "get").toLowerCase()

  let base =
    severity === "HIGH" ? 8.2 :
    severity === "MEDIUM" ? 6.5 :
    4.3

  if (method === "delete") base += 0.8
  if (method === "put") base += 0.5
  if (method === "post") base += 0.3

  return Number(Math.min(base, 9.5).toFixed(1))
}

function calculateConfidence(route: any): "LOW" | "MEDIUM" | "HIGH" {

  const totalMiddleware =
    (route.middlewares?.length || 0) +
    (route.inheritedMiddlewares?.length || 0)

  if (totalMiddleware === 0) return "HIGH"

  return "MEDIUM"
}
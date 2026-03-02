// packages/auth-engine/authClassifier.ts

import { MiddlewareNode } from "@vulnguard/framework-express"

/**
 * Classifies a middleware and assigns an authentication confidence score.
 *
 * Score meaning:
 * 1.0  → definite authentication middleware
 * 0.8  → strong auth indicator
 * 0.6  → probable auth enforcement
 * 0.0  → not auth related
 */
export function classifyMiddlewareAuth(middleware: MiddlewareNode): number {
  const name = (middleware.name || "").toLowerCase()

  if (!name) return 0

  /* =========================================================
     DEFINITE AUTH (Very High Confidence)
  ========================================================= */

  if (name.includes("passport")) return 1.0
  if (name.includes("authenticate")) return 1.0
  if (name.includes("expressjwt")) return 1.0
  if (name.includes("keycloak")) return 1.0
  if (name.includes("isauthenticated")) return 1.0
  if (name.includes("isauthorized")) return 1.0
  if (name.includes("denyall")) return 1.0
  if (name.includes("checkaccess")) return 1.0
  if (name.includes("requireauth")) return 1.0
  if (name.includes("requireauthentication")) return 1.0

  /* =========================================================
     STRONG AUTH SIGNALS
  ========================================================= */

  if (name.includes("security")) return 0.9
  if (name.includes("verifytoken")) return 0.9
  if (name.includes("verifyjwt")) return 0.9
  if (name.includes("validateuser")) return 0.8

  /* =========================================================
     JWT / TOKEN Indicators
  ========================================================= */

  if (name.includes("jwt")) return 0.8
  if (name.includes("token")) return 0.7
  if (name.includes("bearer")) return 0.7

  /* =========================================================
     Generic Auth Guards
  ========================================================= */

  if (name.includes("auth")) return 0.7
  if (name.includes("guard")) return 0.6
  if (name.includes("protect")) return 0.6
  if (name.includes("requirelogin")) return 0.6
  if (name.includes("accesscontrol")) return 0.6

  /* =========================================================
     Session-based Indicators
  ========================================================= */

  if (name.includes("session")) return 0.5

  return 0
}

/**
 * Applies classification to a list of middleware nodes.
 * Mutates middleware.authScore.
 */
export function applyAuthClassification(
  middlewares: MiddlewareNode[]
): void {
  middlewares.forEach((m: MiddlewareNode) => {
    m.authScore = classifyMiddlewareAuth(m)
  })
}
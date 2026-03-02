import { Finding } from "@vulnguard/shared/types"

export function calculateEffectiveCVSS(finding: Finding): number {

  const base = finding.cvssScore ?? 0
  const exploit = (finding.aiAnalysis?.exploitabilityScore ?? 0) / 10

  const effective =
    (base * 0.7) +
    (exploit * 0.3)

  return Number(effective.toFixed(1))
}
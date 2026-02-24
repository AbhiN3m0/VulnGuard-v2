import { Finding } from "@vulnguard/shared/types"

export interface AIAnalysis {
  riskScore: number
  exploitability: "LOW" | "MEDIUM" | "HIGH"
  explanation: string
  recommendation: string
}

export function analyzeFinding(finding: Finding): AIAnalysis {

  let riskScore = 50
  let exploitability: "LOW" | "MEDIUM" | "HIGH" = "MEDIUM"

  if (finding.severity === "CRITICAL") {
    riskScore = 90
    exploitability = "HIGH"
  }

  if (finding.ruleId === "VG-001") {
    riskScore = 95
    exploitability = "HIGH"
  }

  if (finding.ruleId === "VG-005") {
    riskScore = 80
    exploitability = "HIGH"
  }

  return {
    riskScore,
    exploitability,
    explanation:
      "User-controlled input reaches a dangerous sink without sanitization. This may allow remote exploitation.",
    recommendation:
      "Validate and sanitize user input. Use parameterized queries or safe APIs."
  }
}
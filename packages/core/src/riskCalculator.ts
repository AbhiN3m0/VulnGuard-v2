import { Finding } from "@vulnguard/shared/types"

export interface ProjectRisk {
  score: number
  grade: string
  totalFindings: number
  breakdown: {
    CRITICAL: number
    HIGH: number
    MEDIUM: number
    LOW: number
    INFO: number
  }
  averageCvss: number
  maxCvss: number
}

export function calculateProjectRisk(findings: Finding[]): ProjectRisk {

  const breakdown = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0
  }

  let totalCvss = 0
  let maxCvss = 0
  let totalWeightedRisk = 0

  findings.forEach(f => {

    // -------------------------
    // Breakdown
    // -------------------------
    if (breakdown[f.severity as keyof typeof breakdown] !== undefined) {
      breakdown[f.severity as keyof typeof breakdown]++
    }

    const cvss = f.cvssScore ?? 0
    totalCvss += cvss
    if (cvss > maxCvss) maxCvss = cvss

    // -------------------------
    // Base severity weight
    // -------------------------
    const baseWeight =
      f.severity === "CRITICAL" ? 10 :
      f.severity === "HIGH"     ? 7  :
      f.severity === "MEDIUM"   ? 4  :
      f.severity === "LOW"      ? 2  :
      0

    // -------------------------
    // Confidence multiplier
    // -------------------------
    const confidenceMultiplier =
      f.confidence === "HIGH"   ? 1.2 :
      f.confidence === "LOW"    ? 0.8 :
      1.0

    totalWeightedRisk += baseWeight * confidenceMultiplier
  })

  const totalFindings = findings.length

  // 🔥 KEY CHANGE: Normalize by project size
  const normalizedRisk =
    totalFindings > 0
      ? totalWeightedRisk / totalFindings
      : 0

  // Scale to 0–100 realistically
  const score = Math.min(100, Math.round(normalizedRisk * 10))

  const grade =
    score >= 80 ? "F" :
    score >= 65 ? "D" :
    score >= 50 ? "C" :
    score >= 35 ? "B" :
    "A"

  const averageCvss =
    totalFindings > 0
      ? Number((totalCvss / totalFindings).toFixed(2))
      : 0

  return {
    score,
    grade,
    totalFindings,
    breakdown,
    averageCvss,
    maxCvss
  }
}
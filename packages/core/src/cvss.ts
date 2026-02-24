// --------------------------------------------------
// Types
// --------------------------------------------------

export interface CVSSMetrics {
  AV: string
  AC: string
  PR: string
  UI: string
  S: string
  C: string
  I: string
  A: string
}

export interface CVSSResult {
  score: number
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
  vectorString: string
}

// --------------------------------------------------
// Main Calculator
// --------------------------------------------------

export function calculateCVSS(metrics: CVSSMetrics): CVSSResult {
  const baseScore = calculateBaseScore(metrics)

  return {
    score: baseScore,
    severity: mapSeverity(baseScore),
    vectorString: buildVectorString(metrics)
  }
}

// --------------------------------------------------
// Vector Builder
// --------------------------------------------------

function buildVectorString(m: CVSSMetrics): string {
  return `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}` +
         `/UI:${m.UI}/S:${m.S}` +
         `/C:${m.C}/I:${m.I}/A:${m.A}`
}

// --------------------------------------------------
// CVSS v3.1 Base Score Calculation
// --------------------------------------------------

function calculateBaseScore(m: CVSSMetrics): number {
  const AV = scoreAV(m.AV)
  const AC = scoreAC(m.AC)
  const PR = scorePR(m.PR)
  const UI = scoreUI(m.UI)
  const S = m.S
  const C = scoreImpact(m.C)
  const I = scoreImpact(m.I)
  const A = scoreImpact(m.A)

  const impact = 1 - (1 - C) * (1 - I) * (1 - A)

  const impactScore =
    S === "U"
      ? 6.42 * impact
      : 7.52 * (impact - 0.029) -
        3.25 * Math.pow(impact - 0.02, 15)

  const exploitability = 8.22 * AV * AC * PR * UI

  let baseScore =
    impactScore <= 0
      ? 0
      : S === "U"
      ? Math.min(impactScore + exploitability, 10)
      : Math.min(1.08 * (impactScore + exploitability), 10)

  return Math.round(baseScore * 10) / 10
}

// --------------------------------------------------
// Metric Scoring Tables
// --------------------------------------------------

function scoreAV(v: string) {
  return { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v] || 0
}

function scoreAC(v: string) {
  return { L: 0.77, H: 0.44 }[v] || 0
}

function scorePR(v: string) {
  return { N: 0.85, L: 0.62, H: 0.27 }[v] || 0
}

function scoreUI(v: string) {
  return { N: 0.85, R: 0.62 }[v] || 0
}

function scoreImpact(v: string) {
  return { H: 0.56, L: 0.22, N: 0 }[v] || 0
}

// --------------------------------------------------
// Severity Mapping
// --------------------------------------------------

function mapSeverity(score: number): "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" {
  if (score >= 9.0) return "CRITICAL"
  if (score >= 7.0) return "HIGH"
  if (score >= 4.0) return "MEDIUM"
  return "LOW"
}
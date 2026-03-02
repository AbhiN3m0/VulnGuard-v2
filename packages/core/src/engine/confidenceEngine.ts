export interface ConfidenceFactors {
  hasTaintFlow: boolean
  sanitized: boolean
  isDirectSource: boolean
  isDynamic: boolean
  sinkCriticality: number   // 1–5
}

export function calculateConfidence(
  factors: ConfidenceFactors
): { level: "INFO" | "LOW" | "MEDIUM" | "HIGH", score: number } {

  let score = 0

  if (factors.hasTaintFlow) score += 40
  if (factors.isDirectSource) score += 20
  if (factors.isDynamic) score += 15
  score += factors.sinkCriticality * 5

  if (factors.sanitized) score -= 50

  if (score >= 70) return { level: "HIGH", score }
  if (score >= 45) return { level: "MEDIUM", score }
  if (score >= 20) return { level: "LOW", score }

  return { level: "INFO", score }
}
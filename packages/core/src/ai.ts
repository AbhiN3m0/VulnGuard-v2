import { Finding, AIAnalysis } from "@vulnguard/shared/types"

export function generateAIAnalysis(finding: Finding): AIAnalysis {
  switch (finding.ruleId) {
    case "VG-001":
      return {
        reasoning:
          "User-controlled input flows into a SQL query without sanitization or parameterization. This may allow attackers to manipulate database queries.",
        exploitability: "HIGH",
        confidence: 90
      }

    case "VG-003":
      return {
        reasoning:
          "User input is passed directly into eval(), which can lead to arbitrary code execution.",
        exploitability: "HIGH",
        confidence: 95
      }

    case "VG-004":
      return {
        reasoning:
          "User-controlled input is rendered in the HTTP response without escaping, enabling potential script injection.",
        exploitability: "HIGH",
        confidence: 85
      }

    case "VG-005":
      return {
        reasoning:
          "User input is used to construct outbound HTTP requests. This may enable SSRF attacks.",
        exploitability: "MEDIUM",
        confidence: 80
      }

    case "VG-006":
      return {
        reasoning:
          "User input is used as a filesystem path without validation, which may allow path traversal.",
        exploitability: "MEDIUM",
        confidence: 85
      }

    default:
      return {
        reasoning:
          "Detected tainted data flow from user input to a sensitive sink.",
        exploitability: "MEDIUM",
        confidence: 60
      }
  }
}
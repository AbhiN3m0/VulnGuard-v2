import { Finding, AIAnalysis } from "@vulnguard/shared/types"

export function generateAIAnalysis(
  finding: Finding
): AIAnalysis {

  switch (finding.ruleId) {

    case "VG-001": // SQL Injection
      return {
        summary:
          "Potential SQL Injection vulnerability detected.",
        exploitabilityScore: 95,
        reasoning:
          "User-controlled input flows directly into a SQL query without parameterization or sanitization. This allows attackers to manipulate query structure.",
        remediationAdvice:
          "Use parameterized queries or ORM query builders. Never concatenate user input into SQL statements."
      }

    case "VG-003": // Dangerous eval
      return {
        summary:
          "User input passed into eval() leading to code execution risk.",
        exploitabilityScore: 98,
        reasoning:
          "eval() executes arbitrary JavaScript. If user input reaches this sink, it enables remote code execution.",
        remediationAdvice:
          "Remove eval() usage. Replace with safe parsing or controlled logic."
      }

    case "VG-004": // XSS
      return {
        summary:
          "Reflected Cross-Site Scripting risk.",
        exploitabilityScore: 85,
        reasoning:
          "User-controlled data is rendered in HTTP response without proper output encoding.",
        remediationAdvice:
          "Escape output using proper templating or encoding libraries."
      }

    case "VG-009": // Path Traversal
      return {
        summary:
          "User-controlled file path reaches filesystem operation.",
        exploitabilityScore: 88,
        reasoning:
          "Unvalidated user input is used as a filesystem path. Attackers may traverse directories to access sensitive files.",
        remediationAdvice:
          "Validate file paths using allow-lists and path normalization. Reject '../' patterns."
      }

    case "VG-010": // SSRF
      return {
        summary:
          "User input used in outbound HTTP request.",
        exploitabilityScore: 82,
        reasoning:
          "User-controlled URL flows into HTTP request function. This may allow internal network scanning or metadata access.",
        remediationAdvice:
          "Validate URLs against allow-lists and block internal/private IP ranges."
      }

    default:
      return {
        summary:
          "Tainted data flow detected.",
        exploitabilityScore: 60,
        reasoning:
          "User input appears to reach a sensitive sink.",
        remediationAdvice:
          "Validate and sanitize all user-controlled inputs."
      }
  }
}
// --------------------------------------------------
// CVSS Types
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

// --------------------------------------------------
// Base Rule (Raw)
// --------------------------------------------------

export interface BaseRule {
  id: string
  title: string
  description: string
  owasp: string
  cwe: string
  sinkType: string
  cvss: CVSSMetrics
}

// --------------------------------------------------
// Final Rule (Derived)
// --------------------------------------------------

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"

export interface Rule extends BaseRule {
  vector: string
  severity: Severity
  cvssScore: number
}

// --------------------------------------------------
// Raw Rule Definitions
// --------------------------------------------------

const baseRules: BaseRule[] = [
  {
    id: "VG-001",
    title: "SQL Injection",
    description: "User-controlled input is used in a SQL query.",
    owasp: "A03:2021 Injection",
    cwe: "CWE-89",
    sinkType: "query",
    cvss: { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H" }
  },
  {
    id: "VG-002",
    title: "Command Injection",
    description: "User input is passed to system command execution.",
    owasp: "A03:2021 Injection",
    cwe: "CWE-78",
    sinkType: "exec",
    cvss: { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H" }
  },
  {
    id: "VG-003",
    title: "Dangerous eval usage",
    description: "User-controlled data passed into eval().",
    owasp: "A03:2021 Injection",
    cwe: "CWE-95",
    sinkType: "eval",
    cvss: { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H" }
  },
  {
    id: "VG-004",
    title: "Cross-Site Scripting (XSS)",
    description: "User input rendered directly in HTTP response.",
    owasp: "A03:2021 Injection",
    cwe: "CWE-79",
    sinkType: "send",
    cvss: { AV: "N", AC: "L", PR: "N", UI: "R", S: "C", C: "L", I: "L", A: "N" }
  },
  {
    id: "VG-005",
    title: "Server-Side Request Forgery (SSRF)",
    description: "User input used in outbound HTTP request.",
    owasp: "A10:2021 SSRF",
    cwe: "CWE-918",
    sinkType: "axios",
    cvss: { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "L", A: "L" }
  },
  {
    id: "VG-006",
    title: "Path Traversal",
    description: "User input used as filesystem path.",
    owasp: "A01:2021 Broken Access Control",
    cwe: "CWE-22",
    sinkType: "readFile",
    cvss: { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "N", A: "N" }
  }
]

// --------------------------------------------------
// Helpers
// --------------------------------------------------

function buildVector(cvss: CVSSMetrics): string {
  return `CVSS:3.1/AV:${cvss.AV}/AC:${cvss.AC}/PR:${cvss.PR}/UI:${cvss.UI}/S:${cvss.S}/C:${cvss.C}/I:${cvss.I}/A:${cvss.A}`
}

function deriveSeverity(cvss: CVSSMetrics): Severity {
  if (cvss.C === "H" && cvss.I === "H") return "CRITICAL"
  if (cvss.C === "H" || cvss.I === "H") return "HIGH"
  if (cvss.C === "L" || cvss.I === "L") return "MEDIUM"
  return "LOW"
}

function approximateScore(severity: Severity): number {
  switch (severity) {
    case "CRITICAL": return 9.8
    case "HIGH": return 7.5
    case "MEDIUM": return 6.0
    default: return 3.5
  }
}

// --------------------------------------------------
// Public API
// --------------------------------------------------

export function getRules(): Rule[] {
  return baseRules.map((rule): Rule => {
    const vector = buildVector(rule.cvss)
    const severity = deriveSeverity(rule.cvss)
    const cvssScore = approximateScore(severity)

    return {
      ...rule,
      vector,
      severity,
      cvssScore
    }
  })
}
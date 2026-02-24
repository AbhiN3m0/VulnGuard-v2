import { Finding } from "@vulnguard/shared/types"
import { OutputFormat } from "./types"

export function outputResults(
  findings: Finding[],
  format: OutputFormat
) {
  if (format === "json") {
    console.log(JSON.stringify(buildJSONOutput(findings), null, 2))
    return
  }

  if (format === "sarif") {
    outputSARIF(findings)
    return
  }

  // Default → text
  outputText(findings)
}

//
// ================= TEXT OUTPUT =================
//

function outputText(findings: Finding[]) {
  if (findings.length === 0) {
    console.log("✅ No vulnerabilities found.")
    return
  }

  let critical = 0
  let high = 0
  let medium = 0
  let low = 0

  console.log("\n================ VULNGUARD RESULTS ================\n")

  for (const finding of findings) {
    console.log(`[${finding.severity}] ${finding.ruleId}`)
    console.log(`File: ${finding.file}`)
    console.log(`Line: ${finding.line}`)
    console.log(`Title: ${finding.title}`)
    console.log(`Description: ${finding.description}`)
    console.log(`OWASP: ${finding.owasp}`)
    console.log(`CVSS: ${finding.cvssScore} (${finding.cvssVector})`)
    console.log("--------------------------------------------------")

    if (finding.manualVerification) {
  console.log("Manual Verification:")

  if (finding.manualVerification.method) {
    console.log(`  Method: ${finding.manualVerification.method}`)
  }

  if (finding.manualVerification.endpoint) {
    console.log(`  Endpoint: ${finding.manualVerification.endpoint}`)
  }

  if (finding.manualVerification.testUrl) {
    console.log(`  Test URL: ${finding.manualVerification.testUrl}`)
  }

  console.log(`  Payload: ${finding.manualVerification.payload}`)
  console.log(`  Hint: ${finding.manualVerification.testHint}`)
  console.log("--------------------------------------------------")
}

    switch (finding.severity.toUpperCase()) {
      case "CRITICAL":
        critical++
        break
      case "HIGH":
        high++
        break
      case "MEDIUM":
        medium++
        break
      case "LOW":
        low++
        break
    }
  }

  const total = findings.length

  console.log("\n================ SUMMARY ===========================")
  console.log(`Total Vulnerabilities : ${total}`)
  console.log(`Critical              : ${critical}`)
  console.log(`High                  : ${high}`)
  console.log(`Medium                : ${medium}`)
  console.log(`Low                   : ${low}`)
  console.log("====================================================\n")
}

//
// ================= JSON OUTPUT =================
//

function buildJSONOutput(findings: Finding[]) {
  const summary = buildSeveritySummary(findings)
  const owaspSummary = buildOWASPSummary(findings)

  return {
    summary,
    owaspSummary,
    findings
  }
}

function buildSeveritySummary(findings: Finding[]) {
  let critical = 0
  let high = 0
  let medium = 0
  let low = 0

  for (const f of findings) {
    switch (f.severity.toUpperCase()) {
      case "CRITICAL":
        critical++
        break
      case "HIGH":
        high++
        break
      case "MEDIUM":
        medium++
        break
      case "LOW":
        low++
        break
    }
  }

  return {
    total: findings.length,
    critical,
    high,
    medium,
    low
  }
}

function buildOWASPSummary(findings: Finding[]) {
  const summary: Record<string, number> = {}

  for (const f of findings) {
    summary[f.owasp] = (summary[f.owasp] || 0) + 1
  }

  return summary
}

//
// ================= SARIF OUTPUT =================
//

function outputSARIF(findings: Finding[]) {
  const uniqueRules = new Map()

  for (const f of findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        properties: {
          severity: f.severity,
          owasp: f.owasp,
          cvssScore: f.cvssScore,
          cvssVector: f.cvssVector
        }
      })
    }
  }

  const sarif = {
    version: "2.1.0",
    $schema:
      "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "VulnGuard",
            informationUri: "https://vulnguard.io",
            rules: Array.from(uniqueRules.values())
          }
        },
        results: findings.map(f => ({
          ruleId: f.ruleId,
          level: mapSeverityToSARIF(f.severity),
          message: { text: f.description },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  }

  console.log(JSON.stringify(sarif, null, 2))
}

function mapSeverityToSARIF(severity: string) {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
    case "HIGH":
      return "error"
    case "MEDIUM":
      return "warning"
    case "LOW":
      return "note"
    default:
      return "warning"
  }
}
import { Finding } from "@vulnguard/shared/types"
import { calculateProjectRisk } from "./riskCalculator"

export async function generateOutput(
  findings: Finding[],
  format: string
) {

  if (format !== "text") {
    console.log("Only text format implemented in this version.")
    return
  }

  const grouped = groupBySeverity(findings)

  console.log("=========== VULNGUARD REPORT ===========\n")

  for (const severity of Object.keys(grouped)) {

    const list = grouped[severity]

    if (!list || list.length === 0) continue

    console.log(`=== ${severity} (${list.length}) ===\n`)

    for (const finding of list) {

      console.log(`[${finding.ruleId}] ${finding.title}`)
      console.log(`  File: ${finding.file}:${finding.line}`)
      console.log(`  Base CVSS: ${finding.cvssScore ?? "N/A"}`)

      if (finding.cvssVector)
        console.log(`  CVSS Vector: ${finding.cvssVector}`)

      if (finding.confidence)
        console.log(`  Confidence: ${finding.confidence}`)

      if (finding.aiAnalysis?.exploitabilityScore !== undefined)
        console.log(
          `  Exploitability: ${finding.aiAnalysis.exploitabilityScore}`
        )

      // ------------------------------------------------------------
      // Manual Verification Section
      // ------------------------------------------------------------

      if (finding.manualVerification) {

        const mv = finding.manualVerification

        console.log("  --- Manual Verification ---")

        if (mv.method)
          console.log(`  Method: ${mv.method}`)

        if (mv.endpoint)
          console.log(`  Endpoint: ${mv.endpoint}`)

        if (mv.testUrl)
          console.log(`  Test URL: ${mv.testUrl}`)

        if (mv.payload)
          console.log(`  Payload: ${mv.payload}`)

        if (mv.testHint)
          console.log(`  Hint: ${mv.testHint}`)
      }

      // ------------------------------------------------------------
      // External Verification Section
      // ------------------------------------------------------------

      if (finding.externalVerification?.tested) {

        const ev = finding.externalVerification

        console.log("  --- External Verification ---")

        console.log(`  Tested: YES`)
        console.log(`  Status: ${ev.status ?? "N/A"}`)

        if (ev.responseTimeMs !== undefined)
          console.log(`  Response Time: ${ev.responseTimeMs} ms`)

        console.log(`  Reachable: ${ev.reachable ?? false}`)
        console.log(`  Auth Required: ${ev.authRequired ?? false}`)
        console.log(`  Verified: ${ev.verified ?? false}`)

        if (ev.error)
          console.log(`  Error: ${ev.error}`)
      }

      console.log("")
    }
  }

  printSummary(findings)
}

// ------------------------------------------------------------
// Helpers
// ------------------------------------------------------------

function groupBySeverity(findings: Finding[]) {

  const groups: Record<string, Finding[]> = {
    CRITICAL: [],
    HIGH: [],
    MEDIUM: [],
    LOW: [],
    INFO: []
  }

  findings.forEach(f => {
    groups[f.severity]?.push(f)
  })

  return groups
}

function printSummary(findings: Finding[]) {

  const risk = calculateProjectRisk(findings)

  console.log("============= FINAL SUMMARY ===========\n")

  console.log(`Total Vulnerabilities : ${risk.totalFindings}`)
  console.log(`Critical              : ${risk.breakdown.CRITICAL}`)
  console.log(`High                  : ${risk.breakdown.HIGH}`)
  console.log(`Medium                : ${risk.breakdown.MEDIUM}`)
  console.log(`Low                   : ${risk.breakdown.LOW}`)
  console.log(`Info                  : ${risk.breakdown.INFO}`)

  console.log("\n----------------------------------------")

  console.log(`Risk Score            : ${risk.score}/100`)
  console.log(`Risk Grade            : ${risk.grade}`)
  console.log(`Average CVSS          : ${risk.averageCvss}`)
  console.log(`Highest CVSS          : ${risk.maxCvss}`)

  console.log("\n========================================")
}
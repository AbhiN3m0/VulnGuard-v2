import fs from "fs"

export interface Finding {
  ruleId: string
  title: string
  severity: string
  description: string
  file: string
  line: number
  fingerprint: string
}

export function exportSARIF(findings: Finding[], outputPath: string) {

  const sarif = {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "VulnGuard",
            informationUri: "https://github.com/your-org/vulnguard",
            rules: findings.map(f => ({
              id: f.ruleId,
              name: f.title,
              shortDescription: { text: f.title },
              fullDescription: { text: f.description },
              defaultConfiguration: {
                level: mapSeverity(f.severity)
              }
            }))
          }
        },
        results: findings.map(f => ({
          ruleId: f.ruleId,
          message: { text: f.description },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line }
              }
            }
          ],
          partialFingerprints: {
            primaryLocationLineHash: f.fingerprint
          }
        }))
      }
    ]
  }

  fs.writeFileSync(outputPath, JSON.stringify(sarif, null, 2))
}

function mapSeverity(sev: string) {
  if (sev === "CRITICAL") return "error"
  if (sev === "HIGH") return "error"
  if (sev === "MEDIUM") return "warning"
  return "note"
}
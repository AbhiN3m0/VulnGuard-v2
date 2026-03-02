import fs from "fs"
import { Finding } from "@vulnguard/shared/types"

export function generateJSONReport(
  findings: Finding[],
  outputPath: string
) {
  const data = {
    generatedAt: new Date().toISOString(),
    total: findings.length,
    findings
  }

  fs.writeFileSync(
    outputPath,
    JSON.stringify(data, null, 2)
  )
}
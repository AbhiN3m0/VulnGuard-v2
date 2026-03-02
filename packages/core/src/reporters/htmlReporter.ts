import fs from "fs"
import { Finding } from "@vulnguard/shared/types"

export function generateHTMLReport(
  findings: Finding[],
  outputPath: string
) {

  const rows = findings.map(f => `
    <tr>
      <td>${f.ruleId}</td>
      <td>${f.severity}</td>
      <td>${f.confidence ?? "N/A"}</td>
      <td>${f.file}</td>
      <td>${f.line}</td>
      <td>${f.title}</td>
    </tr>
  `).join("")

  const html = `
  <html>
  <head>
    <title>VulnGuard Report</title>
    <style>
      body { font-family: Arial; padding: 20px; }
      table { border-collapse: collapse; width: 100%; }
      th, td { border: 1px solid #ddd; padding: 8px; }
      th { background-color: #333; color: white; }
      .CRITICAL { color: red; font-weight: bold; }
      .HIGH { color: darkorange; }
      .MEDIUM { color: goldenrod; }
    </style>
  </head>
  <body>
    <h1>VulnGuard Security Report</h1>
    <p>Total Findings: ${findings.length}</p>
    <table>
      <thead>
        <tr>
          <th>Rule</th>
          <th>Severity</th>
          <th>Confidence</th>
          <th>File</th>
          <th>Line</th>
          <th>Title</th>
        </tr>
      </thead>
      <tbody>
        ${rows}
      </tbody>
    </table>
  </body>
  </html>
  `

  fs.writeFileSync(outputPath, html)
}
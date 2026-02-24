// ------------------------------------------------------------
// Shared Domain Types
// ------------------------------------------------------------

export type OutputFormat = "text" | "json" | "sarif"

export type HttpMethod =
  | "GET"
  | "POST"
  | "PUT"
  | "DELETE"
  | "PATCH"

export interface ManualVerification {
  payload: string
  testHint: string
  endpoint?: string
  method?: HttpMethod
  testUrl?: string
}

export interface Finding {
  ruleId: string
  title: string
  description: string
  file: string
  line: number
  severity: string
  owasp?: string
  cvssScore?: number
  cvssVector?: string
  fingerprint: string
  manualVerification?: ManualVerification
  aiAnalysis?: string
}
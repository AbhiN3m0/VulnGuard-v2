// --------------------------------------------------
// HTTP Method (Shared Domain Primitive)
// --------------------------------------------------

export type HttpMethod =
  | "GET"
  | "POST"
  | "PUT"
  | "DELETE"
  | "PATCH"


// --------------------------------------------------
// Severity
// --------------------------------------------------

export type Severity =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"


// --------------------------------------------------
// Manual Verification Block
// --------------------------------------------------

export interface ManualVerification {
  payload: string
  testHint: string
  endpoint?: string
  method?: HttpMethod
  testUrl?: string
}


// --------------------------------------------------
// AI Analysis Block
// --------------------------------------------------

export interface AIAnalysis {
  reasoning: string
  exploitability: "LOW" | "MEDIUM" | "HIGH"
  confidence: number
}


// --------------------------------------------------
// Finding Interface (Single Source of Truth)
// --------------------------------------------------

export interface Finding {
  ruleId: string
  title: string
  description: string
  severity: Severity
  file: string
  line: number
  fingerprint: string
  cvssScore: number
  cvssVector: string
  owasp: string

  manualVerification?: ManualVerification
  aiAnalysis?: AIAnalysis
}
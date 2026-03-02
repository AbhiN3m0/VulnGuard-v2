import { SeverityRank } from "@vulnguard/shared/severityRank"

// ------------------------------------------------------------
// Shared Domain Types (Single Source of Truth)
// ------------------------------------------------------------

// ------------------------------------------------------------
// Output Format
// ------------------------------------------------------------

export type OutputFormat =
  | "text"
  | "json"
  | "sarif"
  | "html"
  | "pdf"

// ------------------------------------------------------------
// HTTP Method
// ------------------------------------------------------------

export type HttpMethod =
  | "GET"
  | "POST"
  | "PUT"
  | "DELETE"
  | "PATCH"

// ------------------------------------------------------------
// Severity
// ------------------------------------------------------------

export type Severity =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INFO"

// ------------------------------------------------------------
// Confidence
// ------------------------------------------------------------

export type Confidence =
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INFO"

// ------------------------------------------------------------
// Manual Verification
// ------------------------------------------------------------

export interface ManualVerification {
  payload: string
  testHint: string
  endpoint?: string
  method?: HttpMethod
  testUrl?: string
}

// ------------------------------------------------------------
// External Verification (Runtime Validation)
// ------------------------------------------------------------

export interface ExternalVerificationResult {
  tested: boolean
  status?: number
  responseTimeMs?: number
  authRequired?: boolean
  reachable?: boolean
  verified?: boolean
  error?: string
}

// ------------------------------------------------------------
// AI Analysis Block
// ------------------------------------------------------------

export interface AIAnalysis {
  summary?: string
  exploitabilityScore: number
  reasoning?: string
  remediationAdvice?: string
}

// ------------------------------------------------------------
// Finding (Core Domain Object)
// ------------------------------------------------------------

export interface Finding {
  ruleId: string
  title: string
  description: string

  file: string
  line: number

  severity: Severity

  owasp?: string

  cvssScore?: number
  cvssVector?: string

  fingerprint: string

  confidence?: Confidence
  confidenceScore?: number

  manualVerification?: ManualVerification
  aiAnalysis?: AIAnalysis

  // 🔐 Auth-aware metadata
  route?: string
  isProtectedRoute?: boolean

  // 🌐 Runtime verification metadata
  externalVerification?: ExternalVerificationResult
}

// ------------------------------------------------------------
// Risk Breakdown Structure
// ------------------------------------------------------------

export interface RiskBreakdown {
  CRITICAL: number
  HIGH: number
  MEDIUM: number
  LOW: number
  INFO: number
}

// ------------------------------------------------------------
// Project Risk Result
// ------------------------------------------------------------

export interface ProjectRisk {
  score: number
  grade: string
  totalFindings: number
  averageCvss: number
  maxCvss: number
  breakdown: RiskBreakdown
}
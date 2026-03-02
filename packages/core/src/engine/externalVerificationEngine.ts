import axios, { AxiosRequestConfig } from "axios"
import type { Finding, HttpMethod } from "@vulnguard/shared/types"

// ------------------------------------------------------------
// Configuration
// ------------------------------------------------------------

const REQUEST_TIMEOUT_MS = 4000
const MAX_CONCURRENT_REQUESTS = 5

// Toggle this to true for debugging
const DEBUG_VERIFICATION = true

function debug(...args: any[]) {
  if (DEBUG_VERIFICATION) {
    console.log("[VERIFY DEBUG]", ...args)
  }
}

// ------------------------------------------------------------
// External Verification Engine
// ------------------------------------------------------------

export async function runExternalVerification(
  findings: Finding[],
  baseUrl: string
): Promise<void> {

  const normalizedBase = baseUrl.replace(/\/$/, "")
  const uniqueTargets = new Set<string>()
  const tasks: (() => Promise<void>)[] = []

  debug("Base URL:", normalizedBase)
  debug("Total findings received:", findings.length)

  for (const finding of findings) {

    debug("Checking finding:", finding.ruleId)
    debug("Manual verification object:", finding.manualVerification)

    const endpoint = finding.manualVerification?.endpoint
    const method = finding.manualVerification?.method ?? "GET"

    if (!endpoint) {
      debug("❌ Skipping — no endpoint resolved")
      continue
    }

    const url = `${normalizedBase}${endpoint}`
    const key = `${method}:${url}`

    debug("Resolved endpoint:", endpoint)
    debug("Resolved URL:", url)

    // Avoid duplicate hits
    if (uniqueTargets.has(key)) {
      debug("⚠️ Skipping duplicate:", key)
      continue
    }

    uniqueTargets.add(key)

    tasks.push(async () => {
      await verifySingleFinding(finding, url, method)
    })
  }

  debug("Total unique endpoints to verify:", tasks.length)

  // Execute in batches
  await runWithConcurrencyLimit(tasks, MAX_CONCURRENT_REQUESTS)
}

// ------------------------------------------------------------
// Single Verification
// ------------------------------------------------------------

async function verifySingleFinding(
  finding: Finding,
  url: string,
  method: HttpMethod
): Promise<void> {

  const start = Date.now()

  const config: AxiosRequestConfig = {
    method,
    url,
    timeout: REQUEST_TIMEOUT_MS,
    validateStatus: () => true
  }

  debug("Sending request:", method, url)

  try {

    const response = await axios(config)
    const duration = Date.now() - start
    const status = response.status

    debug("Response:", status, "Duration:", duration)

    finding.externalVerification = {
      tested: true,
      status,
      responseTimeMs: duration,
      reachable: status < 500,
      authRequired: status === 401 || status === 403,
      verified: status >= 200 && status < 300
    }

  } catch (error) {

    debug("Request failed:", error)

    finding.externalVerification = {
      tested: true,
      reachable: false,
      verified: false,
      error: error instanceof Error ? error.message : "Unknown error"
    }
  }
}

// ------------------------------------------------------------
// Concurrency Limiter
// ------------------------------------------------------------

async function runWithConcurrencyLimit(
  tasks: (() => Promise<void>)[],
  limit: number
): Promise<void> {

  const executing: Promise<void>[] = []

  for (const task of tasks) {

    const p = task().then(() => {
      executing.splice(executing.indexOf(p), 1)
    })

    executing.push(p)

    if (executing.length >= limit) {
      await Promise.race(executing)
    }
  }

  await Promise.all(executing)
}
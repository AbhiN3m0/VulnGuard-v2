import fs from "fs"
import path from "path"

export interface RuleDefinition {
  id: string
  title: string
  description: string
  owasp: string
  sinkType: string
  cvss: {
    AV: "N" | "A" | "L" | "P"
    AC: "L" | "H"
    PR: "N" | "L" | "H"
    UI: "N" | "R"
    S: "U" | "C"
    C: "H" | "L" | "N"
    I: "H" | "L" | "N"
    A: "H" | "L" | "N"
  }
  pocTemplate?: any
}

export function loadRules(): RuleDefinition[] {
  const rulesPath = path.resolve(process.cwd(), "rules", "rules.json")

  if (!fs.existsSync(rulesPath)) {
    throw new Error("rules/rules.json not found")
  }

  const raw = fs.readFileSync(rulesPath, "utf-8")
  const parsed = JSON.parse(raw)

  if (!parsed.rules || !Array.isArray(parsed.rules)) {
    throw new Error("Invalid rules.json format")
  }

  return parsed.rules
}
import fs from "fs"

export function loadConfig() {
  if (!fs.existsSync("vulnguard.config.json")) {
    return null
  }

  return JSON.parse(fs.readFileSync("vulnguard.config.json", "utf-8"))
}
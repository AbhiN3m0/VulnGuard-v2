import fs from "fs"
import crypto from "crypto"
import path from "path"

const CACHE_PATH = path.resolve(
  __dirname,
  "../../../.vulnguard-cache.json"
)

interface CacheEntry {
  hash: string
  findings: any[]
}

type CacheStore = Record<string, CacheEntry>

function hashContent(content: string): string {
  return crypto
    .createHash("sha256")
    .update(content)
    .digest("hex")
}

export function loadCache(): CacheStore {
  if (!fs.existsSync(CACHE_PATH)) return {}
  return JSON.parse(fs.readFileSync(CACHE_PATH, "utf-8"))
}

export function saveCache(store: CacheStore) {
  fs.writeFileSync(CACHE_PATH, JSON.stringify(store, null, 2))
}

export function getFileHash(content: string) {
  return hashContent(content)
}
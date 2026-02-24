import crypto from "crypto"

export function generateFingerprint(
  ruleId: string,
  file: string,
  line: number
): string {

  const data = `${ruleId}:${file}:${line}`

  return crypto
    .createHash("sha256")
    .update(data)
    .digest("hex")
}
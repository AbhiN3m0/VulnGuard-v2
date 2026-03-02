import crypto from "crypto"
import { Finding, Severity } from "@vulnguard/shared/types"
import { AnalysisEngine } from "./engineContract"

export class CryptoEngine implements AnalysisEngine {

  name = "Crypto Analysis"

  async run(context: any, logger: any): Promise<Finding[]> {

    const findings: Finding[] = []

    logger?.info("Running crypto analysis...")

    if (!context?.files || !Array.isArray(context.files)) {
      logger?.warn("CryptoEngine: No files found in context.")
      return findings
    }

    for (const file of context.files) {

      // Defensive file extraction (aligns with unknown file structure)
      const filePath: string | undefined =
        file?.path ||
        file?.filePath ||
        file?.name ||
        file?.filename

      const content: string | undefined =
        file?.content ||
        file?.source ||
        file?.code

      if (!filePath || !content) continue

      if (
        !filePath.endsWith(".ts") &&
        !filePath.endsWith(".js")
      ) continue

      // =====================================================
      // 1️⃣ Weak Hash Algorithms (MD5 / SHA1)
      // =====================================================

      if (/createHash\(["'`](md5|sha1)["'`]\)/i.test(content)) {

        findings.push(this.createFinding(
          filePath,
          "Use of Weak Hash Algorithm (MD5/SHA1)",
          "Weak cryptographic hash function detected. MD5 and SHA1 are considered broken and insecure.",
          "A02:2021 Cryptographic Failures",
          "HIGH",
          8.2,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        ))
      }

      // =====================================================
      // 2️⃣ Weak Cipher (DES / RC4)
      // =====================================================

      if (/createCipher\(["'`](des|rc4)["'`]/i.test(content)) {

        findings.push(this.createFinding(
          filePath,
          "Weak Cipher Algorithm (DES/RC4)",
          "Insecure encryption algorithm detected. DES and RC4 are deprecated and vulnerable.",
          "A02:2021 Cryptographic Failures",
          "CRITICAL",
          9.1,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        ))
      }

      // =====================================================
      // 3️⃣ Insecure Random
      // =====================================================

      if (/Math\.random\(\)/.test(content)) {

        findings.push(this.createFinding(
          filePath,
          "Insecure Random Number Generation",
          "Math.random() is not cryptographically secure. Use crypto.randomBytes() instead.",
          "A02:2021 Cryptographic Failures",
          "MEDIUM",
          6.5,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
        ))
      }

      // =====================================================
      // 4️⃣ Hardcoded Secrets
      // =====================================================

      if (/(secret|password|apiKey|token)\s*=\s*["'`][^"'`]{6,}["'`]/i.test(content)) {

        findings.push(this.createFinding(
          filePath,
          "Hardcoded Secret Detected",
          "Hardcoded credentials or secrets found in source code.",
          "A02:2021 Cryptographic Failures",
          "CRITICAL",
          9.8,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        ))
      }

      // =====================================================
      // 5️⃣ JWT Decode Without Verification
      // =====================================================

      if (/jwt\.decode\(/.test(content) &&
          !/jwt\.verify\(/.test(content)) {

        findings.push(this.createFinding(
          filePath,
          "JWT Decoded Without Signature Verification",
          "JWT token decoded without verifying its signature. This may allow token forgery.",
          "A02:2021 Cryptographic Failures",
          "HIGH",
          8.0,
          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        ))
      }
    }

    return findings
  }

  // =====================================================
  // Finding Builder
  // =====================================================

  private createFinding(
    file: string,
    title: string,
    description: string,
    owasp: string,
    severity: Severity,
    cvssScore: number,
    cvssVector: string
  ): Finding {

    const fingerprint = crypto
      .createHash("sha256")
      .update(file + title)
      .digest("hex")

    return {
      ruleId: "VG-A02-CRYPTO",
      title,
      description,
      file,
      line: 1,
      severity,
      owasp,
      cvssScore,
      cvssVector,
      confidence: "HIGH",
      fingerprint
    }
  }
}
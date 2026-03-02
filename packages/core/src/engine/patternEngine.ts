import { AnalysisEngine } from "./engineContract"
import { AnalysisContext } from "./context"
import { Logger } from "../logger"
import { Finding } from "@vulnguard/shared/types"
import fs from "fs"

export class PatternEngine implements AnalysisEngine {

  name = "Pattern Engine"

  async run(
    context: AnalysisContext,
    logger: Logger
  ): Promise<Finding[]> {

    logger.info("Running pattern analysis...")

    const findings: Finding[] = []

    for (const filePath of context.files) {

      try {

        const content = fs.readFileSync(filePath, "utf-8")

        const hardcodedPasswordRegex =
          /(password|pwd)\s*===?\s*["'`][^"'`]+["'`]/gi

        const match = content.match(hardcodedPasswordRegex)

        // Only flag once per file
        if (match) {

          const lineNumber =
            content.substring(0, content.indexOf(match[0]))
              .split("\n").length

          const fingerprint =
            `${filePath}:VG-007`

          findings.push({
            ruleId: "VG-007",
            title: "Hardcoded Password Comparison",
            description:
              "A hardcoded password value is being compared directly in code. This can lead to credential exposure and authentication bypass.",
            severity: "HIGH",
            file: filePath,
            line: lineNumber,
            fingerprint,
            cvssScore: 7.5,
            cvssVector:
              "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            owasp:
              "A07:2021 Identification and Authentication Failures",
            manualVerification: {
              payload:
                "Attempt authentication using the hardcoded password value.",
              testHint:
                "Search for hardcoded credential values in source code and test login flows."
            }
          })
        }

      } catch (err: any) {
        logger.debug(
          `Pattern scan failed for ${filePath}: ${err.message}`
        )
      }
    }

    return findings
  }
}
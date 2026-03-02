import { AnalysisContext } from "./context"
import { Finding } from "@vulnguard/shared/types"
import { Logger } from "../logger"

export interface AnalysisEngine {
  name: string
  run(context: AnalysisContext, logger: Logger): Promise<Finding[]>
}

// packages/core/src/logger.ts

type LogLevel = "INFO" | "DEBUG" | "WARN" | "ERROR"

interface LoggerOptions {
  debug?: boolean
  timestamps?: boolean
  color?: boolean
}

export class Logger {
  private debugEnabled: boolean
  private timestamps: boolean
  private color: boolean

  constructor(options?: LoggerOptions) {
    this.debugEnabled = options?.debug ?? false
    this.timestamps = options?.timestamps ?? true
    this.color = options?.color ?? true
  }

  // --------------------------------------------------
  // Public Methods
  // --------------------------------------------------

  info(message: string, meta?: unknown) {
    this.log("INFO", message, meta)
  }

  debug(message: string, meta?: unknown) {
    if (!this.debugEnabled) return
    this.log("DEBUG", message, meta)
  }

  warn(message: string, meta?: unknown) {
    this.log("WARN", message, meta)
  }

  error(message: string, meta?: unknown) {
    this.log("ERROR", message, meta)
  }

  // --------------------------------------------------
  // Core Log Handler
  // --------------------------------------------------

  private log(level: LogLevel, message: string, meta?: unknown) {
    const timestamp = this.timestamps
      ? `[${new Date().toISOString()}] `
      : ""

    const formattedLevel = this.color
      ? this.colorize(level)
      : `[${level}]`

    const baseMessage = `${timestamp}${formattedLevel} ${message}`

    if (meta) {
      console.log(baseMessage, meta)
    } else {
      console.log(baseMessage)
    }
  }

  // --------------------------------------------------
  // Colorizer (ANSI)
  // --------------------------------------------------

  private colorize(level: LogLevel): string {
    const reset = "\x1b[0m"

    const colors: Record<LogLevel, string> = {
      INFO: "\x1b[36m",    // Cyan
      DEBUG: "\x1b[90m",   // Gray
      WARN: "\x1b[33m",    // Yellow
      ERROR: "\x1b[31m"    // Red
    }

    return `${colors[level]}[${level}]${reset}`
  }
}
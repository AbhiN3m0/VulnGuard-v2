import * as t from "@babel/types"

export type TaintStatus =
  | "TAINTED"
  | "SANITIZED"

export class TaintTracker {

  private taintedVars = new Set<string>()
  private sanitizedVars = new Set<string>()

  // -----------------------------
  // SOURCE DETECTION
  // -----------------------------

  isSource(node: t.Node): boolean {
    if (!t.isMemberExpression(node)) return false

    if (
      t.isIdentifier(node.object) &&
      node.object.name === "req"
    ) {
      return true
    }

    return false
  }

  // -----------------------------
  // SANITIZER DETECTION
  // -----------------------------

  isSanitizerCall(node: t.Node): boolean {

    if (!t.isCallExpression(node)) return false

    const callee = node.callee

    if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
      const method = callee.property.name

      const knownSanitizers = [
        "normalize",
        "resolve",
        "escape",
        "encodeURI",
        "encodeURIComponent"
      ]

      return knownSanitizers.includes(method)
    }

    return false
  }

  markTainted(varName: string) {
    this.taintedVars.add(varName)
  }

  markSanitized(varName: string) {
    this.sanitizedVars.add(varName)
  }

  isTainted(varName: string): boolean {
    return this.taintedVars.has(varName)
  }

  isSanitized(varName: string): boolean {
    return this.sanitizedVars.has(varName)
  }

  // -----------------------------
  // TAINT PROPAGATION
  // -----------------------------

  containsTaint(node: t.Node | null | undefined): boolean {
    if (!node) return false

    if (t.isIdentifier(node)) {
      return this.isTainted(node.name)
    }

    if (t.isMemberExpression(node)) {
      if (this.isSource(node)) return true
      return this.containsTaint(node.object)
    }

    if (t.isBinaryExpression(node)) {
      return (
        this.containsTaint(node.left) ||
        this.containsTaint(node.right)
      )
    }

    if (t.isTemplateLiteral(node)) {
      return node.expressions.some(expr =>
        this.containsTaint(expr)
      )
    }

    if (t.isCallExpression(node)) {
      return node.arguments.some(arg =>
        this.containsTaint(arg)
      )
    }

    return false
  }
}
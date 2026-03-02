import fs from "fs"
import path from "path"
import { parse, TSESTree } from "@typescript-eslint/typescript-estree"

export interface MountDefinition {
  basePath: string
  routerVar: string
}

export function extractMounts(filePath: string): MountDefinition[] {
  const mounts: MountDefinition[] = []

  const code = fs.readFileSync(filePath, "utf-8")

  const ast = parse(code, {
    loc: true,
    sourceType: "module",
    ecmaVersion: "latest"
  })

  function traverse(node: TSESTree.Node | null | undefined): void {
    if (!node) return

    if (
      node.type === "CallExpression" &&
      node.callee.type === "MemberExpression" &&
      node.callee.property.type === "Identifier" &&
      node.callee.property.name === "use"
    ) {
      const args = node.arguments

      if (
        args.length >= 2 &&
        args[0].type === "Literal" &&
        typeof args[0].value === "string" &&
        args[1].type === "Identifier"
      ) {
        mounts.push({
          basePath: args[0].value,
          routerVar: args[1].name
        })
      }
    }

    for (const key in node) {
      const child = (node as any)[key]

      if (Array.isArray(child)) {
        child.forEach((c) => {
          if (c && typeof c.type === "string") traverse(c)
        })
      } else if (child && typeof child.type === "string") {
        traverse(child)
      }
    }
  }

  traverse(ast)

  return mounts
}
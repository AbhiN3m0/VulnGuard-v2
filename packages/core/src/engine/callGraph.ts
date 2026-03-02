import fs from "fs"
import path from "path"
import { parse } from "@babel/parser"
import traverse from "@babel/traverse"
import * as t from "@babel/types"

export interface CallGraph {
  nodes: Set<string>
  edges: Map<string, Set<string>>
}

/**
 * Build call graph from file content
 */
export function buildCallGraphFromCode(code: string): CallGraph {
  const ast = parse(code, {
    sourceType: "module",
    plugins: ["typescript", "jsx"],
  })

  const nodes = new Set<string>()
  const edges = new Map<string, Set<string>>()

  let currentFunction: string | null = null

  traverse(ast, {
    FunctionDeclaration(path) {
      const name = path.node.id?.name
      if (!name) return

      nodes.add(name)
      currentFunction = name

      path.traverse({
        CallExpression(callPath) {
          if (t.isIdentifier(callPath.node.callee)) {
            const calledName = callPath.node.callee.name
            nodes.add(calledName)

            if (!edges.has(name)) {
              edges.set(name, new Set())
            }

            edges.get(name)!.add(calledName)
          }
        },
      })

      currentFunction = null
    },

    VariableDeclarator(path) {
      if (
        t.isIdentifier(path.node.id) &&
        (t.isArrowFunctionExpression(path.node.init) ||
          t.isFunctionExpression(path.node.init))
      ) {
        const name = path.node.id.name
        nodes.add(name)

        path.traverse({
          CallExpression(callPath) {
            if (t.isIdentifier(callPath.node.callee)) {
              const calledName = callPath.node.callee.name
              nodes.add(calledName)

              if (!edges.has(name)) {
                edges.set(name, new Set())
              }

              edges.get(name)!.add(calledName)
            }
          },
        })
      }
    },
  })

  return { nodes, edges }
}

/**
 * Build call graph from file path
 */
export function buildCallGraphFromFile(filePath: string): CallGraph {
  const code = fs.readFileSync(path.resolve(filePath), "utf-8")
  return buildCallGraphFromCode(code)
}
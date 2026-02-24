import { IRGraph } from "@vulnguard/ir/graph"

export function computeReachableNodes(graph: IRGraph): Set<string> {

  const reachable = new Set<string>()
  const worklist: string[] = []

  // Start from Entry nodes
  const entries = graph.getNodesByType("Entry")

  for (const entry of entries) {
    reachable.add(entry.id)
    worklist.push(entry.id)
  }

  while (worklist.length > 0) {

    const current = worklist.pop()!

    // Follow CONTROL_FLOW
    for (const edge of graph.getOutgoing(current)) {

      if (!reachable.has(edge.to)) {
        reachable.add(edge.to)
        worklist.push(edge.to)
      }
    }
  }

  // 🔥 IMPORTANT FIX:
  // If a node is tainted, treat it as reachable
  for (const node of graph.getAllNodes()) {
    if (node.taint?.isTainted) {
      reachable.add(node.id)
    }
  }

  return reachable
}
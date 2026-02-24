import { IRNode } from "./node"
import { IREdge, EdgeType } from "./edge"
import { v4 as uuidv4 } from "uuid"


export class IRGraph {
  private nodes: Map<string, IRNode>
  private edges: IREdge[]

  constructor() {
    this.nodes = new Map()
    this.edges = []
  }

  // --------------------------------------------------
  // Add Node
  // --------------------------------------------------

  addNode(nodeData: Omit<IRNode, "id">): string {
    const id = uuidv4()

    const node: IRNode = {
      id,
      ...nodeData
    }

    this.nodes.set(id, node)
    return id
  }

  // --------------------------------------------------
  // Get Node by ID
  // --------------------------------------------------

  getNode(id: string): IRNode | undefined {
    return this.nodes.get(id)
  }

  // --------------------------------------------------
  // Get All Nodes
  // --------------------------------------------------

  getAllNodes(): IRNode[] {
    return Array.from(this.nodes.values())
  }

  // --------------------------------------------------
  // Get Nodes by Type
  // --------------------------------------------------

  getNodesByType(type: string): IRNode[] {
    return Array.from(this.nodes.values()).filter(
      node => node.type === type
    )
  }

  // --------------------------------------------------
  // Add Edge
  // --------------------------------------------------

  addEdge(type: EdgeType, from: string, to: string) {
    const edge: IREdge = {
      type,
      from,
      to
    }

    this.edges.push(edge)
  }

  // --------------------------------------------------
  // Get Outgoing Edges
  // --------------------------------------------------

  getOutgoing(nodeId: string): IREdge[] {
    return this.edges.filter(edge => edge.from === nodeId)
  }

  // --------------------------------------------------
  // Get Incoming Edges
  // --------------------------------------------------

  getIncoming(nodeId: string): IREdge[] {
    return this.edges.filter(edge => edge.to === nodeId)
  }

  // --------------------------------------------------
  // Entry Points (Reachability v1)
  // --------------------------------------------------

getEntryPoints() {
  const expressEntries = this.getNodesByType("Entry")

  if (expressEntries.length > 0) {
    return expressEntries
  }

  // fallback to root nodes
  return this.getAllNodes().filter(node => {
    return this.getIncoming(node.id).length === 0
  })
}
}
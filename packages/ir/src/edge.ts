export type EdgeType =
  | "DATA_FLOW"
  | "CONTROL_FLOW"
  | "CALL_EDGE"

export interface IREdge {
  type: EdgeType
  from: string
  to: string
}
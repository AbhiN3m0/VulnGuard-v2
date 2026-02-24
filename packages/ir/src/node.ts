export type NodeType =
  | "Function"
  | "Call"
  | "Variable"
  | "Assignment"
  | "Source"
  | "Sink"
  | "Sanitizer"
  | "Return"
  | "Literal"
  | "Parameter"
  | "Entry"
  | "Literal"
  |"ObjectProperty"
  

export interface TaintState {
  isTainted: boolean
  sources: string[]
  sanitizers: string[]
  path: string[]   // 🔥 store propagation chain
}

export interface IRNode {
  id: string
  type: NodeType
  file: string
  line: number
  column: number
  properties?: Record<string, any>
  taint?: TaintState
}
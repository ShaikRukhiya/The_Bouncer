export type Role = 'regular' | 'admin'

export interface Session {
  id: string
  name: string
  status: string
  risk_score: number
  risk_classification: string
  total_tool_calls: number
  pending_approvals: number
  last_activity_at: string
  [key: string]: unknown
}

export interface RequestResult {
  decision: 'ALLOW' | 'REQUIRE_HUMAN_APPROVAL' | 'BLOCK'
  risk_score: number
  risk_classification: string
  reasons: string[]
  result: unknown
  approval_pending: boolean
  untrusted_content_detected?: boolean
}

export interface LocalAgentStatus {
  available: boolean
  model: string
  installed: boolean
  detail: string
  setup_command?: string
}

export interface AgentTraceStep {
  server: string
  tool: string
  arguments: Record<string, unknown>
  decision: RequestResult['decision']
  risk_score: number
  risk_classification: string
  reasons: string[]
  result: unknown
  approval_pending: boolean
  untrusted_content_detected: boolean
}

export interface AgentRunResult {
  provider: string
  model: string
  answer: string
  trace: AgentTraceStep[]
  stopped_reason: string | null
}

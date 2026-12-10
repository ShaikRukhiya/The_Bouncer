import type { AgentRunResult, LocalAgentStatus, RequestResult, Session } from '../types'

const API_URL = import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:8001/api'

function token() {
  return localStorage.getItem('bouncer_token')
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  headers.set('Content-Type', 'application/json')
  if (token()) headers.set('Authorization', `Bearer ${token()}`)
  const response = await fetch(`${API_URL}${path}`, { ...options, headers })
  if (!response.ok) {
    let detail = 'The request could not be completed'
    try {
      const body = await response.json()
      detail = body.detail ?? detail
    } catch {
      // Keep the stable fallback message for non-JSON errors.
    }
    throw new Error(detail)
  }
  return response.json() as Promise<T>
}

export const api = {
  register: (email: string, full_name: string, password: string) =>
    request('/auth/register', { method: 'POST', body: JSON.stringify({ email, full_name, password }) }),
  login: (email: string, password: string) =>
    request<{ access_token: string; role: 'regular' | 'admin' }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  me: () => request<{ id: string; email: string; full_name: string; role: 'regular' | 'admin' }>('/users/me'),
  sessions: () => request<Session[]>('/sessions'),
  createSession: (name: string) =>
    request<Session>('/sessions', { method: 'POST', body: JSON.stringify({ name }) }),
  submitRequest: (body: object) =>
    request<RequestResult & { event_id: string; untrusted_content_detected?: boolean }>('/requests', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  localAgentStatus: () => request<LocalAgentStatus>('/agent/status'),
  runLocalAgent: (session_id: string, prompt: string) =>
    request<AgentRunResult>('/agent/run', { method: 'POST', body: JSON.stringify({ session_id, prompt }) }),
  timeline: (id: string) => request<{ session: Session; events: Array<Record<string, unknown>>; risk_history: Array<Record<string, unknown>> }>(`/sessions/${id}/timeline`),
  approvals: () => request<Array<Record<string, unknown>>>('/approvals'),
  decideApproval: (id: string, approved: boolean, reason: string) =>
    request<{ status: string; executed: boolean; result: unknown }>(`/approvals/${id}/decision`, {
      method: 'POST',
      body: JSON.stringify({ approved, reason }),
    }),
  alerts: () => request<Array<Record<string, unknown>>>('/alerts'),
  investigateAlert: (id: string) =>
    request<Record<string, unknown>>(`/alerts/${id}/investigate`, { method: 'POST' }),
  audit: (filters: { decision?: string; session_id?: string; action?: string; user_id?: string } = {}) => {
    const query = new URLSearchParams()
    Object.entries(filters).forEach(([key, value]) => { if (value) query.set(key, value) })
    return request<Array<Record<string, unknown>>>(`/audit${query.size ? `?${query}` : ''}`)
  },
  dashboard: () => request<Record<string, number>>('/dashboard'),
  health: () => request<Array<{ name: string; status: string; detail: string }>>('/mcp/health'),
  users: () => request<Array<Record<string, unknown>>>('/users'),
  policies: () => request<Array<Record<string, unknown>>>('/policies'),
  createPolicy: (body: object) =>
    request<Record<string, unknown>>('/policies', { method: 'POST', body: JSON.stringify(body) }),
  setPolicyEnabled: (id: string, enabled: boolean) =>
    request<Record<string, unknown>>(`/policies/${id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),
}

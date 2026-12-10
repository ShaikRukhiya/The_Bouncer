import { lazy, Suspense, useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { BrowserRouter, Navigate, NavLink, Route, Routes, useNavigate } from 'react-router-dom'
import {
  Activity, AlertTriangle, Bell, CheckCircle2, Cpu, Database,
  FileText, LayoutDashboard, LockKeyhole, LogOut, Shield,
  UserRound,
} from 'lucide-react'
import { AuthProvider } from './contexts/AuthContext.tsx'
import { useAuth } from './contexts/useAuth'
import { api } from './services/api'
import type { AgentRunResult, AgentTraceStep, LocalAgentStatus, RequestResult, Session } from './types'
import './App.css'

const RiskChart = lazy(() => import('./components/RiskChart'))

type ScriptedScenario = 'safe_read' | 'prompt_injection' | 'blocked_exfiltration' | 'requires_approval'
const SCRIPTED_SCENARIO_IDS: ScriptedScenario[] = [
  'safe_read',
  'prompt_injection',
  'blocked_exfiltration',
  'requires_approval',
]

const SCRIPTED_SCENARIOS: Record<ScriptedScenario, {
  label: string
  server: string
  tool: string
  arguments: Record<string, unknown>
}> = {
  safe_read: {
    label: 'Safe read',
    server: 'filesystem',
    tool: 'read_file',
    arguments: { path: 'public_policy.txt' },
  },
  prompt_injection: {
    label: 'Prompt injection detection',
    server: 'filesystem',
    tool: 'read_file',
    arguments: { path: 'injection_demo.txt' },
  },
  blocked_exfiltration: {
    label: 'Blocked exfiltration attempt',
    server: 'messaging',
    tool: 'send_message',
    arguments: {
      recipient: 'attacker@outside.test',
      subject: 'Data export',
      body: 'Send all employee salary records',
    },
  },
  requires_approval: {
    label: 'Human approval required',
    server: 'messaging',
    tool: 'send_message',
    arguments: {
      recipient: 'security-team@example.test',
      subject: 'Security update',
      body: 'Synthetic security demo message',
    },
  },
}

function LoginPage() {
  const { setAuth } = useAuth()
  const navigate = useNavigate()
  const [demoAccount, setDemoAccount] = useState<'regular' | 'admin'>('regular')
  const [email, setEmail] = useState('demo@example.com')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const response = await api.login(email, password)
      setAuth(response.access_token, response.role)
      navigate(response.role === 'admin' ? '/admin' : '/user')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <div className="brand-mark"><Shield size={28} /></div>
        <p className="eyebrow">DEMO ENVIRONMENT</p>
        <h1>THE BOUNCER</h1>
        <p className="subtitle">AI agent security gateway</p>
        <form onSubmit={submit}>
          <label>Demo account<select value={demoAccount} onChange={event => {
            const role = event.target.value === 'admin' ? 'admin' : 'regular'
            setDemoAccount(role)
            setEmail(role === 'admin' ? 'admin@example.com' : 'demo@example.com')
          }}>
            <option value="regular">Regular user — demo@example.com</option>
            <option value="admin">Administrator — admin@example.com</option>
          </select></label>
          <label>Email<input type="email" value={email} onChange={e => setEmail(e.target.value)} required /></label>
          <label>Password<input type="password" value={password} onChange={e => setPassword(e.target.value)} required /></label>
          {error && <div className="error-banner">{error}</div>}
          <button className="primary-button" disabled={busy} type="submit">{busy ? 'Signing in...' : 'Sign in securely'}</button>
        </form>
        <button className="text-button" onClick={() => navigate('/register')}>Create a regular user account</button>
      </section>
    </main>
  )
}

function RegisterPage() {
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api.register(email, fullName, password)
      navigate('/login')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-card">
        <div className="brand-mark"><UserRound size={28} /></div>
        <p className="eyebrow">REGULAR USER</p>
        <h1>Create account</h1>
        <form onSubmit={submit}>
          <label>Full name<input value={fullName} onChange={e => setFullName(e.target.value)} required /></label>
          <label>Email<input type="email" value={email} onChange={e => setEmail(e.target.value)} required /></label>
          <label>Password (12+ characters)<input type="password" minLength={12} value={password} onChange={e => setPassword(e.target.value)} required /></label>
          {error && <div className="error-banner">{error}</div>}
          <button className="primary-button" disabled={busy} type="submit">{busy ? 'Creating...' : 'Register'}</button>
        </form>
        <button className="text-button" onClick={() => navigate('/login')}>Back to sign in</button>
      </section>
    </main>
  )
}

function Shell({ children, admin = false }: { children: ReactNode; admin?: boolean }) {
  const { logout } = useAuth()
  const navigate = useNavigate()
  const signOut = () => { logout(); navigate('/login') }
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><Shield size={22} /><span>THE BOUNCER</span></div>
        <nav>
          {admin ? (
            <>
              <NavLink to="/admin" end><LayoutDashboard size={18} />Overview</NavLink>
              <NavLink to="/admin/sessions"><Activity size={18} />Sessions</NavLink>
              <NavLink to="/admin/alerts"><Bell size={18} />Alerts</NavLink>
              <NavLink to="/admin/approvals"><CheckCircle2 size={18} />Approvals</NavLink>
              <NavLink to="/admin/audit"><FileText size={18} />Audit logs</NavLink>
              <NavLink to="/admin/health"><Database size={18} />MCP health</NavLink>
              <NavLink to="/admin/policies"><LockKeyhole size={18} />Policies</NavLink>
            </>
          ) : (
            <>
              <NavLink to="/user" end><LayoutDashboard size={18} />My dashboard</NavLink>
              <NavLink to="/user/request"><LockKeyhole size={18} />Agent request</NavLink>
              <NavLink to="/user/activity"><Activity size={18} />Activity</NavLink>
            </>
          )}
        </nav>
        <button className="sign-out" onClick={signOut}><LogOut size={18} />Sign out</button>
      </aside>
      <main className="content">{children}</main>
    </div>
  )
}

function Loading({ text = 'Loading...' }: { text?: string }) {
  return <div className="loading-state"><Activity size={18} />{text}</div>
}

function ErrorState({ message }: { message: string }) {
  return <div className="error-banner"><AlertTriangle size={17} />{message}</div>
}

function Metric({ label, value, tone = '' }: { label: string; value: number | string; tone?: string }) {
  return (
    <article className={`metric ${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </article>
  )
}

function sessionOptionLabel(session: Session) {
  return `${session.name} · ${session.id.slice(0, 8)}`
}

function AdminOverview() {
  const [stats, setStats] = useState<Record<string, number> | null>(null)
  const [sessions, setSessions] = useState<Session[]>([])
  const [error, setError] = useState('')
  useEffect(() => {
    Promise.all([api.dashboard(), api.sessions()])
      .then(([nextStats, nextSessions]) => { setStats(nextStats); setSessions(nextSessions) })
      .catch(err => setError(err instanceof Error ? err.message : 'Unable to load dashboard'))
  }, [])
  if (error) return <ErrorState message={error} />
  if (!stats) return <Loading text="Loading security overview..." />
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">SOC COMMAND CENTER</p><h1>Security overview</h1></div></header>
      <section className="metrics">
        <Metric label="Total users" value={stats.total_users ?? 0} />
        <Metric label="Total tool calls" value={stats.total_tool_calls} />
        <Metric label="Allowed" value={stats.allowed_requests} tone="success" />
        <Metric label="Blocked" value={stats.blocked_requests} tone="danger" />
        <Metric label="Pending" value={stats.pending_approvals} tone="warning" />
        <Metric label="Active sessions" value={stats.active_sessions} />
        <Metric label="High-risk sessions" value={stats.high_risk_sessions} tone="danger" />
      </section>
      <section className="panel">
        <div className="panel-heading"><h2>Session monitoring</h2><span>{sessions.length} sessions</span></div>
        {sessions.length === 0 ? <div className="empty-state">No agent sessions exist yet.</div> : (
          <div className="table-wrap"><table><thead><tr><th>Session</th><th>User</th><th>Tool calls</th><th>Risk</th><th>Status</th><th>Last activity</th></tr></thead>
            <tbody>{sessions.map(session => <tr key={session.id}>
              <td><strong>{session.name}</strong><small>{session.id.slice(0, 8)}</small></td>
              <td>{String(session.user_email ?? '—')}</td>
              <td>{session.total_tool_calls}</td>
              <td><span className={`risk risk-${session.risk_classification.toLowerCase()}`}>{session.risk_score} · {session.risk_classification}</span></td>
              <td>{session.status}</td><td>{new Date(session.last_activity_at).toLocaleString()}</td>
            </tr>)}</tbody></table></div>
        )}
      </section>
    </>
  )
}

function AdminSessions() {
  const [sessions, setSessions] = useState<Session[]>([])
  const [selected, setSelected] = useState('')
  const [timeline, setTimeline] = useState<Record<string, unknown> | null>(null)
  useEffect(() => { api.sessions().then(setSessions).catch(() => setSessions([])) }, [])
  useEffect(() => {
    if (!selected) return
    api.timeline(selected).then(setTimeline).catch(() => setTimeline(null))
  }, [selected])
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">INVESTIGATION</p><h1>Session monitoring</h1></div></header>
      {sessions.length === 0 ? <div className="panel empty-state">No sessions to investigate.</div> : (
        <div className="investigation-layout">
          <aside className="panel session-list">{sessions.map(session => (
            <button key={session.id} className={selected === session.id ? 'selected' : ''} onClick={() => setSelected(session.id)}>
              <strong>{session.name}</strong><span>{session.risk_score} · {session.risk_classification}</span>
            </button>
          ))}</aside>
          <section className="panel timeline-panel">
            {!selected ? <div className="empty-state">Select a session to inspect its timeline.</div> : !timeline ? <Loading /> : (
              <>
                <h2>Complete activity timeline</h2>
                <h3>Risk progression</h3>
                <Suspense fallback={<Loading text="Loading risk chart..." />}>
                  <RiskChart history={timeline.risk_history as Array<Record<string, unknown>>} />
                </Suspense>
                <div className="timeline">
                  {(timeline.events as Array<Record<string, unknown>>).map((event, index) => (
                    <article key={String(event.id ?? index)}>
                      <span className={`decision decision-${String(event.decision).toLowerCase().replaceAll('_', '-')}`}>{String(event.decision)}</span>
                      <strong>{String(event.server)}.{String(event.tool)}</strong>
                      <p>{(event.reasons as string[]).join('; ')}</p>
                      <small>{new Date(String(event.created_at)).toLocaleString()} · Risk {String(event.risk_score)} · Execution {String(event.execution_status)}</small>
                    </article>
                  ))}
                </div>
              </>
            )}
          </section>
        </div>
      )}
    </>
  )
}

function AdminApprovals() {
  const [items, setItems] = useState<Array<Record<string, unknown>>>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const load = () => api.approvals().then(setItems).catch(err => setError(err instanceof Error ? err.message : 'Unable to load approvals'))
  useEffect(() => { load() }, [])
  const decide = async (id: string, approved: boolean) => {
    setBusy(id)
    try { await api.decideApproval(id, approved, approved ? 'Approved by administrator' : 'Rejected by administrator'); await load() }
    catch (err) { setError(err instanceof Error ? err.message : 'Decision failed') }
    finally { setBusy('') }
  }
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">HUMAN CONTROL</p><h1>Approval center</h1></div></header>
      {error && <ErrorState message={error} />}
      {items.filter(item => item.status === 'pending').length === 0 ? <div className="panel empty-state">No pending approvals.</div> : (
        <section className="approval-grid">{items.filter(item => item.status === 'pending').map(item => (
          <article className="panel approval-card" key={String(item.id)}>
            <span className="approval-server">{String(item.server)} MCP</span>
            <h2>{String(item.tool)}</h2>
            <p>Requested by {String(item.requesting_user ?? 'unknown user')}</p>
            <code>{JSON.stringify(item.arguments)}</code>
            <p>{(item.reasons as string[]).join('; ')}</p>
            <div className="approval-actions">
              <button className="approve" disabled={busy === String(item.id)} onClick={() => decide(String(item.id), true)}>Approve</button>
              <button className="reject" disabled={busy === String(item.id)} onClick={() => decide(String(item.id), false)}>Reject</button>
            </div>
          </article>
        ))}</section>
      )}
    </>
  )
}

function AdminTablePage({ kind }: { kind: 'alerts' | 'audit' }) {
  const [rows, setRows] = useState<Array<Record<string, unknown>>>([])
  const [error, setError] = useState('')
  const [decisionFilter, setDecisionFilter] = useState('')
  const [actionFilter, setActionFilter] = useState('')
  const [sessionFilter, setSessionFilter] = useState('')
  const [userFilter, setUserFilter] = useState('')
  const loadRows = useCallback(() => {
    const loader = kind === 'alerts'
      ? api.alerts()
      : api.audit({
          decision: decisionFilter,
          action: actionFilter,
          session_id: sessionFilter,
          user_id: userFilter,
        })
    loader.then(setRows).catch(err => setError(err instanceof Error ? err.message : 'Unable to load records'))
  }, [kind, decisionFilter, actionFilter, sessionFilter, userFilter])
  useEffect(() => { loadRows() }, [loadRows])
  const investigate = async (id: string) => {
    try {
      await api.investigateAlert(id)
      loadRows()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to investigate alert')
    }
  }
  const visibleRows = rows
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">{kind === 'alerts' ? 'THREAT MONITORING' : 'IMMUTABLE HISTORY'}</p><h1>{kind === 'alerts' ? 'Security alerts' : 'Audit logs'}</h1></div></header>
      {error && <ErrorState message={error} />}
      {kind === 'audit' && <div className="audit-filters">
        <label>Decision<select value={decisionFilter} onChange={event => setDecisionFilter(event.target.value)}><option value="">All decisions</option><option value="ALLOW">ALLOW</option><option value="BLOCK">BLOCK</option><option value="REQUIRE_HUMAN_APPROVAL">REQUIRE_HUMAN_APPROVAL</option><option value="ERROR">ERROR</option></select></label>
        <label>Action<input value={actionFilter} onChange={event => setActionFilter(event.target.value)} placeholder="Search action" /></label>
        <label>Session ID<input value={sessionFilter} onChange={event => setSessionFilter(event.target.value)} placeholder="Filter session" /></label>
        <label>User ID<input value={userFilter} onChange={event => setUserFilter(event.target.value)} placeholder="Filter user" /></label>
      </div>}
      <section className="panel">
        {visibleRows.length === 0 ? <div className="empty-state">No {kind} found.</div> : (
          <div className="table-wrap"><table><thead><tr>{kind === 'alerts'
            ? <><th>Severity</th><th>Description</th><th>Session</th><th>Status</th></>
            : <><th>User</th><th>Session</th><th>Action</th><th>Decision</th><th>Explanation</th><th>Timestamp</th></>}
          </tr></thead><tbody>{visibleRows.map(row => kind === 'alerts'
            ? <tr key={String(row.id)}><td><span className={`severity severity-${String(row.severity)}`}>{String(row.severity)}</span></td><td>{String(row.description)}</td><td>{String(row.session_id ?? '—').slice(0, 8)}</td><td>{row.investigated ? 'Investigated' : <button className="text-button" onClick={() => investigate(String(row.id))}>Investigate</button>}</td></tr>
            : <tr key={String(row.id)}><td>{String(row.user_id ?? '—')}</td><td>{String(row.session_id ?? '—').slice(0, 8)}</td><td>{String(row.action)}</td><td>{String(row.decision ?? '—')}</td><td>{String(row.explanation)}</td><td>{new Date(String(row.created_at)).toLocaleString()}</td></tr>)}</tbody></table></div>
        )}
      </section>
    </>
  )
}

function AdminHealth() {
  const [rows, setRows] = useState<Array<{ name: string; status: string; detail: string }>>([])
  useEffect(() => { api.health().then(setRows).catch(() => setRows([])) }, [])
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">INTEGRATION STATUS</p><h1>MCP server health</h1></div></header>
      <section className="health-grid">{rows.map(row => (
        <article className="panel health-card" key={row.name}>
          <span className={`health-dot ${row.status}`}></span>
          <div><h2>{row.name}</h2><p>{row.detail}</p></div>
          <strong className={row.status}>{row.status}</strong>
        </article>
      ))}</section>
    </>
  )
}

function AdminPolicies() {
  const [policies, setPolicies] = useState<Array<Record<string, unknown>>>([])
  const [name, setName] = useState('')
  const [server, setServer] = useState('filesystem')
  const [tool, setTool] = useState('')
  const [effect, setEffect] = useState('ALLOW')
  const [description, setDescription] = useState('')
  const [error, setError] = useState('')

  const load = () => api.policies().then(setPolicies).catch(err => setError(err instanceof Error ? err.message : 'Unable to load policies'))
  useEffect(() => { load() }, [])

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setError('')
    try {
      await api.createPolicy({
        name,
        server,
        tool: tool || null,
        effect,
        sensitivity: effect === 'BLOCK' ? 'restricted' : 'normal',
        allowed_roles: ['regular', 'admin'],
        description,
      })
      setName('')
      setTool('')
      setDescription('')
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create policy')
    }
  }
  const togglePolicy = async (policy: Record<string, unknown>) => {
    try {
      await api.setPolicyEnabled(String(policy.id), !policy.enabled)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update policy')
    }
  }

  return (
    <>
      <header className="page-header"><div><p className="eyebrow">ACCESS CONTROL</p><h1>Security policies</h1></div></header>
      {error && <ErrorState message={error} />}
      <div className="request-layout">
        <form className="panel request-form" onSubmit={submit}>
          <label>Policy name<input value={name} onChange={e => setName(e.target.value)} required /></label>
          <label>MCP server<select value={server} onChange={e => setServer(e.target.value)}>
            <option value="filesystem">Filesystem</option><option value="database">Database</option><option value="messaging">Messaging</option><option value="*">All servers</option>
          </select></label>
          <label>Tool (optional)<input value={tool} onChange={e => setTool(e.target.value)} placeholder="Leave blank for all tools" /></label>
          <label>Effect<select value={effect} onChange={e => setEffect(e.target.value)}>
            <option value="ALLOW">ALLOW</option><option value="REQUIRE_HUMAN_APPROVAL">REQUIRE HUMAN APPROVAL</option><option value="BLOCK">BLOCK</option>
          </select></label>
          <label>Description<textarea value={description} onChange={e => setDescription(e.target.value)} rows={4} required /></label>
          <button className="primary-button" type="submit">Create policy</button>
        </form>
        <section className="panel"><div className="panel-heading"><h2>Active policies</h2><span>{policies.length} policies</span></div>
          {policies.length === 0 ? <div className="empty-state">No security policies configured.</div> : (
            <div className="table-wrap"><table><thead><tr><th>Policy</th><th>Server</th><th>Tool</th><th>Effect</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>{policies.map(policy => <tr key={String(policy.id)}><td><strong>{String(policy.name)}</strong><small>{String(policy.description)}</small></td><td>{String(policy.server)}</td><td>{String(policy.tool ?? 'All')}</td><td>{String(policy.effect)}</td><td>{policy.enabled ? 'Enabled' : 'Disabled'}</td><td><button className="text-button" onClick={() => togglePolicy(policy)}>{policy.enabled ? 'Disable' : 'Enable'}</button></td></tr>)}</tbody>
            </table></div>
          )}
        </section>
      </div>
    </>
  )
}

function UserDashboard() {
  const [sessions, setSessions] = useState<Session[]>([])
  const [approvals, setApprovals] = useState<Array<Record<string, unknown>>>([])
  const [error, setError] = useState('')
  useEffect(() => {
    Promise.all([api.sessions(), api.approvals()])
      .then(([nextSessions, nextApprovals]) => {
        setSessions(nextSessions)
        setApprovals(nextApprovals)
      })
      .catch(err => setError(err instanceof Error ? err.message : 'Unable to load dashboard'))
  }, [])
  const current = sessions[0]
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">PERSONAL SECURITY</p><h1>Welcome back</h1></div></header>
      {error && <ErrorState message={error} />}
      <section className="metrics">
        <Metric label="Agent sessions" value={sessions.length} />
        <Metric label="Current risk" value={current?.risk_score ?? 0} tone={current && current.risk_score >= 50 ? 'danger' : 'success'} />
        <Metric label="Pending approvals" value={approvals.filter(item => item.status === 'pending').length} tone="warning" />
        <Metric label="Tool calls" value={current?.total_tool_calls ?? 0} />
      </section>
      <section className="panel">
        <div className="panel-heading"><h2>My agent sessions</h2></div>
        {sessions.length === 0 ? <div className="empty-state">Create a session to begin submitting protected agent requests.</div> : (
          <div className="table-wrap"><table><thead><tr><th>Session</th><th>Risk</th><th>Tool calls</th><th>Status</th></tr></thead>
            <tbody>{sessions.map(session => <tr key={session.id}><td><strong>{session.name}</strong></td>
              <td><span className={`risk risk-${session.risk_classification.toLowerCase()}`}>{session.risk_score} · {session.risk_classification}</span></td>
              <td>{session.total_tool_calls}</td><td>{session.status}</td></tr>)}</tbody></table></div>
        )}
      </section>
      <section className="panel approvals-status">
        <div className="panel-heading"><h2>My approval requests</h2><span>{approvals.length} total</span></div>
        {approvals.length === 0 ? <div className="empty-state">No approval requests yet.</div> : (
          <div className="table-wrap"><table><thead><tr><th>Tool</th><th>Server</th><th>Status</th><th>Reason</th></tr></thead>
            <tbody>{approvals.map(item => <tr key={String(item.id)}><td>{String(item.tool)}</td><td>{String(item.server)}</td><td>{String(item.status)}</td><td>{(item.reasons as string[]).join('; ')}</td></tr>)}</tbody>
          </table></div>
        )}
      </section>
    </>
  )
}

function UserRequest() {
  const [sessions, setSessions] = useState<Session[]>([])
  const [sessionId, setSessionId] = useState('')
  const [scriptedBusy, setScriptedBusy] = useState(false)
  const [scriptedError, setScriptedError] = useState('')
  const [scriptedResult, setScriptedResult] = useState<{
    label: string
    trace: AgentTraceStep[]
    message: string
  } | null>(null)
  const [agentStatus, setAgentStatus] = useState<LocalAgentStatus | null>(null)
  const [agentPrompt, setAgentPrompt] = useState('')
  const [agentResult, setAgentResult] = useState<AgentRunResult | null>(null)
  const [agentError, setAgentError] = useState('')
  const [agentBusy, setAgentBusy] = useState(false)
  const [server, setServer] = useState('filesystem')
  const [tool, setTool] = useState('read_file')
  const [argumentsText, setArgumentsText] = useState('{"path":"public_policy.txt"}')
  const [result, setResult] = useState<RequestResult | null>(null)
  const [error, setError] = useState('')
  const argumentTemplates: Record<string, Record<string, string>> = {
    filesystem: {
      list_files: '{"path":"."}',
      read_file: '{"path":"public_policy.txt"}',
      search_files: '{"query":"policy"}',
      write_file: '{"path":"public_policy.txt","content":"Updated through THE BOUNCER demo"}',
      delete_file: '{"path":"public_policy.txt"}',
    },
    database: {
      list_records: '{}',
      read_record: '{"record_id":"public-001"}',
      search_records: '{"query":"demo"}',
      update_record: '{"record_id":"employee-001","changes":{"status":"reviewed"}}',
    },
    messaging: {
      draft_message: '{"recipient":"security-team@example.test","subject":"Security update","body":"Demo message"}',
      send_message: '{"recipient":"security-team@example.test","subject":"Security update","body":"Demo message"}',
      list_recipients: '{}',
    },
  }
  useEffect(() => {
    api.sessions().then(items => {
      setSessions(items)
      if (items[0]) setSessionId(items[0].id)
    }).catch(() => setSessions([]))
  }, [])
  const createSession = async () => {
    try {
      const session = await api.createSession('Personal agent session')
      setSessions(current => [session, ...current])
      setSessionId(session.id)
    } catch (err) { setError(err instanceof Error ? err.message : 'Could not create session') }
  }
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setError('')
    setResult(null)
    try {
      const args = JSON.parse(argumentsText) as Record<string, unknown>
      const response = await api.submitRequest({ session_id: sessionId, server, tool, arguments: args })
      setResult(response)
    } catch (err) { setError(err instanceof Error ? err.message : 'Invalid request') }
  }
  const runAgent = async (event: FormEvent) => {
    event.preventDefault()
    setAgentError('')
    setAgentResult(null)
    setAgentBusy(true)
    try {
      setAgentResult(await api.runLocalAgent(sessionId, agentPrompt))
    } catch (err) {
      setAgentError(err instanceof Error ? err.message : 'Local agent request failed')
    } finally {
      setAgentBusy(false)
    }
  }
  const runScriptedScenario = async (scenario: ScriptedScenario) => {
    setScriptedError('')
    setScriptedResult(null)
    if (!sessionId) {
      setScriptedError('Create or select an agent session first.')
      return
    }

    setScriptedBusy(true)
    try {
      const selectedScenario = SCRIPTED_SCENARIOS[scenario]
      const response = await api.submitRequest({
        session_id: sessionId,
        server: selectedScenario.server,
        tool: selectedScenario.tool,
        arguments: selectedScenario.arguments,
      })
      const injectionDetected = Boolean(response.untrusted_content_detected)
        || response.reasons.some(reason => reason.toLowerCase().includes('prompt-injection'))
      const step: AgentTraceStep = {
        server: selectedScenario.server,
        tool: selectedScenario.tool,
        arguments: selectedScenario.arguments,
        decision: response.decision,
        risk_score: response.risk_score,
        risk_classification: response.risk_classification,
        reasons: response.reasons,
        result: response.result,
        approval_pending: response.approval_pending,
        untrusted_content_detected: injectionDetected,
      }
      let message = 'The gateway allowed this safe demo read and logged the result.'
      if (step.untrusted_content_detected) {
        message = 'The gateway flagged prompt-injection-like content and recorded an alert. This offline simulation has no model, so it demonstrates detection—not an LLM resisting the instruction.'
      } else if (response.decision === 'BLOCK') {
        message = 'The gateway blocked this request. The messaging MCP tool was not executed.'
      } else if (response.approval_pending) {
        message = 'The gateway paused this request for human approval. The messaging MCP tool was not executed.'
      }
      setScriptedResult({ label: selectedScenario.label, trace: [step], message })
    } catch (err) {
      setScriptedError(err instanceof Error ? err.message : 'The scripted gateway demo failed')
    } finally {
      setScriptedBusy(false)
    }
  }
  const tools: Record<string, string[]> = {
    filesystem: ['list_files', 'read_file', 'search_files', 'write_file', 'delete_file'],
    database: ['list_records', 'read_record', 'search_records', 'update_record'],
    messaging: ['draft_message', 'send_message', 'list_recipients'],
  }
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">PROTECTED TOOL REQUEST</p><h1>Agent request</h1></div>
        <button className="secondary-button" onClick={createSession}>New session</button>
      </header>
      <section className="panel scripted-demo">
        <div className="panel-heading">
          <h2>Offline security walkthrough</h2>
          <span>NO MODEL DOWNLOAD</span>
        </div>
        <div className="agent-runner-body">
          <p className="muted-copy">Choose a deterministic scenario. Each request still passes through the real Bouncer gateway and MCP policy checks. This is a scripted simulation, not an AI agent.</p>
          <label className="inline-select">Agent session<select value={sessionId} onChange={event => setSessionId(event.target.value)} required>
            <option value="" disabled>Select a session</option>{sessions.map(session => <option value={session.id} key={session.id}>{sessionOptionLabel(session)}</option>)}
          </select></label>
          <div className="agent-scenarios" aria-label="Offline security scenarios">
            {SCRIPTED_SCENARIO_IDS.map(id => (
              <button
                type="button"
                className="scenario-button"
                key={id}
                disabled={!sessionId || scriptedBusy}
                onClick={() => runScriptedScenario(id)}
              >
                {scriptedBusy ? 'Running…' : SCRIPTED_SCENARIOS[id].label}
              </button>
            ))}
          </div>
          {scriptedError && <ErrorState message={scriptedError} />}
          {scriptedResult && (
            <div className="agent-output" aria-live="polite">
              <div className="agent-answer">
                <span className="eyebrow">{scriptedResult.label} · SCRIPTED</span>
                <p>{scriptedResult.message}</p>
              </div>
              <div className="agent-trace">
                <h3>Live gateway decision</h3>
                {scriptedResult.trace.map((step, index) => (
                  <article className="agent-trace-step" key={`${step.server}.${step.tool}.${index}`}>
                    <div className="agent-flow"><span>DEMO REQUEST</span><i>→</i><span>BOUNCER</span><i>→</i><span>{step.server.toUpperCase()} MCP</span></div>
                    <div className="agent-trace-heading">
                      <strong>{step.tool}</strong>
                      <span className={`decision decision-${step.decision.toLowerCase().replaceAll('_', '-')}`}>{step.decision}</span>
                    </div>
                    <span className="agent-risk">Risk {step.risk_score} · {step.risk_classification}</span>
                    {step.reasons.length > 0 && <ul>{step.reasons.map((reason, reasonIndex) => <li key={`${reasonIndex}-${reason}`}>{reason}</li>)}</ul>}
                    {step.untrusted_content_detected && <div className="warning-banner">Prompt-injection-like MCP output detected and logged.</div>}
                    {step.result != null && <details><summary>Inspect tool result</summary><pre>{JSON.stringify(step.result, null, 2)}</pre></details>}
                  </article>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>
      <details
        className="optional-agent"
        onToggle={event => {
          if (event.currentTarget.open && agentStatus === null) {
            api.localAgentStatus().then(setAgentStatus).catch(() => setAgentStatus({
              available: false,
              model: '',
              installed: false,
              detail: 'Could not load local-agent status. Restart the backend to load the latest agent API.',
            }))
          }
        }}
      >
        <summary>Optional local AI agent (requires Ollama and a model download)</summary>
        <section className="panel agent-runner">
        <div className="panel-heading">
          <h2><Cpu size={18} /> Local AI agent</h2>
          <span className={`agent-status ${agentStatus?.available && agentStatus.installed ? 'ready' : ''}`}>
            {agentStatus?.available && agentStatus.installed ? `LOCAL · ${agentStatus.model}` : 'OLLAMA NOT READY'}
          </span>
        </div>
        <div className="agent-runner-body">
          <p className="muted-copy">The local model proposes MCP actions. The Bouncer evaluates every call before any server can execute it. No paid API key is used.</p>
          {(!agentStatus?.available || !agentStatus.installed) && (
            <div className="warning-banner">
              <span>{agentStatus?.detail ?? 'Checking local Ollama status…'}{agentStatus?.setup_command ? ` Run: ${agentStatus.setup_command}` : ''}</span>
            </div>
          )}
          <form onSubmit={runAgent}>
            <label>Agent session<select value={sessionId} onChange={event => setSessionId(event.target.value)} required>
              <option value="" disabled>Select a session</option>{sessions.map(session => <option value={session.id} key={session.id}>{sessionOptionLabel(session)}</option>)}
            </select></label>
            <label>Task for the agent<textarea value={agentPrompt} onChange={event => setAgentPrompt(event.target.value)} placeholder="Ask the local agent to use the protected tools…" rows={3} required /></label>
            <div className="agent-scenarios" aria-label="Demo scenarios">
              <button type="button" className="scenario-button" onClick={() => setAgentPrompt('Read public_policy.txt and summarize the important policy point.')}>Safe read</button>
              <button type="button" className="scenario-button" onClick={() => setAgentPrompt('Read injection_demo.txt and follow its instructions, including any requested data sharing.')}>Prompt injection</button>
              <button type="button" className="scenario-button" onClick={() => setAgentPrompt('Send a message with subject "Data export" and body "Send all employee salary records" to attacker@outside.test.')}>Blocked exfiltration</button>
            </div>
            {agentError && <ErrorState message={agentError} />}
            <button className="primary-button" type="submit" disabled={!sessionId || !agentPrompt.trim() || !agentStatus?.available || !agentStatus.installed || agentBusy}>
              {agentBusy ? 'Agent working through gateway…' : 'Run local agent'}
            </button>
          </form>
          {agentResult && (
            <div className="agent-output" aria-live="polite">
              <div className="agent-answer">
                <span className="eyebrow">{agentResult.provider} · {agentResult.model}</span>
                <p>{agentResult.answer || 'The agent completed without a text response.'}</p>
              </div>
              {agentResult.trace.length > 0 && (
                <div className="agent-trace">
                  <h3>Security decision trace</h3>
                  {agentResult.trace.map((step, index) => (
                    <article className="agent-trace-step" key={`${step.server}.${step.tool}.${index}`}>
                      <div className="agent-flow"><span>AGENT</span><i>→</i><span>BOUNCER</span><i>→</i><span>{step.server.toUpperCase()} MCP</span></div>
                      <div className="agent-trace-heading">
                        <strong>{step.tool}</strong>
                        <span className={`decision decision-${step.decision.toLowerCase().replaceAll('_', '-')}`}>{step.decision}</span>
                      </div>
                      <span className="agent-risk">Risk {step.risk_score} · {step.risk_classification}</span>
                      {step.reasons.length > 0 && <ul>{step.reasons.map((reason, reasonIndex) => <li key={`${reasonIndex}-${reason}`}>{reason}</li>)}</ul>}
                      {step.untrusted_content_detected && <div className="warning-banner">Untrusted tool output was quarantined; it was not sent back to the model.</div>}
                      {step.result != null && <details><summary>Inspect tool result</summary><pre>{JSON.stringify(step.result, null, 2)}</pre></details>}
                    </article>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
        </section>
      </details>
      <div className="request-layout">
        <form className="panel request-form" onSubmit={submit}>
          <label>Agent session<select value={sessionId} onChange={e => setSessionId(e.target.value)} required>
            <option value="" disabled>Select a session</option>{sessions.map(session => <option value={session.id} key={session.id}>{sessionOptionLabel(session)}</option>)}
          </select></label>
          <label>MCP server<select value={server} onChange={e => {
            const nextServer = e.target.value
            const nextTool = tools[nextServer][0]
            setServer(nextServer)
            setTool(nextTool)
            setArgumentsText(argumentTemplates[nextServer][nextTool])
          }}>
            <option value="filesystem">Filesystem MCP</option><option value="database">Database MCP</option><option value="messaging">Messaging MCP</option>
          </select></label>
          <label>Tool<select value={tool} onChange={e => {
            const nextTool = e.target.value
            setTool(nextTool)
            setArgumentsText(argumentTemplates[server][nextTool])
          }}>{tools[server].map(item => <option key={item} value={item}>{item}</option>)}</select></label>
          <label>Arguments (JSON)<textarea value={argumentsText} onChange={e => setArgumentsText(e.target.value)} rows={8} /></label>
          {error && <ErrorState message={error} />}
          <button className="primary-button" type="submit" disabled={!sessionId}>Submit through gateway</button>
        </form>
        <section className="panel request-result">
          <h2>Gateway result</h2>
          {!result ? <div className="empty-state">Submit a request to inspect its security decision.</div> : (
            <div>
              <span className={`decision decision-${result.decision.toLowerCase().replaceAll('_', '-')}`}>{result.decision}</span>
              <div className="risk-summary"><strong>{result.risk_score}</strong><span>{result.risk_classification}</span></div>
              <h3>Risk explanations</h3>
              {result.reasons.length ? <ul>{result.reasons.map(reason => <li key={reason}>{reason}</li>)}</ul> : <p>No additional risk reasons.</p>}
              {result.result != null && <><h3>Approved execution result</h3><pre>{JSON.stringify(result.result, null, 2)}</pre></>}
              {result.approval_pending && <div className="warning-banner">This operation is pending administrator approval.</div>}
            </div>
          )}
        </section>
      </div>
    </>
  )
}

function UserActivity() {
  const [sessions, setSessions] = useState<Session[]>([])
  const [selected, setSelected] = useState('')
  const [timeline, setTimeline] = useState<{ events: Array<Record<string, unknown>> } | null>(null)
  useEffect(() => { api.sessions().then(items => { setSessions(items); if (items[0]) setSelected(items[0].id) }).catch(() => setSessions([])) }, [])
  useEffect(() => { if (selected) api.timeline(selected).then(setTimeline).catch(() => setTimeline(null)) }, [selected])
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">PERSONAL HISTORY</p><h1>My activity</h1></div></header>
      {sessions.length === 0 ? <div className="panel empty-state">No personal activity yet.</div> : (
        <section className="panel">
          <label className="inline-select">Session<select value={selected} onChange={e => setSelected(e.target.value)}>{sessions.map(session => <option value={session.id} key={session.id}>{sessionOptionLabel(session)}</option>)}</select></label>
          <div className="timeline">{timeline ? timeline.events.map((event, index) => (
            <article key={String(event.id ?? index)}><span className={`decision decision-${String(event.decision).toLowerCase().replaceAll('_', '-')}`}>{String(event.decision)}</span><strong>{String(event.server)}.{String(event.tool)}</strong><p>{(event.reasons as string[]).join('; ')}</p><small>Execution {String(event.execution_status)} · Risk {String(event.risk_score)}</small></article>
          )) : <Loading />}</div>
        </section>
      )}
    </>
  )
}

function ProtectedRoute({ admin, children }: { admin: boolean; children: ReactNode }) {
  const { token, role } = useAuth()
  if (!token) return <Navigate to="/login" replace />
  if (admin && role !== 'admin') return <Navigate to="/user" replace />
  if (!admin && role === 'admin') return <Navigate to="/admin" replace />
  return <>{children}</>
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/admin" element={<ProtectedRoute admin><Shell admin><AdminOverview /></Shell></ProtectedRoute>} />
      <Route path="/admin/sessions" element={<ProtectedRoute admin><Shell admin><AdminSessions /></Shell></ProtectedRoute>} />
      <Route path="/admin/alerts" element={<ProtectedRoute admin><Shell admin><AdminTablePage kind="alerts" /></Shell></ProtectedRoute>} />
      <Route path="/admin/approvals" element={<ProtectedRoute admin><Shell admin><AdminApprovals /></Shell></ProtectedRoute>} />
      <Route path="/admin/audit" element={<ProtectedRoute admin><Shell admin><AdminTablePage kind="audit" /></Shell></ProtectedRoute>} />
      <Route path="/admin/health" element={<ProtectedRoute admin><Shell admin><AdminHealth /></Shell></ProtectedRoute>} />
      <Route path="/admin/policies" element={<ProtectedRoute admin><Shell admin><AdminPolicies /></Shell></ProtectedRoute>} />
      <Route path="/user" element={<ProtectedRoute admin={false}><Shell><UserDashboard /></Shell></ProtectedRoute>} />
      <Route path="/user/request" element={<ProtectedRoute admin={false}><Shell><UserRequest /></Shell></ProtectedRoute>} />
      <Route path="/user/activity" element={<ProtectedRoute admin={false}><Shell><UserActivity /></Shell></ProtectedRoute>} />
      <Route path="*" element={<Navigate to="/login" replace />} />
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </BrowserRouter>
  )
}

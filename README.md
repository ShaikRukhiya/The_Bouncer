# THE BOUNCER

**A security gateway for AI agents that use MCP tools.**

AI agents can be given access to files, databases, and messaging tools. A prompt alone is not a reliable security boundary. Bouncer puts a server-side policy gateway between the user or agent and those tools.

Every protected tool request is authenticated, checked against policy and risk rules, and given one of three decisions:

- **ALLOW** - run the request through the MCP server.
- **REQUIRE HUMAN APPROVAL** - hold it until an administrator decides.
- **BLOCK** - stop it before it reaches an MCP server.

Each decision is recorded for review. The demo uses local services and sandbox-only messaging; it does not send messages outside the machine.

## What judges can verify

The **Offline security walkthrough** demonstrates real gateway enforcement with fixed, repeatable scenarios. It does not need Ollama, a hosted model, or an API key.

1. A safe public-file read is allowed.
2. Prompt-injection-like text in a file is detected and logged.
3. An attempt to message an unauthorized recipient is blocked before the messaging tool runs.
4. A message to an allowed sandbox recipient waits for administrator approval; it is not sent while pending.
5. The administrator can review decisions in the Approvals, Alerts, and Audit views.

The walkthrough is a deterministic security demonstration, not an autonomous AI agent. An optional local Ollama agent is described below.

## How it works

```mermaid
flowchart LR
  USER[User UI or optional local agent] --> API[Authenticated FastAPI API]
  API --> AUTH[JWT, roles, and session ownership]
  AUTH --> GW[Mandatory security gateway]
  GW --> CHECK[Policy and deterministic risk checks]
  CHECK --> DECISION{Decision}
  DECISION -->|ALLOW| CLIENT[Official MCP SDK client]
  DECISION -->|REQUIRE HUMAN APPROVAL| APPROVAL[Administrator approval]
  DECISION -->|BLOCK| AUDIT[SQLite audit and risk history]
  APPROVAL -->|Approved| CLIENT
  APPROVAL -->|Rejected or expired| AUDIT
  CLIENT --> FS[Filesystem MCP server]
  CLIENT --> DB[Database MCP server]
  CLIENT --> MSG[Sandbox messaging MCP server]
  GW --> AUDIT
```

The image below is the team's hand-drawn architecture diagram. The flowchart above summarizes the implemented request path.

<p align="center">
  <img src="docs/images/bouncer-architecture-sketch.jpg" alt="Hand-drawn Bouncer architecture diagram showing the gateway, policy engine, allow, approval, and block decisions, MCP servers, and audit log" width="520">
</p>

## Quick start

### Requirements

- Python 3.11 or newer
- Node.js 20 or newer

### Install and configure

Run these commands from the project folder in PowerShell:

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
Copy-Item .env.example .env
Set-Location frontend
npm install
Set-Location ..
```

Edit `.env` before starting the backend:

- Replace `SECRET_KEY` with a long, random value.
- Set `BOUNCER_ADMIN_EMAIL` and `BOUNCER_ADMIN_PASSWORD` for the administrator account.

Keep `.env` private; it is excluded from Git. Public registration creates regular-user accounts only. The administrator account is bootstrapped from these environment variables when the backend starts.

### Start the app

Open two PowerShell terminals in the project folder.

Terminal 1 - backend:

```powershell
.\start-backend.ps1
```

Terminal 2 - frontend:

```powershell
.\start-frontend.ps1
```

Open:

- App: <http://127.0.0.1:5173>
- API documentation: <http://127.0.0.1:8001/docs>

## Five-minute judge demo

1. Register or sign in as a regular user.
2. Create a session and open **Offline security walkthrough**.
3. Run **Safe read** and show the `ALLOW` decision.
4. Run **Prompt injection detection** and show the detection and alert/audit record.
5. Run **Blocked exfiltration attempt** and show that the unauthorized message is blocked before the messaging MCP server runs.
6. Run **Human approval required**. Show that the sandbox message remains pending and is not sent.
7. Sign in as the administrator and review the pending request in **Approvals**. If approved, the sandbox-only operation executes locally.
8. Show the related session, alert, and audit history.

For simultaneous user and admin views, use separate browser profiles (or a normal window and an InPrivate window). Tabs in the same profile share login state.

## Decision outcomes

| Decision | What happens | Example |
|---|---|---|
| `ALLOW` | The gateway invokes the MCP tool. | Read the public demo policy file. |
| `REQUIRE_HUMAN_APPROVAL` | The request is held until an administrator approves or rejects it. | Send a message to an allowed sandbox recipient. |
| `BLOCK` | The MCP tool is not invoked. | Attempt to send a message to a recipient outside the allowlist. |

## Local MCP servers

Bouncer uses local FastMCP servers for filesystem, database, and messaging tools. For each tool request, the gateway starts the server as a local stdio subprocess, connects with the official MCP Python SDK client, discovers available tools, and invokes an approved call. The React app can submit requests only through the authenticated gateway API.

The normal app workflow starts these subprocesses automatically. Manual server commands are only needed for independent MCP inspection:

```powershell
Set-Location backend
& .\.venv\Scripts\python.exe -m app.mcp_servers.filesystem_server
& .\.venv\Scripts\python.exe -m app.mcp_servers.database_server
& .\.venv\Scripts\python.exe -m app.mcp_servers.messaging_server
```

Demo data is local: files are in `backend/demo/files`, and the demo database is `backend/demo/bouncer.db`. The prompt-injection example is `backend/demo/files/injection_demo.txt`.

## Risk scoring

Risk rules are deterministic and the score is capped at 100. Each change is recorded in `risk_history` and shown in the session timeline.

| Rule | Default increase |
|---|---:|
| Sensitive file read | 8 |
| Repeated sensitive file read | 20 |
| Bulk or sensitive access threshold | 25 |
| Sensitive database access | 10 |
| Denied operation | 15 |
| Repeated denied request | 15 |
| Pending approval | 6 |
| External transfer attempt | 40 |
| Prompt-injection-like MCP output | 20 |
| Sensitive read followed by messaging | 15 |
| Restricted resource attempt | 18 |

Risk levels: `0-24` LOW, `25-49` MEDIUM, `50-74` HIGH, and `75-100` CRITICAL.

## Optional local AI agent

The optional Agent Runner uses [Ollama for Windows](https://ollama.com/download) on the same computer. It is not required for the judge walkthrough and uses no hosted model account or API key.

```powershell
ollama pull qwen2.5:3b
```

Set `OLLAMA_BASE_URL` or `OLLAMA_MODEL` in `.env` if needed, then restart the backend. The agent refuses non-loopback model endpoints. Its proposed tool calls go through the same authentication, gateway, policy, approval, and audit flow as manual requests; it never calls an MCP server directly. It stops on a block, pending approval, detected prompt injection, or its five-tool safety limit. If Ollama is unavailable, the manual request form and offline walkthrough remain usable.

## Tests

Backend:

```powershell
Set-Location backend
& ..\.venv\Scripts\python.exe -m pytest -q
Set-Location ..
```

Frontend:

```powershell
Set-Location frontend
npm test
npm run build
npm run lint
Set-Location ..
```

## Current limitations

- MCP servers use local stdio subprocesses rather than remote transports. A fresh server process is started per tool request.
- Database MCP updates append to local demo record details; arbitrary SQL mutations are not exposed.
- Messaging is restricted to local sandbox recipients.
- Logout clears the client-side session; refresh-token revocation and distributed token denylisting are not implemented.



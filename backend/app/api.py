import json
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import create_access_token, hash_password, require_admin, verify_password, get_current_user
from app.database import get_db
from app.models import (
    AgentSession, Approval, ApprovalStatus, AuditLog, Decision,
    RiskHistory, SecurityAlert, SecurityPolicy, SessionStatus, ToolEvent, User, UserRole,
)
from app.schemas import (
    AgentRequest, AgentRunRequest, ApprovalDecision, LoginRequest, RegisterRequest,
    SecurityPolicyCreate, SecurityPolicyEnabledUpdate, SessionCreate, SessionResponse, TokenResponse, UserResponse,
)
from app.gateway import Gateway
from app.agent import LocalAgent


router = APIRouter()
gateway = Gateway()
local_agent = LocalAgent()


def user_response(user: User) -> dict:
    return {
        "id": user.id, "email": user.email, "full_name": user.full_name,
        "role": user.role.value, "created_at": user.created_at,
    }


def session_response(session: AgentSession) -> dict:
    return {
        "id": session.id, "user_id": session.user_id, "name": session.name,
        "status": session.status.value, "risk_score": session.risk_score,
        "risk_classification": session.risk_classification,
        "total_tool_calls": session.total_tool_calls,
        "denied_operations": session.denied_operations,
        "sensitive_file_accesses": session.sensitive_file_accesses,
        "sensitive_database_accesses": session.sensitive_database_accesses,
        "pending_approvals": session.pending_approvals,
        "external_transfer_attempts": session.external_transfer_attempts,
        "created_at": session.created_at, "updated_at": session.updated_at,
        "last_activity_at": session.last_activity_at,
    }


@router.post("/auth/register", response_model=UserResponse, tags=["authentication"])
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    existing = db.scalar(select(User).where(func.lower(User.email) == payload.email.lower()))
    if existing:
        raise HTTPException(409, "A user with this email already exists")
    user = User(
        email=payload.email.lower(), full_name=payload.full_name,
        password_hash=hash_password(payload.password), role=UserRole.regular,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user_response(user)


@router.post("/auth/login", response_model=TokenResponse, tags=["authentication"])
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(func.lower(User.email) == payload.email.lower()))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    return {"access_token": create_access_token(user.id, user.role), "role": user.role.value}


@router.post("/auth/logout", tags=["authentication"])
def logout(user: User = Depends(get_current_user)):
    return {"logged_out": True}


@router.get("/users/me", response_model=UserResponse, tags=["users"])
def me(user: User = Depends(get_current_user)):
    return user_response(user)


@router.get("/users", tags=["users"])
def users(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(User).order_by(User.created_at.desc())).all()
    return [user_response(row) for row in rows]


@router.post("/sessions", response_model=SessionResponse, tags=["sessions"])
def create_session(payload: SessionCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    item = AgentSession(user_id=user.id, name=payload.name)
    db.add(item)
    db.commit()
    db.refresh(item)
    return session_response(item)


@router.get("/sessions", tags=["sessions"])
def list_sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == UserRole.admin:
        rows = db.scalars(select(AgentSession).order_by(AgentSession.updated_at.desc())).all()
    else:
        rows = db.scalars(
            select(AgentSession).where(AgentSession.user_id == user.id).order_by(AgentSession.updated_at.desc())
        ).all()
    responses = []
    for row in rows:
        item = session_response(row)
        if user.role == UserRole.admin:
            owner = db.get(User, row.user_id)
            item["user_email"] = owner.email if owner else "unknown"
        responses.append(item)
    return responses


@router.get("/sessions/{session_id}", tags=["sessions"])
def get_session(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    item = db.get(AgentSession, session_id)
    if item is None:
        raise HTTPException(404, "Session not found")
    if user.role != UserRole.admin and item.user_id != user.id:
        raise HTTPException(403, "Session does not belong to the current user")
    return session_response(item)


@router.post("/requests", tags=["gateway"])
def submit_request(payload: AgentRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return gateway.evaluate(db, user, payload.session_id, payload.server, payload.tool, payload.arguments)


@router.get("/agent/status", tags=["agent"])
def local_agent_status(user: User = Depends(get_current_user)):
    return local_agent.ollama.status()


@router.post("/agent/run", tags=["agent"])
def run_local_agent(
    payload: AgentRunRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return local_agent.run(db, user, gateway, payload.session_id, payload.prompt)


@router.get("/sessions/{session_id}/timeline", tags=["monitoring"])
def timeline(session_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    session = db.get(AgentSession, session_id)
    if session is None:
        raise HTTPException(404, "Session not found")
    if user.role != UserRole.admin and session.user_id != user.id:
        raise HTTPException(403, "Session does not belong to the current user")
    events = db.scalars(select(ToolEvent).where(ToolEvent.session_id == session_id).order_by(ToolEvent.created_at)).all()
    history = db.scalars(select(RiskHistory).where(RiskHistory.session_id == session_id).order_by(RiskHistory.created_at)).all()
    return {
        "session": session_response(session),
        "events": [
            {"id": e.id, "server": e.server, "tool": e.tool, "arguments": json.loads(e.arguments),
             "decision": e.decision.value, "reasons": json.loads(e.reasons), "risk_score": e.risk_score,
             "result": json.loads(e.result) if e.result else None,
             "execution_status": e.execution_status, "created_at": e.created_at}
            for e in events
        ],
        "risk_history": [{"score": h.score, "classification": h.classification,
                          "reasons": json.loads(h.reasons), "created_at": h.created_at} for h in history],
    }


@router.get("/approvals", tags=["approvals"])
def list_approvals(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    query = select(Approval).order_by(Approval.created_at.desc())
    if user.role != UserRole.admin:
        query = query.where(Approval.user_id == user.id)
    rows = db.scalars(query).all()
    response = []
    for row in rows:
        requester = db.get(User, row.user_id)
        response.append({
            "id": row.id, "session_id": row.session_id, "server": row.server, "tool": row.tool,
            "arguments": json.loads(row.arguments), "reasons": json.loads(row.reasons),
            "status": row.status.value, "requesting_user": requester.email if requester else "unknown",
            "created_at": row.created_at,
        })
    return response


@router.post("/approvals/{approval_id}/decision", tags=["approvals"])
def decide_approval(approval_id: str, payload: ApprovalDecision, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    return gateway.decide(db, admin, approval_id, payload.approved, payload.reason)


@router.get("/alerts", tags=["alerts"])
def alerts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    query = select(SecurityAlert).order_by(SecurityAlert.created_at.desc())
    if user.role != UserRole.admin:
        query = query.where(SecurityAlert.user_id == user.id)
    rows = db.scalars(query).all()
    return [{"id": r.id, "session_id": r.session_id, "user_id": r.user_id,
             "severity": r.severity.value, "description": r.description,
             "investigated": r.investigated, "created_at": r.created_at} for r in rows]


@router.post("/alerts/{alert_id}/investigate", tags=["alerts"])
def investigate_alert(alert_id: str, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    alert.investigated = True
    db.commit()
    return {"id": alert.id, "investigated": True}


@router.get("/audit", tags=["audit"])
def audit(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    decision: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
):
    query = select(AuditLog).order_by(AuditLog.created_at.desc())
    if user.role != UserRole.admin:
        query = query.join(AgentSession, AgentSession.id == AuditLog.session_id, isouter=True).where(
            (AuditLog.user_id == user.id) | (AgentSession.user_id == user.id)
        )
    if decision:
        query = query.where(AuditLog.decision == decision)
    if session_id:
        query = query.where(AuditLog.session_id == session_id)
    if action:
        query = query.where(AuditLog.action.ilike(f"%{action}%"))
    if user_id and user.role == UserRole.admin:
        query = query.where(AuditLog.user_id == user_id)
    rows = db.scalars(query).all()
    return [{"id": r.id, "session_id": r.session_id, "user_id": r.user_id,
             "action": r.action, "decision": r.decision, "explanation": r.explanation,
             "created_at": r.created_at} for r in rows]


@router.get("/dashboard", tags=["monitoring"])
def dashboard(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    total_users = db.scalar(select(func.count(User.id))) or 0
    total_calls = db.scalar(select(func.count(ToolEvent.id))) or 0
    allowed = db.scalar(select(func.count(ToolEvent.id)).where(ToolEvent.decision == Decision.allow)) or 0
    blocked = db.scalar(select(func.count(ToolEvent.id)).where(ToolEvent.decision == Decision.block)) or 0
    pending = db.scalar(select(func.count(Approval.id)).where(Approval.status == ApprovalStatus.pending)) or 0
    active = db.scalar(select(func.count(AgentSession.id)).where(AgentSession.status == SessionStatus.active)) or 0
    high = db.scalar(select(func.count(AgentSession.id)).where(AgentSession.risk_score >= 50)) or 0
    from app.models import AlertSeverity
    critical = db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.severity == AlertSeverity.critical)) or 0
    return {"total_users": total_users, "total_tool_calls": total_calls, "allowed_requests": allowed, "blocked_requests": blocked,
            "pending_approvals": pending, "active_sessions": active, "high_risk_sessions": high,
            "critical_alerts": critical}


@router.get("/policies", tags=["security-policies"])
def list_policies(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(SecurityPolicy).order_by(SecurityPolicy.created_at.desc())).all()
    return [
        {
            "id": row.id, "name": row.name, "server": row.server, "tool": row.tool,
            "effect": row.effect, "sensitivity": row.sensitivity,
            "allowed_roles": json.loads(row.allowed_roles), "enabled": row.enabled,
            "description": row.description,
        }
        for row in rows
    ]


@router.post("/policies", tags=["security-policies"])
def create_policy(payload: SecurityPolicyCreate, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    existing = db.scalar(select(SecurityPolicy).where(SecurityPolicy.name == payload.name))
    if existing:
        raise HTTPException(409, "A policy with this name already exists")
    invalid_roles = set(payload.allowed_roles) - {"regular", "admin"}
    if invalid_roles:
        raise HTTPException(400, "allowed_roles contains an invalid role")
    policy = SecurityPolicy(
        name=payload.name,
        server=payload.server,
        tool=payload.tool,
        effect=payload.effect,
        sensitivity=payload.sensitivity,
        allowed_roles=json.dumps(payload.allowed_roles),
        description=payload.description,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return {"id": policy.id, "name": policy.name, "effect": policy.effect, "enabled": policy.enabled}


@router.patch("/policies/{policy_id}", tags=["security-policies"])
def update_policy(
    policy_id: str,
    payload: SecurityPolicyEnabledUpdate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    policy = db.get(SecurityPolicy, policy_id)
    if policy is None:
        raise HTTPException(404, "Security policy not found")
    policy.enabled = payload.enabled
    db.commit()
    return {"id": policy.id, "name": policy.name, "enabled": policy.enabled}


@router.get("/mcp/health", tags=["monitoring"])
def mcp_health(admin: User = Depends(require_admin)):
    return gateway.health()

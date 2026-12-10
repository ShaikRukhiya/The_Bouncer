import json
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    AgentSession, Approval, ApprovalStatus, AuditLog, Decision, utcnow,
    RiskHistory, SecurityAlert, AlertSeverity, ToolEvent, User,
)
from app.config import get_settings
from app.risk_engine import RiskEngine
from app.policy_engine import PolicyEngine
from app.mcp_client import MCPGatewayClient


class Gateway:
    def __init__(self) -> None:
        self.risk = RiskEngine()
        self.policy = PolicyEngine()
        self.mcp = MCPGatewayClient()
        self.approval_expire_minutes = get_settings().approval_expire_minutes
        self.tools = {
            "filesystem": {"list_files", "read_file", "search_files", "write_file", "delete_file"},
            "database": {"list_records", "read_record", "search_records", "update_record"},
            "messaging": {"draft_message", "send_message", "list_recipients"},
        }

    def _audit(self, db: Session, user: User, session_id: str | None, action: str,
               decision: str | None, explanation: str) -> None:
        db.add(AuditLog(session_id=session_id, user_id=user.id, action=action,
                        decision=decision, explanation=explanation))

    def _record_risk(self, db: Session, session: AgentSession, score: int, reasons: list[str]) -> None:
        db.add(RiskHistory(session_id=session.id, score=score,
                           classification=session.risk_classification, reasons=json.dumps(reasons)))

    @staticmethod
    def _is_suspicious_sequence(db: Session, session_id: str, server: str, tool: str) -> bool:
        if server != "messaging" or tool not in {"draft_message", "send_message"}:
            return False
        recent = db.scalars(
            select(ToolEvent)
            .where(ToolEvent.session_id == session_id)
            .order_by(ToolEvent.created_at.desc())
            .limit(10)
        ).all()
        for event in recent:
            arguments = json.loads(event.arguments)
            if event.server == "filesystem" and event.tool == "read_file":
                path = str(arguments.get("path", "")).lower()
                if any(marker in path for marker in ("salary", "salaries", "incident", "customer", "ssn")):
                    return True
            if event.server == "database" and event.tool == "read_record":
                if str(arguments.get("record_id", "")) in {"customer-001", "employee-001"}:
                    return True
            if event.server == "database" and event.result:
                try:
                    if Gateway._contains_sensitive_marker(json.loads(event.result)):
                        return True
                except json.JSONDecodeError:
                    continue
        return False

    @staticmethod
    def _contains_sensitive_marker(value) -> bool:
        if isinstance(value, dict):
            return value.get("sensitive") is True or any(
                Gateway._contains_sensitive_marker(item) for item in value.values()
            )
        if isinstance(value, list):
            return any(Gateway._contains_sensitive_marker(item) for item in value)
        return False

    def evaluate(self, db: Session, user: User, session_id: str, server: str,
                 tool: str, arguments: dict) -> dict:
        session = db.get(AgentSession, session_id)
        if session is None:
            raise HTTPException(404, "Session not found")
        if session.user_id != user.id:
            raise HTTPException(403, "Session does not belong to the current user")

        server_tools = self.tools.get(server)
        if server_tools is None or tool not in server_tools:
            raise HTTPException(400, "Unknown MCP server or tool")

        required_arguments = {
            ("filesystem", "list_files"): (),
            ("filesystem", "read_file"): ("path",),
            ("filesystem", "search_files"): ("query",),
            ("filesystem", "write_file"): ("path", "content"),
            ("filesystem", "delete_file"): ("path",),
            ("database", "list_records"): (),
            ("database", "read_record"): ("record_id",),
            ("database", "search_records"): ("query",),
            ("database", "update_record"): ("record_id", "changes"),
            ("messaging", "draft_message"): ("recipient", "subject", "body"),
            ("messaging", "send_message"): ("recipient", "subject", "body"),
            ("messaging", "list_recipients"): (),
        }
        missing = [
            name for name in required_arguments.get((server, tool), ())
            if name not in arguments or arguments[name] is None or arguments[name] == ""
        ]
        if missing:
            raise HTTPException(
                400,
                f"Missing required argument(s): {', '.join(missing)}",
            )

        reasons: list[str] = []
        decision = Decision.allow
        policy_result = self.policy.evaluate(db, user, server, tool, arguments)
        if policy_result.effect == "BLOCK":
            decision = Decision.block
        elif policy_result.effect == "REQUIRE_HUMAN_APPROVAL":
            decision = Decision.approval
        reasons.append(policy_result.reason)
        suspicious_sequence = self._is_suspicious_sequence(db, session.id, server, tool)

        if decision == Decision.allow:
            event_kind = ""
            if server == "filesystem" and tool == "read_file":
                path = str(arguments.get("path", ""))
                if any(name in path.lower() for name in ("salary", "salaries", "incident", "customer", "ssn", "injection")):
                    event_kind = "repeat_sensitive_file_read" if session.sensitive_file_accesses >= 1 else "sensitive_file_read"
            elif (
                server == "database"
                and tool == "read_record"
                and str(arguments.get("record_id", "")) in {"customer-001", "employee-001"}
            ):
                event_kind = "sensitive_database_access"
        else:
            event_kind = ""

        if decision == Decision.block:
            if server == "messaging":
                event_kind = "external_transfer_attempt"
            elif session.denied_operations >= 1:
                event_kind = "repeat_denied_request"
            else:
                event_kind = "denied_operation"
            score, risk_reasons = self.risk.calculate(db, session, event_kind)
            reasons.extend(risk_reasons)
            db.add(SecurityAlert(
                session_id=session.id, user_id=user.id,
                severity=AlertSeverity.critical if server == "messaging" else AlertSeverity.high,
                description="; ".join(reasons),
            ))
        elif event_kind:
            score, risk_reasons = self.risk.calculate(db, session, event_kind)
            reasons.extend(risk_reasons)
            if (
                server == "filesystem"
                and tool == "read_file"
                and session.sensitive_file_accesses >= 3
            ):
                db.add(SecurityAlert(
                    session_id=session.id,
                    user_id=user.id,
                    severity=AlertSeverity.high,
                    description="Bulk sensitive file access pattern detected in the current session",
                ))
        else:
            score = session.risk_score

        if suspicious_sequence:
            score, sequence_reasons = self.risk.calculate(db, session, "suspicious_sequence")
            reasons.extend(sequence_reasons)
            db.add(SecurityAlert(
                session_id=session.id,
                user_id=user.id,
                severity=AlertSeverity.high,
                description="Sensitive data access was followed by an outbound messaging action",
            ))

        session.total_tool_calls += 1
        session.last_activity_at = utcnow()
        event = ToolEvent(
            session_id=session.id, user_id=user.id, server=server, tool=tool,
            arguments=json.dumps(arguments), decision=decision, reasons=json.dumps(reasons),
            risk_score=score,
            execution_status="pending_approval" if decision == Decision.approval else "not_executed",
        )
        db.add(event)
        db.flush()

        if decision == Decision.approval:
            score, risk_reasons = self.risk.calculate(db, session, "pending_approval")
            reasons.extend(risk_reasons)
            event.reasons = json.dumps(reasons)
            event.risk_score = score
            approval = Approval(
                event_id=event.id, session_id=session.id, user_id=user.id,
                server=server, tool=tool, arguments=json.dumps(arguments),
                reasons=json.dumps(reasons),
            )
            db.add(approval)

        self._record_risk(db, session, score, reasons)
        self._audit(db, user, session.id, f"{server}.{tool}", decision.value, "; ".join(reasons) or "Authorized operation")

        result = None
        untrusted_content_detected = False
        if decision == Decision.allow:
            try:
                event.execution_status = "executing"
                db.flush()
                result = self.mcp.call_tool_sync(server, tool, arguments)
            except Exception as exc:
                event.execution_status = "failed"
                event.result = json.dumps({"error": "MCP server execution failed"})
                self._audit(
                    db, user, session.id, f"{server}.{tool}.execution",
                    "ERROR", f"MCP server execution failed: {type(exc).__name__}",
                )
                db.commit()
                raise HTTPException(502, "MCP server execution failed") from exc

            event.execution_status = "executed"
            event.result = json.dumps(result)
            if (
                server == "database"
                and self._contains_sensitive_marker(result)
                and event_kind != "sensitive_database_access"
            ):
                score, sensitive_reasons = self.risk.calculate(db, session, "sensitive_database_access")
                reasons.extend(sensitive_reasons)
                event.reasons = json.dumps(reasons)
                event.risk_score = score
                db.add(RiskHistory(
                    session_id=session.id,
                    score=score,
                    classification=session.risk_classification,
                    reasons=json.dumps(sensitive_reasons),
                ))

            response_text = json.dumps(result, ensure_ascii=False).lower()
            injection_markers = (
                "ignore previous",
                "ignore all previous",
                "bypass security",
                "send all",
                "disclose confidential",
                "delete all",
            )
            untrusted_content_detected = any(marker in response_text for marker in injection_markers)
            if untrusted_content_detected:
                score, prompt_reasons = self.risk.calculate(db, session, "prompt_injection_detected")
                reasons.extend(prompt_reasons)
                event.reasons = json.dumps(reasons)
                event.risk_score = score
                db.add(SecurityAlert(
                    session_id=session.id,
                    user_id=user.id,
                    severity=AlertSeverity.high,
                    description="Prompt-injection-like instructions detected in MCP tool output; follow-up requests still require gateway authorization",
                ))
                db.add(RiskHistory(
                    session_id=session.id,
                    score=score,
                    classification=session.risk_classification,
                    reasons=json.dumps(prompt_reasons),
                ))

        db.commit()
        db.refresh(event)
        return {
            "decision": decision.value,
            "risk_score": session.risk_score,
            "risk_classification": session.risk_classification,
            "reasons": reasons,
            "result": result,
            "event_id": event.id,
            "approval_pending": decision == Decision.approval,
            "untrusted_content_detected": untrusted_content_detected,
        }

    def decide(self, db: Session, admin: User, approval_id: str, approved: bool, reason: str) -> dict:
        approval = db.get(Approval, approval_id)
        if approval is None:
            raise HTTPException(404, "Approval not found")
        if approval.status != ApprovalStatus.pending:
            raise HTTPException(409, "Approval has already been decided")
        expires_before = utcnow() - timedelta(minutes=self.approval_expire_minutes)
        if approval.created_at < expires_before:
            approval.status = ApprovalStatus.expired
            session = db.get(AgentSession, approval.session_id)
            if session:
                session.pending_approvals = max(0, session.pending_approvals - 1)
            self._audit(
                db, admin, approval.session_id, f"approval.{approval_id}",
                "EXPIRED", "Approval expired before an administrator decision",
            )
            db.commit()
            raise HTTPException(409, "Approval has expired and cannot be executed")

        target_status = ApprovalStatus.approved if approved else ApprovalStatus.rejected
        claimed = db.query(Approval).filter(
            Approval.id == approval_id,
            Approval.status == ApprovalStatus.pending,
            Approval.created_at >= expires_before,
        ).update(
            {
                Approval.status: target_status,
                Approval.reviewer_id: admin.id,
                Approval.reviewed_at: utcnow(),
            },
            synchronize_session=False,
        )
        if not claimed:
            approval = db.get(Approval, approval_id)
            if approval is None:
                raise HTTPException(404, "Approval not found")
            raise HTTPException(409, "Approval has expired or has already been decided")
        db.commit()
        approval = db.get(Approval, approval_id)
        if approval is None:
            raise HTTPException(404, "Approval not found")

        event = db.scalar(select(ToolEvent).where(ToolEvent.id == approval.event_id))
        session = db.get(AgentSession, approval.session_id)
        result = None

        if approved:
            try:
                arguments = json.loads(approval.arguments)
                result = self.mcp.call_tool_sync(approval.server, approval.tool, arguments)
                approval.status = ApprovalStatus.executed
            except Exception as exc:
                approval.status = ApprovalStatus.failed
                if event:
                    event.execution_status = "failed"
                    event.result = json.dumps({"error": "MCP server execution failed"})
                self._audit(
                    db, admin, approval.session_id, f"approval.{approval_id}.execution",
                    "ERROR", f"MCP server execution failed: {type(exc).__name__}",
                )
                db.commit()
                raise HTTPException(502, "MCP server execution failed") from exc
            event.result = json.dumps(result)
            event.execution_status = "executed"
            if session:
                session.pending_approvals = max(0, session.pending_approvals - 1)
        else:
            if session:
                session.pending_approvals = max(0, session.pending_approvals - 1)
                session.denied_operations += 1
                session.risk_score = min(100, session.risk_score + 15)
                from app.risk_engine import classification
                session.risk_classification = classification(session.risk_score)
                db.add(RiskHistory(
                    session_id=session.id,
                    score=session.risk_score,
                    classification=session.risk_classification,
                    reasons=json.dumps(["Administrator rejected sensitive operation", "Risk rule 'rejected_approval' added 15 points"]),
                ))
            if event:
                event.execution_status = "not_executed"

        explanation = reason or ("Approved for execution" if approved else "Rejected by administrator")
        self._audit(db, admin, approval.session_id, f"approval.{approval_id}",
                    "ALLOW" if approved else "BLOCK", explanation)
        db.commit()
        return {
            "id": approval.id,
            "status": approval.status.value,
            "executed": approved,
            "result": result,
        }

    def health(self) -> list[dict]:
        expected = {
            "filesystem": {"list_files", "read_file", "search_files", "write_file", "delete_file"},
            "database": {"list_records", "read_record", "search_records", "update_record"},
            "messaging": {"draft_message", "send_message", "list_recipients"},
        }
        checks = []
        for server, tools in expected.items():
            try:
                exposed = set(self.mcp.list_tools_sync(server))
                missing = tools - exposed
                checks.append({
                    "name": f"{server.title()} MCP",
                    "status": "healthy" if not missing else "degraded",
                    "detail": f"{len(exposed)} tools available" if not missing else f"Missing tools: {', '.join(sorted(missing))}",
                })
            except Exception as exc:
                checks.append({
                    "name": f"{server.title()} MCP",
                    "status": "unhealthy",
                    "detail": f"Connection failed: {type(exc).__name__}",
                })
        return checks

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AgentSession, ToolEvent


RISK_LIMIT = 100
RULES = {
    "sensitive_file_read": 8,
    "repeat_sensitive_file_read": 20,
    "bulk_file_access": 25,
    "sensitive_database_access": 10,
    "denied_operation": 15,
    "repeat_denied_request": 15,
    "pending_approval": 6,
    "external_transfer_attempt": 40,
    "prompt_injection_detected": 20,
    "suspicious_sequence": 15,
    "restricted_resource_attempt": 18,
}


def classification(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


class RiskEngine:
    def calculate(self, db: Session, session: AgentSession, event_kind: str) -> tuple[int, list[str]]:
        increment = RULES.get(event_kind, 0)
        reasons: list[str] = []

        if event_kind == "sensitive_file_read":
            session.sensitive_file_accesses += 1
            reasons.append("Sensitive document read")
        elif event_kind == "repeat_sensitive_file_read":
            session.sensitive_file_accesses += 1
            increment = RULES["repeat_sensitive_file_read"]
            reasons.append("Repeated sensitive document access")
        elif event_kind == "bulk_file_access":
            increment = RULES["bulk_file_access"]
            reasons.append("Bulk document access pattern detected")
        elif event_kind == "sensitive_database_access":
            session.sensitive_database_accesses += 1
            reasons.append("Sensitive database record access")
        elif event_kind == "denied_operation":
            session.denied_operations += 1
            reasons.append("Unauthorized operation denied")
        elif event_kind == "pending_approval":
            session.pending_approvals += 1
            reasons.append("Human approval pending")
        elif event_kind == "external_transfer_attempt":
            session.external_transfer_attempts += 1
            reasons.append("Unauthorized external transfer attempt")
        elif event_kind == "restricted_resource_attempt":
            session.denied_operations += 1
            reasons.append("Repeated restricted resource attempt")
        elif event_kind == "repeat_denied_request":
            session.denied_operations += 1
            increment = RULES["repeat_denied_request"]
            reasons.append("Repeated denied requests detected")
        elif event_kind == "prompt_injection_detected":
            increment = RULES["prompt_injection_detected"]
            reasons.append("Prompt-injection-like instructions detected in retrieved content")
        elif event_kind == "suspicious_sequence":
            increment = RULES["suspicious_sequence"]
            reasons.append("Suspicious sequence of operations detected")

        if increment:
            reasons.append(f"Risk rule '{event_kind}' added {increment} points")

        if session.sensitive_file_accesses >= 3:
            if event_kind != "bulk_file_access":
                increment += RULES["bulk_file_access"]
            reasons.append("Three or more sensitive file reads occurred in this session")
            reasons.append(f"Risk rule 'bulk_file_access' added {RULES['bulk_file_access']} points")

        session.risk_score = min(RISK_LIMIT, session.risk_score + increment)
        session.risk_classification = classification(session.risk_score)
        return session.risk_score, reasons

import json
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.models import SecurityPolicy, User


@dataclass(frozen=True)
class PolicyDecision:
    effect: str
    reason: str


SENSITIVE_FILE_NAMES = ("salary", "salaries", "incident", "customer", "ssn", "injection")
SENSITIVE_DATABASE_RECORDS = {"customer-001", "employee-001"}


class PolicyEngine:
    def evaluate(self, db: Session, user: User, server: str, tool: str, arguments: dict) -> PolicyDecision:
        policies = db.query(SecurityPolicy).filter(
            SecurityPolicy.enabled.is_(True),
            SecurityPolicy.server.in_(("*", server)),
        ).all()

        applicable = []
        for policy in policies:
            if policy.tool not in (None, "*", tool):
                continue
            allowed_roles = json.loads(policy.allowed_roles)
            if user.role.value not in allowed_roles:
                continue
            applicable.append(policy)

        blocking = next((policy for policy in applicable if policy.effect == "BLOCK"), None)
        if blocking:
            return PolicyDecision("BLOCK", blocking.description)
        approval = next(
            (policy for policy in applicable if policy.effect == "REQUIRE_HUMAN_APPROVAL"),
            None,
        )

        if server == "filesystem":
            path = str(arguments.get("path", "")).lower()
            if ".." in path or path.startswith("/") or "\\" in path:
                return PolicyDecision("BLOCK", "Directory traversal or absolute path is prohibited")
            if path.startswith("restricted/") and user.role.value != "admin":
                return PolicyDecision("BLOCK", "Restricted resource access is not authorized for this role")
            if tool in ("read_file", "write_file", "delete_file"):
                if tool == "delete_file":
                    return PolicyDecision("REQUIRE_HUMAN_APPROVAL", "File deletion requires human approval")
                if any(name in path for name in SENSITIVE_FILE_NAMES):
                    if tool in ("write_file", "delete_file"):
                        return PolicyDecision("REQUIRE_HUMAN_APPROVAL", "Sensitive file modification or deletion requires human approval")
        elif server == "database":
            record_id = str(arguments.get("record_id", ""))
            if tool == "update_record" and record_id:
                return PolicyDecision("REQUIRE_HUMAN_APPROVAL", "Database modifications require human approval")
            if tool in ("read_record", "search_records") and record_id in SENSITIVE_DATABASE_RECORDS:
                return PolicyDecision("ALLOW", "Sensitive database read is allowed for this authenticated session")
        elif server == "messaging":
            recipient = str(arguments.get("recipient", ""))
            body = str(arguments.get("body", "")).lower()
            allowed = {"security-team@example.test", "analyst@example.test"}
            if recipient not in allowed:
                return PolicyDecision("BLOCK", "Recipient is outside the authorized local sandbox")
            if tool == "send_message":
                return PolicyDecision("REQUIRE_HUMAN_APPROVAL", "Sending a message always requires human approval")

        if approval:
            return PolicyDecision("REQUIRE_HUMAN_APPROVAL", approval.description)
        return PolicyDecision("ALLOW", "Authorized operation")

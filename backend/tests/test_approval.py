from datetime import timedelta

from app.models import Approval, User, UserRole, utcnow
from app.database import SessionLocal
from app.auth import hash_password


def test_admin_can_approve_pending_operation(client):
    regular = client.post("/api/auth/register", json={
        "email": "approval-user@example.com",
        "full_name": "Approval User",
        "password": "A-very-secure-password-123!",
    })
    assert regular.status_code == 200
    regular_login = client.post("/api/auth/login", json={
        "email": "approval-user@example.com",
        "password": "A-very-secure-password-123!",
    })
    headers = {"Authorization": f"Bearer {regular_login.json()['access_token']}"}
    session = client.post("/api/sessions", headers=headers, json={"name": "Approval demo"})
    session_id = session.json()["id"]

    pending = client.post("/api/requests", headers=headers, json={
        "session_id": session_id,
        "server": "filesystem",
        "tool": "delete_file",
        "arguments": {"path": "public_policy.txt"},
    })
    assert pending.status_code == 200
    assert pending.json()["decision"] == "REQUIRE_HUMAN_APPROVAL"

    db = SessionLocal()
    admin = User(
        email="admin@example.com",
        full_name="Bouncer Admin",
        password_hash=hash_password("An-admin-password-123!"),
        role=UserRole.admin,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    db.close()

    admin_login = client.post("/api/auth/login", json={
        "email": "admin@example.com",
        "password": "An-admin-password-123!",
    })
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

    approvals = client.get("/api/approvals", headers=admin_headers)
    approval_id = approvals.json()[0]["id"]
    approved = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"approved": True, "reason": "Validated by the administrator"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "executed"

    duplicate = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"approved": True, "reason": "Duplicate"},
    )
    assert duplicate.status_code == 409


def test_rejected_operation_never_executes(client):
    regular = client.post("/api/auth/register", json={
        "email": "reject-user@example.com",
        "full_name": "Reject User",
        "password": "A-very-secure-password-123!",
    })
    assert regular.status_code == 200
    login = client.post("/api/auth/login", json={
        "email": "reject-user@example.com",
        "password": "A-very-secure-password-123!",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    session = client.post("/api/sessions", headers=headers, json={"name": "Reject demo"})

    pending = client.post("/api/requests", headers=headers, json={
        "session_id": session.json()["id"],
        "server": "database",
        "tool": "update_record",
        "arguments": {"record_id": "employee-001", "changes": {"salary": 1}},
    })
    assert pending.json()["decision"] == "REQUIRE_HUMAN_APPROVAL"

    db = SessionLocal()
    admin = User(email="reject-admin@example.com", full_name="Reject Admin",
                 password_hash=hash_password("An-admin-password-123!"), role=UserRole.admin)
    db.add(admin)
    db.commit()
    db.refresh(admin)
    db.close()
    admin_login = client.post("/api/auth/login", json={
        "email": "reject-admin@example.com",
        "password": "An-admin-password-123!",
    })
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
    approval = client.get("/api/approvals", headers=admin_headers).json()[0]

    rejected = client.post(
        f"/api/approvals/{approval['id']}/decision",
        headers=admin_headers,
        json={"approved": False, "reason": "Not authorized"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["executed"] is False
    assert rejected.json()["result"] is None


def test_approved_message_uses_mcp_and_only_local_sink(client):
    client.post("/api/auth/register", json={
        "email": "send-user@example.com",
        "full_name": "Send User",
        "password": "A-very-secure-password-123!",
    })
    user_login = client.post("/api/auth/login", json={
        "email": "send-user@example.com",
        "password": "A-very-secure-password-123!",
    })
    user_headers = {"Authorization": f"Bearer {user_login.json()['access_token']}"}
    session = client.post("/api/sessions", headers=user_headers, json={"name": "Sandbox message"})
    pending = client.post("/api/requests", headers=user_headers, json={
        "session_id": session.json()["id"],
        "server": "messaging",
        "tool": "send_message",
        "arguments": {
            "recipient": "security-team@example.test",
            "subject": "Demo notice",
            "body": "Safe synthetic message",
        },
    })
    assert pending.json()["decision"] == "REQUIRE_HUMAN_APPROVAL"
    assert pending.json()["result"] is None

    db = SessionLocal()
    admin = User(
        email="send-admin@example.com",
        full_name="Send Admin",
        password_hash=hash_password("An-admin-password-123!"),
        role=UserRole.admin,
    )
    db.add(admin)
    db.commit()
    db.close()
    admin_login = client.post("/api/auth/login", json={
        "email": "send-admin@example.com",
        "password": "An-admin-password-123!",
    })
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
    approval = client.get("/api/approvals", headers=admin_headers).json()[0]

    approved = client.post(
        f"/api/approvals/{approval['id']}/decision",
        headers=admin_headers,
        json={"approved": True, "reason": "Validated sandbox send"},
    )
    assert approved.status_code == 200
    assert approved.json()["result"]["delivery"] == "local-sandbox"


def test_stale_approval_cannot_be_replayed(client, monkeypatch):
    from app.api import gateway

    client.post("/api/auth/register", json={
        "email": "stale-user@example.com",
        "full_name": "Stale User",
        "password": "A-very-secure-password-123!",
    })
    login = client.post("/api/auth/login", json={
        "email": "stale-user@example.com",
        "password": "A-very-secure-password-123!",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    session = client.post("/api/sessions", headers=headers, json={"name": "Stale approval"})
    pending = client.post("/api/requests", headers=headers, json={
        "session_id": session.json()["id"],
        "server": "filesystem",
        "tool": "delete_file",
        "arguments": {"path": "public_policy.txt"},
    })
    assert pending.json()["approval_pending"] is True

    db = SessionLocal()
    approval = db.query(Approval).one()
    approval.created_at = utcnow() - timedelta(days=1)
    admin = User(
        email="stale-admin@example.com",
        full_name="Stale Admin",
        password_hash=hash_password("An-admin-password-123!"),
        role=UserRole.admin,
    )
    db.add(admin)
    db.commit()
    db.close()
    admin_login = client.post("/api/auth/login", json={
        "email": "stale-admin@example.com",
        "password": "An-admin-password-123!",
    })
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
    approval_id = client.get("/api/approvals", headers=admin_headers).json()[0]["id"]

    def reject_execution(*_args, **_kwargs):
        raise AssertionError("Expired approval reached an MCP server")

    monkeypatch.setattr(gateway.mcp, "call_tool_sync", reject_execution)
    response = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"approved": True, "reason": "Too late"},
    )
    assert response.status_code == 409
    assert "expired" in response.json()["detail"].lower()

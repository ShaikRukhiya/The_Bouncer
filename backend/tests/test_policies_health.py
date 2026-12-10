from app.database import SessionLocal
from app.models import User, UserRole
from app.auth import hash_password


def test_admin_policy_management_and_real_mcp_health(client):
    db = SessionLocal()
    admin = User(
        email="policy-admin@example.com",
        full_name="Policy Admin",
        password_hash=hash_password("An-admin-password-123!"),
        role=UserRole.admin,
    )
    db.add(admin)
    db.commit()
    db.close()

    login = client.post("/api/auth/login", json={
        "email": "policy-admin@example.com",
        "password": "An-admin-password-123!",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    health = client.get("/api/mcp/health", headers=headers)
    assert health.status_code == 200
    assert {item["name"] for item in health.json()} == {
        "Filesystem MCP", "Database MCP", "Messaging MCP",
    }

    created = client.post("/api/policies", headers=headers, json={
        "name": "Block test file",
        "server": "filesystem",
        "tool": "read_file",
        "effect": "BLOCK",
        "sensitivity": "restricted",
        "allowed_roles": ["regular", "admin"],
        "description": "Test policy blocks a named tool",
    })
    assert created.status_code == 200

    policies = client.get("/api/policies", headers=headers)
    assert policies.status_code == 200
    added_policy = next(policy for policy in policies.json() if policy["name"] == "Block test file")
    disabled = client.patch(
        f"/api/policies/{added_policy['id']}",
        headers=headers,
        json={"enabled": False},
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False

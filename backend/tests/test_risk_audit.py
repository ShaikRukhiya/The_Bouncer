from app.database import SessionLocal
from app.models import RiskHistory, AuditLog


def test_risk_history_and_audit_are_persisted(client):
    client.post("/api/auth/register", json={
        "email": "risk@example.com",
        "full_name": "Risk User",
        "password": "A-very-secure-password-123!",
    })
    login = client.post("/api/auth/login", json={
        "email": "risk@example.com",
        "password": "A-very-secure-password-123!",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    session = client.post("/api/sessions", headers=headers, json={"name": "Risk history"}).json()

    for path in ("employee_salaries.csv", "customer_records.csv", "security_incidents.txt"):
        response = client.post("/api/requests", headers=headers, json={
            "session_id": session["id"],
            "server": "filesystem",
            "tool": "read_file",
            "arguments": {"path": path},
        })
        assert response.status_code == 200

    timeline = client.get(f"/api/sessions/{session['id']}/timeline", headers=headers)
    assert timeline.status_code == 200
    assert len(timeline.json()["risk_history"]) >= 3
    assert timeline.json()["session"]["risk_score"] >= 25

    db = SessionLocal()
    try:
        assert db.query(RiskHistory).count() >= 3
        assert db.query(AuditLog).count() >= 3
    finally:
        db.close()

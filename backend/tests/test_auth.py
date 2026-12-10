from app.auth import hash_password, verify_password


def test_password_hashing():
    password = "A-very-secure-password-123!"
    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed)


def test_registration_login_and_admin_role(client):
    registration = client.post("/api/auth/register", json={
        "email": "user@example.com",
        "full_name": "Demo User",
        "password": "A-very-secure-password-123!",
    })
    assert registration.status_code == 200

    login = client.post("/api/auth/login", json={
        "email": "user@example.com",
        "password": "A-very-secure-password-123!",
    })
    assert login.status_code == 200
    assert login.json()["role"] == "regular"


def test_regular_user_cannot_list_users(client):
    client.post("/api/auth/register", json={
        "email": "regular@example.com",
        "full_name": "Regular User",
        "password": "A-very-secure-password-123!",
    })
    login = client.post("/api/auth/login", json={
        "email": "regular@example.com",
        "password": "A-very-secure-password-123!",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    assert client.get("/api/users", headers=headers).status_code == 403

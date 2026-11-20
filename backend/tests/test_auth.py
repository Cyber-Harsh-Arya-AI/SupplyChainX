from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie

import jwt
from sqlalchemy import select

from app.api.routes import AUTH_COOKIE_NAME, AUTH_COOKIE_PATH
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.user import User


def test_successful_registration_and_hash_is_never_returned(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "Engineer@Example.com", "password": "correct horse battery staple"},
    )

    assert response.status_code == 201
    data = response.json()
    assert data["email"] == "engineer@example.com"
    assert "password_hash" not in data
    assert "password" not in data
    assert "correct horse battery staple" not in response.text

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == "engineer@example.com"))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert user.password_hash != "correct horse battery staple"


def test_duplicate_email_rejected_case_insensitively(client):
    payload = {"email": "dev@example.com", "password": "a-safe-long-passphrase"}
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201

    duplicate = client.post(
        "/api/v1/auth/register",
        json={"email": "DEV@example.com", "password": "another-safe-passphrase"},
    )
    assert duplicate.status_code == 409


def test_registration_rejects_weak_password(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@example.com", "password": "short"},
    )
    assert response.status_code == 422


def test_login_sets_httponly_cookie_and_returns_no_token(client):
    credentials = {"email": "dev@example.com", "password": "a-safe-long-passphrase"}
    client.post("/api/v1/auth/register", json=credentials)

    response = client.post("/api/v1/auth/login", json=credentials)

    assert response.status_code == 200
    assert response.json()["email"] == credentials["email"]
    assert "access_token" not in response.json()
    assert "password_hash" not in response.json()
    cookie = SimpleCookie()
    cookie.load(response.headers["set-cookie"])
    auth_cookie = cookie[AUTH_COOKIE_NAME]
    assert auth_cookie["httponly"]
    assert auth_cookie["samesite"].lower() == "lax"
    assert auth_cookie["path"] == AUTH_COOKIE_PATH
    assert auth_cookie["secure"] == ""


def test_invalid_password_and_unknown_account_use_generic_401(client):
    credentials = {"email": "dev@example.com", "password": "a-safe-long-passphrase"}
    client.post("/api/v1/auth/register", json=credentials)

    wrong_password = client.post(
        "/api/v1/auth/login",
        json={"email": credentials["email"], "password": "wrong-long-password"},
    )
    unknown_user = client.post(
        "/api/v1/auth/login",
        json={"email": "missing@example.com", "password": "wrong-long-password"},
    )
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()


def test_current_profile_requires_auth_and_returns_public_user(client):
    unauthenticated = client.get("/api/v1/auth/me")
    assert unauthenticated.status_code == 401

    credentials = {"email": "dev@example.com", "password": "a-safe-long-passphrase"}
    client.post("/api/v1/auth/register", json=credentials)
    client.post("/api/v1/auth/login", json=credentials)
    profile = client.get("/api/v1/auth/me")

    assert profile.status_code == 200
    assert profile.json()["email"] == credentials["email"]
    assert "password_hash" not in profile.json()


def test_tampered_jwt_is_rejected(client):
    credentials = {"email": "dev@example.com", "password": "a-safe-long-passphrase"}
    client.post("/api/v1/auth/register", json=credentials)
    login = client.post("/api/v1/auth/login", json=credentials)
    cookie = SimpleCookie()
    cookie.load(login.headers["set-cookie"])
    token = cookie[AUTH_COOKIE_NAME].value
    tampered_token = token[:-1] + ("a" if token[-1] != "a" else "b")

    client.cookies.clear()
    client.cookies.set(AUTH_COOKIE_NAME, tampered_token, path=AUTH_COOKIE_PATH)
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


def test_malformed_jwt_is_rejected(client):
    client.cookies.set(AUTH_COOKIE_NAME, "not-a-valid-jwt", path=AUTH_COOKIE_PATH)
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


def test_expired_jwt_is_rejected(client):
    credentials = {"email": "dev@example.com", "password": "a-safe-long-passphrase"}
    client.post("/api/v1/auth/register", json=credentials)
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == credentials["email"]))
        assert user is not None
        user_id = user.id

    settings = get_settings()
    now = datetime.now(UTC)
    expired_token = jwt.encode(
        {
            "sub": str(user_id),
            "iat": now - timedelta(hours=2),
            "exp": now - timedelta(hours=1),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
        },
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )

    client.cookies.set(AUTH_COOKIE_NAME, expired_token, path=AUTH_COOKIE_PATH)
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


def test_inactive_user_receives_forbidden_response(client):
    credentials = {"email": "inactive@example.com", "password": "a-safe-long-passphrase"}
    client.post("/api/v1/auth/register", json=credentials)
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == credentials["email"]))
        assert user is not None
        user.is_active = False
        db.commit()

    login = client.post("/api/v1/auth/login", json=credentials)
    assert login.status_code == 403

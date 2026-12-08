from datetime import datetime, timedelta, timezone
from uuid import uuid4
from jose import JWTError, jwt
from app.config import settings

# Загружаем ключи при старте приложения
with open(settings.rsa_key_path, "r") as f:
    PRIVATE_KEY = f.read()

with open(settings.rsa_key_path.replace("private", "public"), "r") as f:
    PUBLIC_KEY = f.read()


def sign_access_token(sub: str, client_id: str, scopes: str, ttl_sec: int | None = None) -> str:
    """Формирует Access Token, подписанный приватным RSA-ключом."""
    now = datetime.now(timezone.utc)
    ttl = ttl_sec if ttl_sec is not None else settings.access_token_ttl_sec

    payload = {
        "iss": settings.issuer,
        "sub": sub,
        "aud": client_id,
        "scope": scopes,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl)).timestamp()),
        "jti": str(uuid4()),
        "typ": "access"
    }
    headers = {"alg": "RS256", "kid": settings.rsa_key_id, "typ": "JWT"}
    return jwt.encode(payload, PRIVATE_KEY, algorithm="RS256", headers=headers)


def sign_id_token(sub: str, client_id: str, nonce: str | None, user, scopes: list, ttl_sec: int = 3600) -> str:
    """Формирует OIDC ID Token для авторизации пользователя."""
    now = datetime.now(timezone.utc)
    payload = {
        "iss": settings.issuer,
        "sub": sub,
        "aud": client_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_sec)).timestamp())
    }

    if nonce:
        payload["nonce"] = nonce
    if "email" in scopes:
        payload["email"] = user.email
        payload["email_verified"] = True
    if "profile" in scopes:
        payload["name"] = user.email.split("@")[0]
        payload["preferred_username"] = user.email.split("@")[0]

    headers = {"alg": "RS256", "kid": settings.rsa_key_id, "typ": "JWT"}
    return jwt.encode(payload, PRIVATE_KEY, algorithm="RS256", headers=headers)


def verify_token(token: str) -> dict:
    """Проверяет подпись токена публичным ключом."""
    try:
        # verify_aud=False, так как токен может быть выдан разным клиентам, 
        # но мы пока не привязываем жестко к аудитории в проверке
        return jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"], options={"verify_aud": False})
    except JWTError as e:
        raise ValueError(f"Invalid token: {e}")
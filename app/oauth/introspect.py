import hashlib
import asyncio
from fastapi import APIRouter, Depends, Form, HTTPException
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from app.db.session import get_db
from app.models import OAuthClient, RefreshToken
from app.core.security.jwt_rsa import verify_token
from app.core.passwords import verify_password
from app.redis_client import is_blacklisted

router = APIRouter()


@router.post("/oauth/introspect")
def introspect_token(
        token: str = Form(...),
        token_type_hint: str = Form(None),
        client_id: str = Form(...),
        client_secret: str = Form(None),
        db: Session = Depends(get_db)
):
    client = db.query(OAuthClient).filter(OAuthClient.client_id == client_id).first()
    if not client or not client.is_confidential:
        raise HTTPException(401, detail={"error": "invalid_client"})

    if not client_secret or not verify_password(client_secret, client.hashed_secret):
        raise HTTPException(401, detail={"error": "invalid_client"})

    # Проверка refresh-токена
    if token_type_hint == "refresh_token" or token_type_hint is None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        rt = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
        if rt:
            if rt.revoked_at or rt.expires_at < datetime.now(timezone.utc):
                return {"active": False}
            return {
                "active": True,
                "sub": str(rt.user_id),
                "client_id": rt.client_id,
                "scope": rt.scope,
                "exp": int(rt.expires_at.timestamp()),
            }

    # Проверка access-токена
    if token_type_hint == "access_token" or token_type_hint is None:
        try:
            payload = verify_token(token)
            jti = payload.get("jti")
            if jti and asyncio.run(is_blacklisted(jti)):
                return {"active": False}

            return {
                "active": True,
                "sub": payload.get("sub"),
                "client_id": payload.get("aud"),
                "scope": payload.get("scope"),
                "exp": payload.get("exp"),
                "iss": payload.get("iss"),
                "jti": payload.get("jti"),
            }
        except ValueError:
            pass

    return {"active": False}
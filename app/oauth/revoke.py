import hashlib
import asyncio
from fastapi import APIRouter, Depends, Form, HTTPException
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from app.db.session import get_db
from app.models import OAuthClient, RefreshToken
from app.core.security.jwt_rsa import verify_token
from app.core.passwords import verify_password
from app.redis_client import blacklist_jti
from app.audit.service import write_event

router = APIRouter()


@router.post("/oauth/revoke")
def revoke_token(
        token: str = Form(...),
        token_type_hint: str = Form(None),
        client_id: str = Form(...),
        client_secret: str = Form(None),
        db: Session = Depends(get_db)
):
    client = db.query(OAuthClient).filter(OAuthClient.client_id == client_id).first()
    if not client:
        raise HTTPException(400, detail={"error": "invalid_client"})

    if client.is_confidential:
        if not client_secret or not verify_password(client_secret, client.hashed_secret):
            raise HTTPException(401, detail={"error": "invalid_client"})

    # Отзыв refresh-токена
    if token_type_hint == "refresh_token" or token_type_hint is None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        rt = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
        if rt and not rt.revoked_at:
            rt.revoked_at = datetime.now(timezone.utc)
            db.commit()
            write_event(db, "token.revoked", actor_id=rt.user_id, metadata={"type": "refresh_token"})
            return {"status": "ok"}

    # Отзыв access-токена (через Redis blacklist)
    if token_type_hint == "access_token" or token_type_hint is None:
        try:
            payload = verify_token(token)
            jti = payload.get("jti")
            exp = payload.get("exp")
            if jti and exp:
                now = int(datetime.now(timezone.utc).timestamp())
                ttl = max(0, exp - now)
                if ttl > 0:
                    asyncio.run(blacklist_jti(jti, ttl))
                    write_event(db, "token.revoked", metadata={"type": "access_token", "jti": jti})
        except ValueError:
            pass

    return {"status": "ok"}
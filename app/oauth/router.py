# app/oauth/router.py
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Form, HTTPException
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.models import OAuthClient, User, AuthCode, RefreshToken, UserSession
from app.core.security.jwt_rsa import sign_access_token, sign_id_token
from app.core.passwords import verify_password
from app.core.security.pkce import verify_pkce
from app.config import settings
from app.audit.service import write_event

router = APIRouter()


def _hash(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


@router.post("/oauth/token")
def token_endpoint(
        grant_type: str = Form(...),
        client_id: str = Form(...),
        client_secret: str | None = Form(None),
        code: str | None = Form(None),
        redirect_uri: str | None = Form(None),
        code_verifier: str | None = Form(None),
        refresh_token: str | None = Form(None),
        username: str | None = Form(None),
        password: str | None = Form(None),
        scope: str | None = Form(None),
        db: Session = Depends(get_db)
):
    # 1. Проверка клиента
    client = db.query(OAuthClient).filter(
        OAuthClient.client_id == client_id,
        OAuthClient.is_active == True
    ).first()
    if not client:
        raise HTTPException(400, detail={"error": "invalid_client"})

    if client.is_confidential:
        if not client_secret or not verify_password(client_secret, client.hashed_secret):
            raise HTTPException(401, detail={"error": "invalid_client"})

    # 2. Grant Type: password
    if grant_type == "password":
        user = db.query(User).filter(User.email == username).first()
        if not user or not verify_password(password, user.hashed_password):
            raise HTTPException(400, detail={"error": "invalid_grant"})

        access = sign_access_token(sub=user.email, client_id=client.client_id, scopes=scope or "openid")
        refresh_raw = secrets.token_urlsafe(48)
        family_id = secrets.token_urlsafe(16)

        rt = RefreshToken(
            jti=secrets.token_urlsafe(16),
            family_id=family_id,
            token_hash=_hash(refresh_raw),
            user_id=user.id,
            client_id=client.client_id,
            scope=scope or "openid",
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_ttl_days)
        )
        db.add(rt)
        db.add(UserSession(user_id=user.id, client_id=client.client_id, family_id=family_id))
        db.commit()

        write_event(db, "token.issued", actor_id=user.id, metadata={"grant_type": "password"})

        return {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": settings.access_token_ttl_sec,
            "refresh_token": refresh_raw
        }

    # 3. Grant Type: authorization_code
    elif grant_type == "authorization_code":
        ac = db.query(AuthCode).filter(AuthCode.code_hash == _hash(code)).first()

        if not ac:
            print(f"DEBUG: AuthCode not found. Provided code: {code}, hash: {_hash(code)}")
            raise HTTPException(400, detail={"error": "invalid_grant"})

        if ac.used_at:
            print(f"DEBUG: AuthCode already used at {ac.used_at}")
            raise HTTPException(400, detail={"error": "invalid_grant"})

        # --- ИСПРАВЛЕНИЕ ВРЕМЕНИ ---
        # Приводим expires_at к UTC. Если база вернула naive, считаем, что это UTC.
        now = datetime.now(timezone.utc)
        expires = ac.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)

        if expires < now:
            print(f"DEBUG: AuthCode expired. Expires: {expires}, Now: {now}")
            raise HTTPException(400, detail={"error": "invalid_grant"})
        # ---------------------------

        if ac.client_id != client.client_id:
            print(f"DEBUG: client_id mismatch. Expected: {ac.client_id}, Got: {client.client_id}")
            raise HTTPException(400, detail={"error": "invalid_grant"})

        print(f"DEBUG: Code found. Expires: {expires}, Now: {now}")
        print(f"DEBUG: Challenge from DB: {ac.code_challenge}, Method: {ac.code_challenge_method}")
        print(f"DEBUG: Verifier from client: {code_verifier}")

        if ac.code_challenge:
            if not verify_pkce(code_verifier, ac.code_challenge, ac.code_challenge_method):
                print(
                    f"DEBUG: PKCE failed. Verifier: {code_verifier}, Challenge: {ac.code_challenge}, Method: {ac.code_challenge_method}")
                raise HTTPException(400, detail={"error": "invalid_grant"})

        ac.used_at = datetime.now(timezone.utc)
        user = db.query(User).filter(User.id == ac.user_id).first()
        access = sign_access_token(sub=user.email, client_id=client.client_id, scopes=ac.scope)

        response = {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": settings.access_token_ttl_sec
        }

        if "openid" in ac.scope:
            response["id_token"] = sign_id_token(
                sub=user.email, client_id=client.client_id, nonce=ac.nonce,
                user=user, scopes=ac.scope.split()
            )

        refresh_raw = secrets.token_urlsafe(48)
        family_id = secrets.token_urlsafe(16)
        rt = RefreshToken(
            jti=secrets.token_urlsafe(16),
            family_id=family_id,
            token_hash=_hash(refresh_raw),
            user_id=user.id,
            client_id=client.client_id,
            scope=ac.scope,
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_ttl_days)
        )
        db.add(rt)
        db.add(UserSession(user_id=user.id, client_id=client.client_id, family_id=family_id))
        db.commit()

        response["refresh_token"] = refresh_raw
        write_event(db, "token.issued", actor_id=user.id, metadata={"grant_type": "authorization_code"})
        return response

    # 4. Grant Type: refresh_token
    elif grant_type == "refresh_token":
        rt = db.query(RefreshToken).filter(RefreshToken.token_hash == _hash(refresh_token)).first()
        if not rt or rt.revoked_at:
            raise HTTPException(400, detail={"error": "invalid_grant"})

        # --- ИСПРАВЛЕНИЕ ВРЕМЕНИ ---
        now = datetime.now(timezone.utc)
        expires = rt.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires < now:
            raise HTTPException(400, detail={"error": "invalid_grant"})
        # ---------------------------

        if rt.used_at:
            db.query(RefreshToken).filter(RefreshToken.family_id == rt.family_id).update(
                {"revoked_at": datetime.now(timezone.utc)}
            )
            db.query(UserSession).filter(UserSession.family_id == rt.family_id).update(
                {"revoked_at": datetime.now(timezone.utc)}
            )
            db.commit()
            write_event(db, "token.reuse_detected", actor_id=rt.user_id, metadata={"family_id": rt.family_id})
            raise HTTPException(400, detail={"error": "invalid_grant"})

        rt.used_at = datetime.now(timezone.utc)
        user = db.query(User).filter(User.id == rt.user_id).first()

        access = sign_access_token(sub=user.email, client_id=rt.client_id, scopes=rt.scope)
        new_refresh_raw = secrets.token_urlsafe(48)
        rt.replaced_by_hash = _hash(new_refresh_raw)

        new_rt = RefreshToken(
            jti=secrets.token_urlsafe(16),
            family_id=rt.family_id,
            token_hash=rt.replaced_by_hash,
            user_id=user.id,
            client_id=rt.client_id,
            scope=rt.scope,
            expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_ttl_days)
        )
        db.add(new_rt)
        db.commit()

        write_event(db, "token.refreshed", actor_id=user.id)
        return {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": settings.access_token_ttl_sec,
            "refresh_token": new_refresh_raw
        }

    # 5. Grant Type: client_credentials
    elif grant_type == "client_credentials":
        if not client.is_confidential:
            raise HTTPException(400, detail={"error": "unauthorized_client"})

        access = sign_access_token(sub=client.client_id, client_id=client.client_id, scopes=scope or "openid")
        write_event(db, "token.issued", metadata={"grant_type": "client_credentials"})

        return {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": settings.access_token_ttl_sec
        }

    raise HTTPException(400, detail={"error": "unsupported_grant_type"})
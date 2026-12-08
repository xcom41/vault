import secrets
import hashlib
import json
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from urllib.parse import quote

from app.db.session import get_db
from app.models import OAuthClient, AuthCode, User
from app.models.user_consent import UserConsent
from app.config import settings
from app.audit.service import write_event
from app.web.deps import current_web_user
from app.redis_client import redis_client

router = APIRouter()


@router.get("/oauth/authorize")
async def authorize(
        request: Request,
        response_type: str = Query(...),
        client_id: str = Query(...),
        redirect_uri: str = Query(...),
        scope: str = Query("openid"),
        state: str = Query(""),
        code_challenge: str | None = Query(None),
        code_challenge_method: str | None = Query(None),
        nonce: str | None = Query(None),
        db: Session = Depends(get_db),
        current_user: User | None = Depends(current_web_user)
):
    # 1. Проверяем клиента
    client = db.query(OAuthClient).filter(OAuthClient.client_id == client_id, OAuthClient.is_active == True).first()
    if not client:
        raise HTTPException(400, detail="invalid_client")

    # 2. Проверяем redirect_uri
    if redirect_uri not in client.redirect_uris:
        raise HTTPException(400, detail="invalid_redirect_uri")

    # 3. Проверяем, залогинен ли пользователь
    if not current_user:
        next_url = str(request.url.path) + "?" + str(request.url.query)
        return RedirectResponse(url=f"/web/login?next={quote(next_url)}")

    # 4. ПРОВЕРКА СОГЛАСИЯ: давал ли уже пользователь права этому клиенту?
    consent = db.query(UserConsent).filter(
        UserConsent.user_id == current_user.id,
        UserConsent.client_id == client.client_id
    ).first()

    if consent:
        granted_scopes = set(consent.scopes.split())
        requested_scopes = set(scope.split())

        # Если запрашиваемые права не шире выданных ранее
        if requested_scopes.issubset(granted_scopes):
            # СРАЗУ ВЫДАЕМ КОД (без экрана согласия)
            auth_code_raw = secrets.token_urlsafe(48)
            new_auth_code = AuthCode(
                code_hash=hashlib.sha256(auth_code_raw.encode()).hexdigest(),
                client_id=client.client_id,
                user_id=current_user.id,
                redirect_uri=redirect_uri,
                scope=scope,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                nonce=nonce,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=settings.auth_code_ttl_sec)
            )
            db.add(new_auth_code)
            db.commit()

            sep = "&" if "?" in redirect_uri else "?"
            return RedirectResponse(url=f"{redirect_uri}{sep}code={auth_code_raw}&state={state}")

    # 5. Если согласия нет — сохраняем в Redis и редиректим на Consent Screen
    pending_request_id = secrets.token_urlsafe(32)
    auth_data = {
        "client_id": client.client_id,
        "redirect_uri": redirect_uri,
        "response_type": response_type,
        "scope": scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "nonce": nonce,
        "user_id": current_user.id
    }

    await redis_client.setex(
        f"oauth_pending:{pending_request_id}",
        300,
        json.dumps(auth_data)
    )

    return RedirectResponse(url=f"/web/consent?request_id={pending_request_id}")
# app/web/deps.py
from fastapi import Request, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import select
from datetime import datetime, timezone
from app.db.session import get_db
from app.models.web_session import WebSession
from app.models.user import User


def current_web_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    session_id = request.session.get("session_id")
    if not session_id:
        return None

    stmt = select(WebSession).where(
        WebSession.session_id == session_id,
        WebSession.revoked_at.is_(None)
    )
    ws = db.execute(stmt).scalar_one_or_none()
    if not ws:
        request.session.clear()
        return None

    ws.last_seen_at = datetime.now(timezone.utc)
    db.commit()

    stmt_user = select(User).where(User.id == ws.user_id)
    user = db.execute(stmt_user).scalar_one_or_none()

    # Если пользователь заблокирован, убиваем его сессию
    if user and not user.is_active:
        ws.revoked_at = datetime.now(timezone.utc)
        db.commit()
        request.session.clear()
        return None

    return user


def require_web_user(user: User | None = Depends(current_web_user)):
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return user


def require_admin_web(user: User = Depends(require_web_user)):
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Доступ только для администратора")
    return user
from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session
from app.core.security.jwt_rsa import verify_token
from app.db.session import get_db
from app.models.user import User
from app.redis_client import is_blacklisted


async def get_current_user(
        authorization: str | None = Header(default=None),
        db: Session = Depends(get_db),
) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.removeprefix("Bearer ").strip()

    try:
        payload = verify_token(token)
        jti = payload.get("jti")
        if jti and await is_blacklisted(jti):
            raise HTTPException(status_code=401, detail="Token revoked")
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = db.query(User).filter(User.email == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Invalid token")
    return user
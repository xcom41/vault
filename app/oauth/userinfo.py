from fastapi import APIRouter, Depends, HTTPException, Header
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.models import User
from app.core.security.jwt_rsa import verify_token

router = APIRouter()


@router.get("/oauth/userinfo")
def userinfo(authorization: str = Header(...), db: Session = Depends(get_db)):
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")

    token = authorization.removeprefix("Bearer ").strip()

    try:
        payload = verify_token(token)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = db.query(User).filter(User.email == payload["sub"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Формируем ответ в зависимости от scope
    return {
        "sub": user.id,
        "email": user.email,
        "name": user.email.split("@")[0],
        "preferred_username": user.email.split("@")[0]
    }
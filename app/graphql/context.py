from app.core.security.jwt_rsa import verify_token
from app.db.session import SessionLocal
from app.models.user import User
from app.redis_client import is_blacklisted


async def get_context_value(request, data=None):
    db = SessionLocal()
    user = None

    # Получаем заголовок (в Ariadne он может быть в разном регистре)
    auth = request.headers.get("authorization") or request.headers.get("Authorization")

    if auth and auth.startswith("Bearer "):
        token = auth.removeprefix("Bearer ").strip()
        try:
            # 1. Проверяем подпись RS256
            payload = verify_token(token)
            jti = payload.get("jti")

            # 2. Проверяем, не отозван ли токен (blacklist в Redis)
            if jti and await is_blacklisted(jti):
                user = None
            else:
                # 3. Ищем пользователя
                user = db.query(User).filter(User.email == payload["sub"]).first()
                if user and not user.is_active:
                    user = None
        except ValueError:
            # Если токен невалидный или просроченный
            user = None

    return {"request": request, "db": db, "user": user}
from fastapi import APIRouter
from jose import jwk
from app.core.security.jwt_rsa import PUBLIC_KEY
from app.config import settings

router = APIRouter()

@router.get("/.well-known/jwks.json")
def get_jwks():
    key = jwk.construct(PUBLIC_KEY, algorithm="RS256").to_dict()
    key.update({"kid": settings.rsa_key_id, "use": "sig", "alg": "RS256"})
    return {"keys": [key]}
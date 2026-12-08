import secrets
from fastapi import Request, HTTPException, status

def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)

def get_csrf_token(request: Request) -> str:
    if "csrf_token" not in request.session:
        request.session["csrf_token"] = generate_csrf_token()
    return request.session["csrf_token"]

def verify_csrf(request: Request, form_token: str):
    session_token = request.session.get("csrf_token")
    if not session_token or not form_token or not secrets.compare_digest(session_token, form_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token missing or invalid")
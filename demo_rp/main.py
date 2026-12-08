# demo_rp/main.py
import secrets
import base64
import hashlib
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pathlib import Path

app = FastAPI(title="Demo RP")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

# --- НАСТРОЙКИ ---
CLIENT_ID = "c37cd289-db50-428f-a122-000f6c7202fb"
CLIENT_SECRET = None  # Если клиент конфиденциальный, укажи секрет
VAULT_URL = "http://127.0.0.1:8000"
REDIRECT_URI = "http://127.0.0.1:8001/callback"
SCOPES = "openid profile email"


@app.get("/", response_class=HTMLResponse)
async def index(request: Request, access_token: str = None):
    if not access_token:
        access_token = request.cookies.get("access_token")

    user_info = None
    if access_token:
        async with httpx.AsyncClient() as client:
            resp = await client.get(
                f"{VAULT_URL}/oauth/userinfo",
                headers={"Authorization": f"Bearer {access_token}"}
            )
            if resp.status_code == 200:
                user_info = resp.json()
            else:
                user_info = {"email": "Ошибка получения профиля (токен протух)"}

    return templates.TemplateResponse("index.html", {
        "request": request, "user": user_info
    })


@app.get("/login")
async def login():
    code_verifier = secrets.token_urlsafe(48)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)

    auth_url = (
        f"{VAULT_URL}/oauth/authorize?"
        f"response_type=code&"
        f"client_id={CLIENT_ID}&"
        f"redirect_uri={REDIRECT_URI}&"
        f"scope={SCOPES.replace(' ', '%20')}&"
        f"state={state}&"
        f"code_challenge={code_challenge}&"
        f"code_challenge_method=S256"
    )

    response = RedirectResponse(url=auth_url)
    response.set_cookie("code_verifier", code_verifier, httponly=True, max_age=300)
    response.set_cookie("oauth_state", state, httponly=True, max_age=300)
    return response


@app.get("/callback")
async def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
    if error:
        return HTMLResponse(f"<h1>Доступ отклонен: {error}</h1>", status_code=400)
    if not code:
        return HTMLResponse("<h1>Ошибка: код не получен</h1>", status_code=400)

    code_verifier = request.cookies.get("code_verifier")

    async with httpx.AsyncClient() as client:
        token_data = {
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": code_verifier
        }
        if CLIENT_SECRET:
            token_data["client_secret"] = CLIENT_SECRET

        token_resp = await client.post(f"{VAULT_URL}/oauth/token", data=token_data)

    if token_resp.status_code != 200:
        return HTMLResponse(
            f"<h1>Ошибка обмена кода</h1><p>{token_resp.text}</p>",
            status_code=400
        )

    tokens = token_resp.json()
    access_token = tokens.get("access_token")

    response = RedirectResponse(url=f"/?access_token={access_token}", status_code=303)
    response.set_cookie("access_token", access_token, httponly=True, max_age=3600)
    response.delete_cookie("code_verifier")
    response.delete_cookie("oauth_state")
    return response


@app.post("/logout")
async def logout(request: Request):
    access_token = request.cookies.get("access_token")
    if access_token:
        async with httpx.AsyncClient() as client:
            await client.post(
                f"{VAULT_URL}/oauth/revoke",
                data={"token": access_token, "token_type_hint": "access_token"}
            )
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie("access_token")
    return response
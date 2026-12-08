from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.responses import RedirectResponse

from app.auth.router import router as auth_router
from app.config import Settings
from app.graphql.schema import graphql_app
from app.oauth.router import router as oauth_router
from app.oauth import jwks, discovery, authorize, userinfo, revoke, introspect
from starlette.middleware.sessions import SessionMiddleware
from app.web.router import router as web_router
from fastapi import Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from fastapi.exceptions import RequestValidationError
import logging

from app.web.flash import pop_flashed_messages

logger = logging.getLogger(__name__)

error_templates = Jinja2Templates(directory="app/web/templates")

error_templates.env.globals["pop_flashed_messages"] = pop_flashed_messages

settings = Settings()

app = FastAPI(title="Vault")
app.include_router(auth_router)
app.include_router(jwks.router)
app.include_router(discovery.router)
app.include_router(authorize.router)
app.include_router(oauth_router)
app.include_router(userinfo.router)
app.include_router(revoke.router)
app.include_router(introspect.router)
app.mount("/graphql", graphql_app)
app.mount("/admin", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="admin")
app.mount("/static", StaticFiles(directory="app/web/static"), name="static")
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.SESSION_SECRET,
    session_cookie=settings.SESSION_COOKIE_NAME,
    max_age=settings.SESSION_TTL_MIN * 60,
    same_site="lax",
    https_only=False, # В продакшене True
)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    # Если это API (GraphQL или OAuth) — возвращаем JSON как раньше
    if request.url.path.startswith("/graphql") or request.url.path.startswith("/oauth"):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers
        )

    # Если это веб-интерфейс (/web/*), рендерим красивую страницу
    if request.url.path.startswith("/web"):
        # Если пользователь просто не залогинен (401), а мы хотим его перенаправить на логин
        if exc.status_code == 401:
            return RedirectResponse(url=f"/web/login?next={request.url.path}", status_code=303)

        template_name = f"errors/{exc.status_code}.html"
        # Если для этого кода нет шаблона, используем общий 500
        try:
            return error_templates.TemplateResponse(
                template_name,
                {"request": request, "current_user": None, "csrf_token": ""},
                status_code=exc.status_code
            )
        except Exception:
            return error_templates.TemplateResponse(
                "errors/500.html",
                {"request": request, "current_user": None, "csrf_token": ""},
                status_code=500
            )

    # Для всех остальных путей возвращаем стандартный JSON
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    # Для API возвращаем стандартный JSON с ошибками валидации
    if request.url.path.startswith("/graphql") or request.url.path.startswith("/oauth"):
        return JSONResponse(status_code=422, content={"detail": exc.errors()})

    # Для веб-форм можно было бы отрендерить форму с ошибками,
    # но пока просто вернем красивую страницу 400
    return error_templates.TemplateResponse(
        "errors/500.html",
        {"request": request, "current_user": None, "csrf_token": ""},
        status_code=400
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception at {request.url.path}: {exc}", exc_info=True)

    if request.url.path.startswith("/graphql") or request.url.path.startswith("/oauth"):
        return JSONResponse(status_code=500, content={"detail": "Internal Server Error"})

    return error_templates.TemplateResponse(
        "errors/500.html",
        {"request": request, "current_user": None, "csrf_token": ""},
        status_code=500
    )
app.include_router(web_router)
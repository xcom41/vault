# app/web/router.py
from fastapi import APIRouter, Request, Depends, Form, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import select, func, update, delete
from datetime import datetime, timezone, timedelta
from user_agents import parse
import json
import secrets
import uuid
import csv
import io
import hashlib

from app.db.session import get_db
from app.models.user import User
from app.models.web_session import WebSession
from app.models.oauth_client import OAuthClient
from app.models.auth_code import AuthCode
from app.models.audit_event import AuditEvent
from app.models.user_consent import UserConsent  # <--- ДОБАВЛЕНО
from app.core.passwords import verify_password, hash_password
from app.web.deps import current_web_user, require_admin_web
from app.web.csrf import get_csrf_token, verify_csrf
from app.web.flash import flash, pop_flashed_messages
from app.redis_client import redis_client
from app.config import settings

router = APIRouter(prefix="/web")
templates = Jinja2Templates(directory="app/web/templates")

templates.env.globals["pop_flashed_messages"] = pop_flashed_messages


def get_template_context(request: Request, user: User | None = Depends(current_web_user)):
    theme = request.cookies.get("theme", "light")
    return {
        "request": request,
        "current_user": user,
        "csrf_token": get_csrf_token(request),
        "app_name": "Vault",
        "version": "1.0",
        "errors": {},
        "theme": theme
    }


# ==========================================
# АУТЕНТИФИКАЦИЯ (ВХОД)
# ==========================================

@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, context: dict = Depends(get_template_context)):
    if context["current_user"]:
        return RedirectResponse(url="/web/account", status_code=303)
    next_url = request.query_params.get("next", "")
    context["next_url"] = next_url
    return templates.TemplateResponse("auth/login.html", context)


@router.post("/login")
def login_action(
        request: Request,
        email: str = Form(...),
        password: str = Form(...),
        csrf_token: str = Form(...),
        next_url: str = Form(""),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)
    stmt = select(User).where(User.email == email)
    user = db.execute(stmt).scalar_one_or_none()

    if not user or not verify_password(password, user.hashed_password):
        context = get_template_context(request)
        context["error"] = "Неверный email или пароль"
        context["email"] = email
        context["next_url"] = next_url
        return templates.TemplateResponse("auth/login.html", context, status_code=status.HTTP_400_BAD_REQUEST)

    if not user.is_active:
        context = get_template_context(request)
        context["error"] = "Ваш аккаунт заблокирован администратором"
        context["email"] = email
        return templates.TemplateResponse("auth/login.html", context, status_code=status.HTTP_403_FORBIDDEN)

    ws = WebSession(
        user_id=user.id,
        ip=request.client.host if request.client else "unknown",
        user_agent=request.headers.get("user-agent", "")[:250]
    )
    db.add(ws)
    db.commit()

    request.session["session_id"] = ws.session_id
    flash(request, "Добро пожаловать!", "success")

    if not next_url:
        next_url = "/web/account"
    elif not (next_url.startswith("/web/") or next_url.startswith("/oauth/authorize")):
        next_url = "/web/account"

    return RedirectResponse(url=next_url, status_code=303)


# ==========================================
# ЛОГАУТ
# ==========================================

@router.post("/logout")
def logout_action(
        request: Request,
        csrf_token: str = Form(...),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)
    session_id = request.session.get("session_id")
    if session_id:
        stmt = select(WebSession).where(WebSession.session_id == session_id)
        ws = db.execute(stmt).scalar_one_or_none()
        if ws:
            ws.revoked_at = datetime.now(timezone.utc)
            db.commit()
    request.session.clear()
    flash(request, "Вы вышли из системы", "info")
    return RedirectResponse(url="/web/login", status_code=303)


# ==========================================
# РЕГИСТРАЦИЯ
# ==========================================

@router.get("/register", response_class=HTMLResponse)
def register_page(context: dict = Depends(get_template_context)):
    if context["current_user"]:
        return RedirectResponse(url="/web/account", status_code=303)
    return templates.TemplateResponse("auth/register.html", context)


@router.post("/register")
def register_action(
        request: Request,
        email: str = Form(...),
        password: str = Form(...),
        password_confirm: str = Form(...),
        csrf_token: str = Form(...),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)
    errors = {}
    if not email or "@" not in email:
        errors["email"] = "Некорректный email"
    else:
        existing_user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if existing_user:
            errors["email"] = "Пользователь с таким email уже существует"

    if len(password) < 8:
        errors["password"] = "Пароль должен быть не менее 8 символов"
    elif password != password_confirm:
        errors["password_confirm"] = "Пароли не совпадают"

    if errors:
        context = get_template_context(request)
        context.update({"errors": errors, "email": email})
        return templates.TemplateResponse("auth/register.html", context, status_code=400)

    new_user = User(
        email=email,
        hashed_password=hash_password(password),
        is_active=True,
        is_admin=False
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    ws = WebSession(
        user_id=new_user.id,
        ip=request.client.host if request.client else "unknown",
        user_agent=request.headers.get("user-agent", "")[:250]
    )
    db.add(ws)
    db.commit()

    request.session["session_id"] = ws.session_id
    flash(request, "Регистрация успешна! Добро пожаловать.", "success")
    return RedirectResponse(url="/web/account", status_code=303)


# ==========================================
# ЛИЧНЫЙ КАБИНЕТ
# ==========================================

@router.get("/account", response_class=HTMLResponse)
def account_page(context: dict = Depends(get_template_context)):
    if not context["current_user"]:
        return RedirectResponse(url="/web/login?next=/web/account", status_code=303)
    return templates.TemplateResponse("auth/account.html", context)


@router.get("/account/sessions", response_class=HTMLResponse)
def account_sessions(
        request: Request,
        context: dict = Depends(get_template_context),
        db: Session = Depends(get_db)
):
    if not context["current_user"]:
        return RedirectResponse(url="/web/login?next=/web/account/sessions", status_code=303)

    stmt = select(WebSession).where(
        WebSession.user_id == context["current_user"].id,
        WebSession.revoked_at.is_(None)
    ).order_by(WebSession.last_seen_at.desc())

    sessions = db.execute(stmt).scalars().all()
    parsed_sessions = []
    current_session_id = request.session.get("session_id")

    for s in sessions:
        ua = parse(s.user_agent) if s.user_agent else None
        if ua and ua.browser.family != "Other":
            device_str = f"{ua.browser.family} {ua.browser.version_string} на {ua.os.family}"
        else:
            device_str = "Неизвестное устройство"

        parsed_sessions.append({
            "id": s.session_id,
            "ip": s.ip,
            "device": device_str,
            "created_at": s.created_at,
            "last_seen_at": s.last_seen_at,
            "is_current": s.session_id == current_session_id
        })

    context["sessions"] = parsed_sessions
    return templates.TemplateResponse("auth/sessions.html", context)


@router.post("/account/sessions/{session_id}/revoke")
def revoke_session(
        session_id: str,
        request: Request,
        csrf_token: str = Form(...),
        context: dict = Depends(get_template_context),
        db: Session = Depends(get_db)
):
    if not context["current_user"]:
        return RedirectResponse(url="/web/login", status_code=303)

    verify_csrf(request, csrf_token)
    stmt = select(WebSession).where(
        WebSession.session_id == session_id,
        WebSession.user_id == context["current_user"].id
    )
    ws = db.execute(stmt).scalar_one_or_none()

    if ws and ws.revoked_at is None:
        ws.revoked_at = datetime.now(timezone.utc)
        db.commit()
        flash(request, "Сессия успешно завершена", "success")
    else:
        flash(request, "Сессия не найдена", "error")
    return RedirectResponse(url="/web/account/sessions", status_code=303)


# ==========================================
# СМЕНА ПАРОЛЯ
# ==========================================

@router.get("/account/security", response_class=HTMLResponse)
def account_security(context: dict = Depends(get_template_context)):
    if not context["current_user"]:
        return RedirectResponse(url="/web/login?next=/web/account/security", status_code=303)
    return templates.TemplateResponse("auth/security.html", context)


@router.post("/account/security")
def change_password(
        request: Request,
        old_password: str = Form(...),
        new_password: str = Form(...),
        new_password_confirm: str = Form(...),
        csrf_token: str = Form(...),
        context: dict = Depends(get_template_context),
        db: Session = Depends(get_db)
):
    if not context["current_user"]:
        return RedirectResponse(url="/web/login", status_code=303)

    verify_csrf(request, csrf_token)
    user = context["current_user"]
    errors = {}

    if not verify_password(old_password, user.hashed_password):
        errors["old_password"] = "Неверный текущий пароль"
    if len(new_password) < 8:
        errors["new_password"] = "Новый пароль должен быть не менее 8 символов"
    elif new_password == old_password:
        errors["new_password"] = "Новый пароль должен отличаться от старого"
    if new_password != new_password_confirm:
        errors["new_password_confirm"] = "Пароли не совпадают"

    if errors:
        context["errors"] = errors
        return templates.TemplateResponse("auth/security.html", context, status_code=400)

    user.hashed_password = hash_password(new_password)

    current_session_id = request.session.get("session_id")
    stmt = select(WebSession).where(
        WebSession.user_id == user.id,
        WebSession.session_id != current_session_id,
        WebSession.revoked_at.is_(None)
    )
    other_sessions = db.execute(stmt).scalars().all()
    for s in other_sessions:
        s.revoked_at = datetime.now(timezone.utc)

    db.commit()
    flash(request, "Пароль изменён. Остальные устройства разлогинены.", "success")
    return RedirectResponse(url="/web/account/security", status_code=303)


# ==========================================
# АДМИН-КОНСОЛЬ
# ==========================================

@router.get("/admin", response_class=HTMLResponse)
def admin_dashboard(
        request: Request,
        context: dict = Depends(get_template_context),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    total_users = db.scalar(select(func.count(User.id)))
    total_clients = db.scalar(select(func.count(OAuthClient.id)))
    active_sessions = db.scalar(select(func.count(WebSession.session_id)).where(WebSession.revoked_at.is_(None)))
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    events_24h = db.scalar(select(func.count(AuditEvent.id)).where(AuditEvent.created_at >= yesterday))

    recent_events = db.execute(
        select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(10)
    ).scalars().all()

    context.update({
        "stats": {
            "users": total_users,
            "clients": total_clients,
            "active_sessions": active_sessions,
            "events_24h": events_24h
        },
        "recent_events": recent_events
    })
    return templates.TemplateResponse("admin/dashboard.html", context)


@router.get("/admin/stats")
def admin_stats(
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    total_users = db.scalar(select(func.count(User.id)))
    total_clients = db.scalar(select(func.count(OAuthClient.id)))
    active_sessions = db.scalar(select(func.count(WebSession.session_id)).where(WebSession.revoked_at.is_(None)))
    return {
        "users": total_users,
        "clients": total_clients,
        "active_sessions": active_sessions
    }


# ==========================================
# АДМИН: ПОЛЬЗОВАТЕЛИ
# ==========================================

@router.get("/admin/users", response_class=HTMLResponse)
def admin_users_list(
        request: Request,
        q: str = "",
        page: int = 1,
        partial: int = 0,
        context: dict = Depends(get_template_context),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    per_page = 10
    stmt = select(User)
    if q:
        stmt = stmt.where(User.email.ilike(f"%{q}%"))

    total_count = db.scalar(select(func.count()).select_from(stmt.subquery()))
    total_pages = (total_count + per_page - 1) // per_page
    page = max(1, min(page, total_pages)) if total_pages > 0 else 1

    stmt = stmt.order_by(User.created_at.desc()).offset((page - 1) * per_page).limit(per_page)
    users = db.execute(stmt).scalars().all()

    context.update({
        "users": users,
        "q": q,
        "page": page,
        "total_pages": total_pages,
        "total_count": total_count
    })

    if partial:
        return templates.TemplateResponse("admin/_users_table.html", context)
    return templates.TemplateResponse("admin/users_list.html", context)


@router.get("/admin/users/{user_id}", response_class=HTMLResponse)
def admin_user_detail(
        user_id: int,
        request: Request,
        context: dict = Depends(get_template_context),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    events = db.execute(
        select(AuditEvent).where(AuditEvent.actor_id == user_id).order_by(AuditEvent.created_at.desc()).limit(20)
    ).scalars().all()

    active_sessions = db.scalar(
        select(func.count(WebSession.session_id)).where(WebSession.user_id == user.id, WebSession.revoked_at.is_(None))
    )

    context.update({
        "user_obj": user,
        "events": events,
        "active_sessions": active_sessions
    })
    return templates.TemplateResponse("admin/user_detail.html", context)


@router.post("/admin/users/{user_id}/toggle_active")
def admin_toggle_user(
        user_id: int,
        request: Request,
        csrf_token: str = Form(...),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)

    if user_id == admin_user.id:
        flash(request, "Вы не можете заблокировать самого себя!", "error")
        return RedirectResponse(url=f"/web/admin/users/{user_id}", status_code=303)

    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user:
        user.is_active = not user.is_active

        if not user.is_active:
            db.execute(
                update(WebSession)
                .where(WebSession.user_id == user.id, WebSession.revoked_at.is_(None))
                .values(revoked_at=datetime.now(timezone.utc))
            )

        db.commit()
        flash(request, f"Пользователь {'заблокирован' if not user.is_active else 'разблокирован'}", "success")
    return RedirectResponse(url=f"/web/admin/users/{user_id}", status_code=303)


@router.post("/admin/users/{user_id}/revoke_sessions")
def admin_revoke_sessions(
        user_id: int,
        request: Request,
        csrf_token: str = Form(...),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)
    db.execute(
        update(WebSession)
        .where(WebSession.user_id == user_id, WebSession.revoked_at.is_(None))
        .values(revoked_at=datetime.now(timezone.utc))
    )
    db.commit()
    flash(request, "Все сессии пользователя завершены", "success")
    return RedirectResponse(url=f"/web/admin/users/{user_id}", status_code=303)


# ==========================================
# АДМИН: OAUTH КЛИЕНТЫ
# ==========================================

@router.get("/admin/clients", response_class=HTMLResponse)
def admin_clients_list(
        request: Request,
        q: str = "",
        page: int = 1,
        context: dict = Depends(get_template_context),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    per_page = 10
    stmt = select(OAuthClient)
    if q:
        stmt = stmt.where(OAuthClient.name.ilike(f"%{q}%"))

    total_count = db.scalar(select(func.count()).select_from(stmt.subquery()))
    total_pages = (total_count + per_page - 1) // per_page
    page = max(1, min(page, total_pages)) if total_pages > 0 else 1

    stmt = stmt.order_by(OAuthClient.name).offset((page - 1) * per_page).limit(per_page)
    clients = db.execute(stmt).scalars().all()

    context.update({
        "clients": clients,
        "q": q,
        "page": page,
        "total_pages": total_pages,
        "total_count": total_count
    })
    return templates.TemplateResponse("admin/clients_list.html", context)


@router.get("/admin/clients/new", response_class=HTMLResponse)
def admin_client_new_page(
        context: dict = Depends(get_template_context),
        admin_user: User = Depends(require_admin_web)
):
    return templates.TemplateResponse("admin/client_new.html", context)


@router.post("/admin/clients/new")
def admin_client_create(
        request: Request,
        name: str = Form(...),
        redirect_uris: str = Form(...),
        scopes: str = Form("openid profile email"),
        grant_types: str = Form("authorization_code refresh_token"),
        is_confidential: bool = Form(False),
        csrf_token: str = Form(...),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)
    client_id = uuid.uuid4().hex
    client_secret = secrets.token_urlsafe(32) if is_confidential else None
    hashed_secret = hash_password(client_secret) if client_secret else None

    uris_list = redirect_uris.replace(",", " ").split()
    scopes_list = scopes.replace(",", " ").split()
    grants_list = grant_types.replace(",", " ").split()

    new_client = OAuthClient(
        client_id=client_id,
        hashed_secret=hashed_secret,
        name=name,
        redirect_uris=uris_list,
        scopes=scopes_list,
        grant_types=grants_list,
        is_confidential=is_confidential,
        is_active=True
    )
    db.add(new_client)
    db.commit()

    if client_secret:
        flash(request, f"Клиент создан! Сохраните секрет, он больше не будет показан: {client_secret}", "warning")
    else:
        flash(request, "Публичный клиент создан.", "success")

    return RedirectResponse(url=f"/web/admin/clients/{client_id}", status_code=303)


@router.get("/admin/clients/{client_id}", response_class=HTMLResponse)
def admin_client_detail(
        client_id: str,
        request: Request,
        context: dict = Depends(get_template_context),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    client = db.execute(select(OAuthClient).where(OAuthClient.client_id == client_id)).scalar_one_or_none()
    if not client:
        raise HTTPException(status_code=404, detail="Клиент не найден")

    context["client"] = client
    return templates.TemplateResponse("admin/client_detail.html", context)


@router.post("/admin/clients/{client_id}/rotate_secret")
def admin_client_rotate_secret(
        client_id: str,
        request: Request,
        csrf_token: str = Form(...),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)
    client = db.execute(select(OAuthClient).where(OAuthClient.client_id == client_id)).scalar_one_or_none()
    if client:
        new_secret = secrets.token_urlsafe(32)
        client.hashed_secret = hash_password(new_secret)
        db.commit()
        flash(request, f"Новый секрет: {new_secret}. Сохраните его!", "warning")
    return RedirectResponse(url=f"/web/admin/clients/{client_id}", status_code=303)


@router.post("/admin/clients/{client_id}/revoke_all_consents")
def admin_client_revoke_consents(
        client_id: str,
        request: Request,
        csrf_token: str = Form(...),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    verify_csrf(request, csrf_token)

    # Удаляем все согласия для этого клиента
    deleted_count = db.execute(
        delete(UserConsent).where(UserConsent.client_id == client_id)
    ).rowcount
    db.commit()

    if deleted_count > 0:
        flash(request, f"Отозваны права доступа у {deleted_count} пользователей", "success")
    else:
        flash(request, "У этого приложения не было активных согласий", "info")

    return RedirectResponse(url=f"/web/admin/clients/{client_id}", status_code=303)


# ==========================================
# АДМИН: АУДИТ
# ==========================================

@router.get("/admin/audit", response_class=HTMLResponse)
def admin_audit_list(
        request: Request,
        event_type: str = "",
        actor_id: str = "",
        ip: str = "",
        page: int = 1,
        context: dict = Depends(get_template_context),
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    per_page = 20
    stmt = select(AuditEvent)

    if event_type:
        stmt = stmt.where(AuditEvent.event_type.ilike(f"%{event_type}%"))
    if actor_id:
        stmt = stmt.where(AuditEvent.actor_id == actor_id)
    if ip:
        stmt = stmt.where(AuditEvent.ip.ilike(f"%{ip}%"))

    total_count = db.scalar(select(func.count()).select_from(stmt.subquery()))
    total_pages = (total_count + per_page - 1) // per_page
    page = max(1, min(page, total_pages)) if total_pages > 0 else 1

    stmt = stmt.order_by(AuditEvent.created_at.desc()).offset((page - 1) * per_page).limit(per_page)
    events = db.execute(stmt).scalars().all()

    context.update({
        "events": events,
        "event_type": event_type,
        "actor_id": actor_id,
        "ip": ip,
        "page": page,
        "total_pages": total_pages,
        "total_count": total_count
    })
    return templates.TemplateResponse("admin/audit_list.html", context)


@router.get("/admin/audit/export")
def admin_audit_export(
        request: Request,
        event_type: str = "",
        actor_id: str = "",
        ip: str = "",
        admin_user: User = Depends(require_admin_web),
        db: Session = Depends(get_db)
):
    stmt = select(AuditEvent)
    if event_type:
        stmt = stmt.where(AuditEvent.event_type.ilike(f"%{event_type}%"))
    if actor_id:
        stmt = stmt.where(AuditEvent.actor_id == actor_id)
    if ip:
        stmt = stmt.where(AuditEvent.ip.ilike(f"%{ip}%"))

    events = db.execute(stmt.order_by(AuditEvent.created_at.desc())).scalars().all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Время", "Тип события", "Актор", "IP", "Детали"])

    for e in events:
        writer.writerow([
            e.id,
            e.created_at.strftime('%Y-%m-%d %H:%M:%S'),
            e.event_type,
            e.actor_id or "system",
            e.ip or "",
            str(e.details) if hasattr(e, 'details') else ""
        ])

    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit_export.csv"}
    )


# ==========================================
# OAUTH CONSENT SCREEN
# ==========================================

@router.get("/consent", response_class=HTMLResponse)
async def consent_page(
        request: Request,
        request_id: str,
        context: dict = Depends(get_template_context),
        db: Session = Depends(get_db)
):
    if not context["current_user"]:
        return RedirectResponse(url=f"/web/login?next=/web/consent?request_id={request_id}", status_code=303)

    raw_data = await redis_client.get(f"oauth_pending:{request_id}")
    if not raw_data:
        flash(request, "Запрос на авторизацию истек или недействителен", "error")
        return RedirectResponse(url="/web/account", status_code=303)

    auth_data = json.loads(raw_data)

    client = db.execute(select(OAuthClient).where(OAuthClient.client_id == auth_data["client_id"])).scalar_one_or_none()
    if not client:
        flash(request, "Приложение не найдено", "error")
        return RedirectResponse(url="/web/account", status_code=303)

    scope_descriptions = {
        "openid": "Идентификация пользователя",
        "profile": "Просмотр профиля (имя, аватар)",
        "email": "Просмотр email-адреса",
        "offline_access": "Доступ к данным, пока вы не отзовете разрешение (offline access)"
    }

    scopes_list = auth_data["scope"].split()
    scopes_info = [{"name": s, "desc": scope_descriptions.get(s, s)} for s in scopes_list]

    context.update({
        "client": client,
        "request_id": request_id,
        "scopes_info": scopes_info,
        "state": auth_data.get("state", "")
    })
    return templates.TemplateResponse("auth/consent.html", context)


@router.post("/consent")
async def consent_action(
        request: Request,
        request_id: str = Form(...),
        decision: str = Form(...),
        csrf_token: str = Form(...),
        context: dict = Depends(get_template_context),
        db: Session = Depends(get_db)
):
    if not context["current_user"]:
        return RedirectResponse(url="/web/login", status_code=303)

    verify_csrf(request, csrf_token)

    raw_data = await redis_client.get(f"oauth_pending:{request_id}")
    if not raw_data:
        return RedirectResponse(url="/web/account", status_code=303)

    auth_data = json.loads(raw_data)
    redirect_uri = auth_data["redirect_uri"]
    state = auth_data.get("state", "")
    user_id = context["current_user"].id

    await redis_client.delete(f"oauth_pending:{request_id}")

    if decision == "deny":
        sep = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(url=f"{redirect_uri}{sep}error=access_denied&state={state}", status_code=303)

    # --- ПОЛЬЗОВАТЕЛЬ РАЗРЕШИЛ: СОХРАНЯЕМ СОГЛАСИЕ ---
    existing_consent = db.execute(
        select(UserConsent).where(
            UserConsent.user_id == user_id,
            UserConsent.client_id == auth_data["client_id"]
        )
    ).scalar_one_or_none()

    if not existing_consent:
        new_consent = UserConsent(
            user_id=user_id,
            client_id=auth_data["client_id"],
            scopes=auth_data["scope"]
        )
        db.add(new_consent)
    else:
        new_scopes = set(existing_consent.scopes.split()) | set(auth_data["scope"].split())
        existing_consent.scopes = " ".join(new_scopes)

    # --- ГЕНЕРИРУЕМ КОД ---
    auth_code_raw = secrets.token_urlsafe(48)
    new_auth_code = AuthCode(
        code_hash=hashlib.sha256(auth_code_raw.encode()).hexdigest(),
        client_id=auth_data["client_id"],
        user_id=user_id,
        redirect_uri=redirect_uri,
        scope=auth_data["scope"],
        code_challenge=auth_data.get("code_challenge"),
        code_challenge_method=auth_data.get("code_challenge_method"),
        nonce=auth_data.get("nonce"),
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=settings.auth_code_ttl_sec)
    )
    db.add(new_auth_code)
    db.commit()

    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(url=f"{redirect_uri}{sep}code={auth_code_raw}&state={state}", status_code=303)
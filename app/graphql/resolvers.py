from uuid import uuid4
import secrets
from datetime import datetime, timezone

from ariadne import MutationType, QueryType, convert_kwargs_to_snake_case
from graphql import GraphQLError

from app.audit.service import write_event
from app.core.jwt import create_access_token
from app.core.passwords import WeakPasswordError, hash_password, validate_policy
from app.models import User, OAuthClient, AuditEvent, RefreshToken, UserSession

query = QueryType()
mutation = MutationType()


@query.field("me")
def resolve_me(_, info):
    user = info.context["user"]
    return {
        "id": user.id,
        "email": user.email,
        "isActive": user.is_active,
        "isAdmin": user.is_admin,
        "createdAt": user.created_at.isoformat(),
    }


@query.field("users")
@convert_kwargs_to_snake_case
def resolve_users(_, info, search=None, limit=50, offset=0):
    db = info.context["db"]
    q = db.query(User)
    if search:
        q = q.filter(User.email.ilike(f"%{search}%"))
    users = q.offset(offset).limit(limit).all()

    return [
        {
            "id": u.id,
            "email": u.email,
            "isActive": u.is_active,
            "isAdmin": u.is_admin,
            "createdAt": u.created_at.isoformat(),
        }
        for u in users
    ]


@query.field("clients")
def resolve_clients(_, info):
    db = info.context["db"]
    clients = db.query(OAuthClient).all()
    return [
        {
            "id": c.id,
            "clientId": c.client_id,
            "name": c.name,
            "isConfidential": c.is_confidential,
            "redirectUris": c.redirect_uris,
            "createdAt": c.created_at.isoformat(),
        }
        for c in clients
    ]

@query.field("auditEvents")
@convert_kwargs_to_snake_case
def resolve_audit_events(_, info, event_type=None, limit=50, offset=0):
    db = info.context["db"]
    q = db.query(AuditEvent)
    if event_type:
        q = q.filter(AuditEvent.event_type == event_type)
    return q.order_by(AuditEvent.created_at.desc()).offset(offset).limit(limit).all()


@mutation.field("registerUser")
def resolve_register_user(_, info, email, password):
    db = info.context["db"]
    if db.query(User).filter(User.email == email).first():
        raise GraphQLError("Email already registered")
    try:
        validate_policy(password, user_inputs=[email])
    except WeakPasswordError as exc:
        raise GraphQLError(str(exc))

    user = User(email=email, hashed_password=hash_password(password))
    db.add(user)
    db.commit()
    db.refresh(user)
    write_event(db, "user.created", actor_id=user.id, metadata={"email": user.email})
    return {"accessToken": create_access_token(user.email), "tokenType": "bearer"}


@mutation.field("createClient")
@convert_kwargs_to_snake_case
def resolve_create_client(_, info, name, is_confidential=True, scopes=None, grant_types=None, redirect_uris=None):
    db = info.context["db"]

    client_secret = None
    hashed_secret = None

    # Если клиент конфиденциальный — генерируем ему секрет
    if is_confidential:
        client_secret = secrets.token_urlsafe(48)
        hashed_secret = hash_password(client_secret)

    client = OAuthClient(
        client_id=str(uuid4()),
        name=name,
        is_confidential=is_confidential,
        redirect_uris=redirect_uris or [],
        scopes=scopes or ["openid", "profile", "email"],
        grant_types=grant_types or ["authorization_code", "refresh_token", "password"],
        hashed_secret=hashed_secret,
    )
    db.add(client)
    db.commit()
    db.refresh(client)
    write_event(db, "client.created", client_id=client.client_id, metadata={"name": name})

    # Формируем ответ вручную (так как нужно добавить одноразовый clientSecret)
    result = {
        "id": client.id,
        "clientId": client.client_id,
        "name": client.name,
        "isConfidential": client.is_confidential,
        "redirectUris": client.redirect_uris,
        "scopes": client.scopes,
        "grantTypes": client.grant_types,
        "isActive": client.is_active,
        "createdAt": client.created_at.isoformat(),
    }
    # Прикрепляем секрет (он вернется только один раз!)
    if client_secret:
        result["clientSecret"] = client_secret

    return result


@mutation.field("disableUser")
@convert_kwargs_to_snake_case
def resolve_disable_user(_, info, user_id):
    db = info.context["db"]
    user = db.query(User).filter(User.id == int(user_id)).first()
    if not user:
        raise GraphQLError("User not found")
    user.is_active = False
    db.commit()
    db.refresh(user)
    write_event(db, "user.disabled", actor_id=user.id)
    return user


# --- НОВЫЕ ЗАПРОСЫ (Query) ---

@query.field("sessions")
@convert_kwargs_to_snake_case
def resolve_sessions(_, info, user_id=None):
    db = info.context["db"]
    q = db.query(UserSession)
    if user_id:
        q = q.filter(UserSession.user_id == int(user_id))
    sessions = q.order_by(UserSession.created_at.desc()).all()

    return [
        {
            "id": s.id,
            "clientId": s.client_id,
            "ip": s.ip,
            "userAgent": s.user_agent,
            "createdAt": s.created_at.isoformat(),
            "lastSeenAt": s.last_seen_at.isoformat(),
            "revokedAt": s.revoked_at.isoformat() if s.revoked_at else None,
        }
        for s in sessions
    ]


@query.field("refreshTokens")
@convert_kwargs_to_snake_case
def resolve_refresh_tokens(_, info, user_id=None):
    db = info.context["db"]
    q = db.query(RefreshToken)
    if user_id:
        q = q.filter(RefreshToken.user_id == int(user_id))
    tokens = q.order_by(RefreshToken.created_at.desc()).all()

    return [
        {
            "id": t.id,
            "jti": t.jti,
            "familyId": t.family_id,
            "clientId": t.client_id,
            "scope": t.scope,
            "expiresAt": t.expires_at.isoformat(),
            "usedAt": t.used_at.isoformat() if t.used_at else None,
            "revokedAt": t.revoked_at.isoformat() if t.revoked_at else None,
            "createdAt": t.created_at.isoformat(),
        }
        for t in tokens
    ]


# --- НОВЫЕ МУТАЦИИ (Mutation) ---

@mutation.field("revokeUserSessions")
@convert_kwargs_to_snake_case
def resolve_revoke_user_sessions(_, info, user_id):
    db = info.context["db"]
    now = datetime.now(timezone.utc)

    # 1. Отзываем все refresh-токены
    tokens = db.query(RefreshToken).filter(
        RefreshToken.user_id == int(user_id),
        RefreshToken.revoked_at == None
    ).all()

    for t in tokens:
        t.revoked_at = now

    # 2. Отзываем все сессии
    sessions = db.query(UserSession).filter(
        UserSession.user_id == int(user_id),
        UserSession.revoked_at == None
    ).all()

    for s in sessions:
        s.revoked_at = now

    db.commit()
    write_event(db, "session.revoked", metadata={"user_id": user_id, "count": len(sessions)})

    return len(sessions)


@mutation.field("rotateClientSecret")
@convert_kwargs_to_snake_case
def resolve_rotate_client_secret(_, info, client_id):
    db = info.context["db"]
    client = db.query(OAuthClient).filter(OAuthClient.id == int(client_id)).first()

    if not client:
        raise GraphQLError("Client not found")
    if not client.is_confidential:
        raise GraphQLError("Cannot rotate secret for public client")

    new_secret = secrets.token_urlsafe(48)
    client.hashed_secret = hash_password(new_secret)
    db.commit()

    write_event(db, "client.secret_rotated", client_id=client.client_id)

    return {
        "clientId": client.client_id,
        "clientSecret": new_secret  # Показывается один раз!
    }


@mutation.field("enableClient")
@convert_kwargs_to_snake_case
def resolve_enable_client(_, info, client_id):
    db = info.context["db"]
    client = db.query(OAuthClient).filter(OAuthClient.id == int(client_id)).first()
    if not client:
        raise GraphQLError("Client not found")

    client.is_active = True
    db.commit()
    write_event(db, "client.enabled", client_id=client.client_id)

    return {
        "id": client.id,
        "clientId": client.client_id,
        "name": client.name,
        "isConfidential": client.is_confidential,
        "redirectUris": client.redirect_uris,
        "scopes": client.scopes,
        "grantTypes": client.grant_types,
        "isActive": client.is_active,
        "createdAt": client.created_at.isoformat(),
    }


@mutation.field("disableClient")
@convert_kwargs_to_snake_case
def resolve_disable_client(_, info, client_id):
    db = info.context["db"]
    client = db.query(OAuthClient).filter(OAuthClient.id == int(client_id)).first()
    if not client:
        raise GraphQLError("Client not found")

    client.is_active = False
    db.commit()
    write_event(db, "client.disabled", client_id=client.client_id)

    return {
        "id": client.id,
        "clientId": client.client_id,
        "name": client.name,
        "isConfidential": client.is_confidential,
        "redirectUris": client.redirect_uris,
        "scopes": client.scopes,
        "grantTypes": client.grant_types,
        "isActive": client.is_active,
        "createdAt": client.created_at.isoformat(),
    }
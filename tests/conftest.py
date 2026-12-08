# tests/conftest.py
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.main import app
from app.db.base import Base
from app.db.session import get_db
from app.models.user import User
from app.models.oauth_client import OAuthClient
from app.core.passwords import hash_password

# Используем SQLite в памяти + StaticPool, чтобы все сессии использовали одно соединение
SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    try:
        db = TestingSessionLocal()
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(scope="session", autouse=True)
def setup_database():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(setup_database):
    # Очищаем таблицы перед каждым тестом
    db = TestingSessionLocal()
    for table in reversed(Base.metadata.sorted_tables):
        db.execute(table.delete())
    db.commit()
    db.close()

    return TestClient(app)


@pytest.fixture()
def test_user(client):
    db = TestingSessionLocal()
    user = User(
        email="test@example.com",
        hashed_password=hash_password("password123"),
        is_active=True,
        is_admin=False
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    db.close()
    return user


@pytest.fixture()
def test_admin(client):
    db = TestingSessionLocal()
    admin = User(
        email="admin@example.com",
        hashed_password=hash_password("adminpassword"),
        is_active=True,
        is_admin=True
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    db.close()
    return admin


@pytest.fixture()
def test_client_app(client):
    db = TestingSessionLocal()
    oauth_client = OAuthClient(
        client_id="test_client_id",
        name="Test App",
        redirect_uris=["http://localhost:8001/callback"],
        scopes=["openid", "profile"],
        grant_types=["authorization_code"],
        is_confidential=False,
        is_active=True
    )
    db.add(oauth_client)
    db.commit()
    db.refresh(oauth_client)
    db.close()
    return oauth_client
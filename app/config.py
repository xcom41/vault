from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    access_token_ttl_min: int = 60
    password_pepper: str
    password_min_length: int = 12
    environment: str = "development"
    app_name: str = "Vault"

    redis_url: str = "redis://localhost:6379/0"
    issuer: str = "http://127.0.0.1:8000"
    rsa_key_path: str = "./keys/rsa_private.pem"
    rsa_key_id: str = "vault-key-1"
    access_token_ttl_sec: int = 900
    refresh_token_ttl_days: int = 30
    auth_code_ttl_sec: int = 60
    pkce_required_for_public: bool = True

    SESSION_SECRET: str = "dev_secret_change_me_in_prod_1234567890"
    SESSION_COOKIE_NAME: str = "vault_session"
    SESSION_TTL_MIN: int = 60


settings = Settings()
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # Database
    DATABASE_URL: str = "postgresql://certwatch:certwatch@db:5432/certwatch"
    ALEMBIC_DATABASE_URL: str = "postgresql://certwatch:certwatch@db:5432/certwatch"
    
    # Redis
    REDIS_URL: str = "redis://redis:6379/0"
    
    # Application
    SECRET_KEY: str = "change-me-in-production-use-long-random-string"
    APP_ENV: str = "development"
    APP_URL: str = "http://localhost:8000"
    API_PREFIX: str = "/v1"

    # Free plan defaults (overridable later via DB)
    FREE_MONTHLY_REQUESTS: int = 1000
    FREE_RATE_LIMIT_PER_MINUTE: int = 5

    # SMTP for emails
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = "noreply@certwatch.local"
    SMTP_USE_TLS: bool = True

    # Paystack
    PAYSTACK_SECRET_KEY: str = ""
    PAYSTACK_PUBLIC_KEY: str = ""

    # Operator token for internal endpoints
    OPERATOR_TOKEN: str = ""

    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache
def get_settings():
    return Settings()


settings = get_settings()

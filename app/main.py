from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from contextlib import asynccontextmanager
import logging

from app.database import sync_engine
from app.models import Plan, Organization, Entitlement, ApiKey, User, Domain, Alert, PaymentRecord, ProcessedWebhook, AcademicApplication
from app.security import generate_api_key
from app.routers import v1, auth
from app.api import webhooks, internal
from app.config import settings
from app.middleware.rate_limit import RateLimitMiddleware

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


async def seed_database():
    """Seed the database with initial data."""
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        free_plan = db.query(Plan).filter(Plan.code == "free").first()
        if not free_plan:
            free_plan = Plan(
                code="free",
                name="Free",
                monthly_requests=settings.FREE_MONTHLY_REQUESTS,
                rate_limit_per_minute=settings.FREE_RATE_LIMIT_PER_MINUTE,
                max_domains=5,
                monitoring_interval_minutes=1440,
            )
            db.add(free_plan)
            db.commit()
            db.refresh(free_plan)
            logger.info("Created Free plan")

        # Demo organization
        org = db.query(Organization).filter(Organization.slug == "demo").first()
        if not org:
            org = Organization(name="Demo Organization", slug="demo")
            db.add(org)
            db.commit()
            db.refresh(org)

            ent = Entitlement(organization_id=org.id, plan_id=free_plan.id)
            db.add(ent)
            db.commit()
            logger.info("Created demo organization with Free entitlement")

        # Create initial API key if none exist
        existing = db.query(ApiKey).filter(ApiKey.organization_id == org.id).first()
        if not existing:
            full_key, prefix, key_hash = generate_api_key("cw_live_")
            initial_key = ApiKey(
                organization_id=org.id,
                label="Initial admin key",
                key_prefix=prefix,
                key_hash=key_hash,
                scopes=["ssl:check", "usage:read", "keys:write", "admin"],
            )
            db.add(initial_key)
            db.commit()
            logger.warning("=" * 60)
            logger.warning("INITIAL API KEY (shown once, store it securely):")
            logger.warning(full_key)
            logger.warning("=" * 60)
            print("\n" + "=" * 60)
            print("INITIAL API KEY (shown once, store it securely):")
            print(full_key)
            print("=" * 60 + "\n")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create tables using sync engine
    from app.database import Base
    Base.metadata.create_all(bind=sync_engine)
    logger.info("Database tables created/verified")

    # Seed database
    await seed_database()

    yield
    # cleanup if needed


app = FastAPI(
    title="CertWatch",
    description="SSL/TLS Certificate Monitoring API with SSRF Protection",
    version="0.3.0",
    lifespan=lifespan,
)

# Add rate limiting middleware
app.add_middleware(RateLimitMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(v1.router, prefix=settings.API_PREFIX)
app.include_router(auth.router, prefix=settings.API_PREFIX)
app.include_router(webhooks.router)  # webhooks have their own prefix
app.include_router(internal.router)  # internal endpoints


@app.get("/")
def root():
    return RedirectResponse(url="/docs")


@app.get("/health")
def health():
    return {"status": "ok", "service": "certwatch"}

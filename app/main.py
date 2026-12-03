from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from contextlib import asynccontextmanager
import logging
from pathlib import Path
from uuid import uuid4

from app.database import sync_engine
from app.models import Plan, Organization, Entitlement, ApiKey, User, Domain, Alert, PaymentRecord, ProcessedWebhook, AcademicApplication
from app.security import generate_api_key
from app.services.auth import hash_password
from app.routers import v1, auth, ui, admin
from app.api import webhooks, internal
from app.config import settings
from app.middleware.rate_limit import RateLimitMiddleware

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Templates and static files
BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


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

        # Set superadmin flag for owner email if not already set
        owner_user = db.query(User).filter(User.email == "johneludini@gmail.com").first()
        if not owner_user:
            # Create owner user under demo org
            demo_org = db.query(Organization).filter(Organization.slug == "demo").first()
            owner_user = User(
                organization_id=demo_org.id,
                email="johneludini@gmail.com",
                hashed_password=hash_password("admin123"),
                full_name="System Owner",
                role="owner",
                is_superadmin=True,
                is_active=True,
            )
            db.add(owner_user)
            db.commit()
            db.refresh(owner_user)
            logger.info("Created super admin user: johneludini@gmail.com")
        elif not owner_user.is_superadmin:
            owner_user.is_superadmin = True
            db.commit()
            logger.info("Set is_superadmin=True for owner user: johneludini@gmail.com")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create tables using sync engine
    from app.database import Base
    Base.metadata.create_all(bind=sync_engine)
    logger.info("Database tables created/verified")

    # Add is_superadmin column if it doesn't exist (migration for existing DBs)
    from app.database import sync_engine as se
    from sqlalchemy import text
    try:
        with se.connect() as conn:
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_superadmin BOOLEAN DEFAULT FALSE"))
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_token VARCHAR(255)"))
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_token_expires TIMESTAMP"))
            conn.commit()
    except Exception as e:
        logger.warning(f"Could not add columns: {e}")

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
app.include_router(ui.router)  # UI routes
app.include_router(admin.router)  # Admin routes (no API prefix)
app.include_router(webhooks.router)  # webhooks have their own prefix
app.include_router(internal.router)  # internal endpoints

# ------------------------------------------------------------------
# Standardized API Error Envelope (Spec 7.4)
# All 400/401/403/404/429 errors return:
# {
#   "error": {
#     "code": "...",
#     "message": "...",
#     "details": {...},
#     "request_id": "..."
#   }
# }
# ------------------------------------------------------------------
@app.exception_handler(400)
async def bad_request_handler(request: Request, exc):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "BAD_REQUEST", "message": str(exc.detail)}
    return JSONResponse(
        status_code=400,
        content={
            "error": {
                "code": detail.get("code", "BAD_REQUEST"),
                "message": detail.get("message", "Bad request"),
                "details": detail.get("details", {}),
                "request_id": detail.get("request_id", f"req_{uuid4().hex[:12]}"),
            }
        },
    )


@app.exception_handler(401)
async def unauthorized_handler(request: Request, exc):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "UNAUTHORIZED", "message": str(exc.detail)}
    return JSONResponse(
        status_code=401,
        content={
            "error": {
                "code": detail.get("code", "UNAUTHORIZED"),
                "message": detail.get("message", "Unauthorized"),
                "details": detail.get("details", {}),
                "request_id": detail.get("request_id", f"req_{uuid4().hex[:12]}"),
            }
        },
    )


@app.exception_handler(403)
async def forbidden_handler(request: Request, exc):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "FORBIDDEN", "message": str(exc.detail)}
    return JSONResponse(
        status_code=403,
        content={
            "error": {
                "code": detail.get("code", "FORBIDDEN"),
                "message": detail.get("message", "Forbidden"),
                "details": detail.get("details", {}),
                "request_id": detail.get("request_id", f"req_{uuid4().hex[:12]}"),
            }
        },
    )


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "NOT_FOUND", "message": str(exc.detail)}
    return JSONResponse(
        status_code=404,
        content={
            "error": {
                "code": detail.get("code", "NOT_FOUND"),
                "message": detail.get("message", "Not found"),
                "details": detail.get("details", {}),
                "request_id": detail.get("request_id", f"req_{uuid4().hex[:12]}"),
            }
        },
    )


@app.exception_handler(429)
async def rate_limit_handler(request: Request, exc):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "QUOTA_EXCEEDED", "message": str(exc.detail)}
    return JSONResponse(
        status_code=429,
        content={
            "error": {
                "code": detail.get("code", "QUOTA_EXCEEDED"),
                "message": detail.get("message", "Rate limit exceeded"),
                "details": detail.get("details", {}),
                "request_id": detail.get("request_id", f"req_{uuid4().hex[:12]}"),
            }
        },
    )


# Mount static files
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.get("/health")
def health():
    return {"status": "ok", "service": "certwatch"}

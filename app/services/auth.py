"""
Authentication service for user registration, login, and password management.
"""
import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from passlib.context import CryptContext

from app.models import User, Organization, ApiKey
from app.config import settings
from app.security import generate_api_key

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hash a password."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(user_id: str, organization_id: str, expires_delta: Optional[timedelta] = None) -> str:
    """Create a simple access token (not JWT for simplicity, but could be extended)."""
    # In production, use proper JWT with PyJWT
    data = f"{user_id}:{organization_id}:{datetime.utcnow().isoformat()}"
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(days=7)
    data += f":{expire.isoformat()}"
    token = hashlib.sha256(data.encode()).hexdigest()
    return f"cw_token_{token}"


async def register_user(
    db: AsyncSession,
    email: str,
    password: str,
    full_name: Optional[str],
    organization_name: str,
) -> tuple[User, Organization, str, str]:
    """Register a new user with organization and initial API key."""
    # Check if user already exists
    existing = await db.execute(select(User).where(User.email == email))
    if existing.scalar_one_or_none():
        raise ValueError("Email already registered")

    # Create organization
    slug = organization_name.lower().replace(" ", "-")[:100]
    # Ensure unique slug
    counter = 1
    original_slug = slug
    while True:
        existing = await db.execute(select(Organization).where(Organization.slug == slug))
        if not existing.scalar_one_or_none():
            break
        counter += 1
        slug = f"{original_slug}-{counter}"

    org = Organization(name=organization_name, slug=slug)
    db.add(org)
    await db.flush()

    # Create user
    is_superadmin = email.lower() == "johneludini@gmail.com"
    user = User(
        organization_id=org.id,
        email=email,
        hashed_password=hash_password(password),
        full_name=full_name,
        role="owner",
        is_superadmin=is_superadmin,
    )
    db.add(user)
    await db.flush()

    # Get free plan
    from app.models import Plan, Entitlement
    free_plan = await db.execute(select(Plan).where(Plan.code == "free"))
    free_plan = free_plan.scalar_one_or_none()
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
        await db.flush()

    # Create entitlement
    ent = Entitlement(organization_id=org.id, plan_id=free_plan.id)
    db.add(ent)

    # Create initial API key
    full_key, prefix, key_hash = generate_api_key("cw_live_")
    api_key = ApiKey(
        organization_id=org.id,
        label="Initial API key",
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=["ssl:check", "usage:read", "keys:write", "admin"],
    )
    db.add(api_key)

    await db.commit()
    await db.refresh(user)
    await db.refresh(org)

    return user, org, full_key, full_key  # Return API key as the token


async def authenticate_user(db: AsyncSession, email: str, password: str) -> Optional[User]:
    """Authenticate a user."""
    result = await db.execute(
        select(User).where(User.email == email, User.is_active == True)
    )
    user = result.scalar_one_or_none()
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


async def update_last_login(db: AsyncSession, user: User):
    """Update user's last login timestamp."""
    user.last_login_at = datetime.utcnow()
    await db.commit()


async def get_user_by_token(db: AsyncSession, token: str) -> Optional[User]:
    """Get user by token (simple implementation, use JWT in production)."""
    # This is a simplified token lookup - in production use proper JWT
    # For now, we'll rely on API key authentication
    return None
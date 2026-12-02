import secrets
import hashlib
import hmac
from datetime import datetime
from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models import ApiKey, Organization, Entitlement, Plan
from app.config import settings


def generate_api_key(prefix: str = "cw_live_") -> tuple[str, str, str]:
    """
    Returns (full_key, key_prefix, key_hash)
    full_key is shown once. Only hash is stored.
    """
    random_part = secrets.token_urlsafe(32)
    full_key = f"{prefix}{random_part}"
    key_prefix = full_key[:16]  # first 16 chars for lookup
    key_hash = hashlib.sha256(full_key.encode()).hexdigest()
    return full_key, key_prefix, key_hash


async def verify_api_key(db: AsyncSession, provided_key: str) -> Optional[ApiKey]:
    if not provided_key or not provided_key.startswith("cw_"):
        return None

    key_prefix = provided_key[:16]
    key_hash = hashlib.sha256(provided_key.encode()).hexdigest()

    from sqlalchemy.orm import selectinload
    result = await db.execute(
        select(ApiKey)
        .options(selectinload(ApiKey.organization))
        .where(
            ApiKey.key_prefix == key_prefix,
            ApiKey.key_hash == key_hash,
            ApiKey.revoked_at.is_(None),
        )
    )
    api_key = result.scalar_one_or_none()

    if not api_key:
        return None

    if api_key.expires_at and api_key.expires_at < datetime.utcnow():
        return None

    # Update last used
    api_key.last_used_at = datetime.utcnow()
    await db.commit()
    return api_key


async def get_effective_limits(db: AsyncSession, organization_id: str) -> dict:
    """Return monthly_requests and rate_limit for the org's active entitlement."""
    result = await db.execute(
        select(Entitlement, Plan)
        .join(Plan)
        .where(
            Entitlement.organization_id == organization_id,
            Entitlement.status == "active",
        )
        .order_by(Entitlement.created_at.desc())
    )
    row = result.first()

    if not row or not row.Plan:
        return {
            "monthly_requests": settings.FREE_MONTHLY_REQUESTS,
            "rate_limit_per_minute": settings.FREE_RATE_LIMIT_PER_MINUTE,
            "max_domains": 5,
            "monitoring_interval_minutes": 1440,
        }

    ent, plan = row
    limits = {
        "monthly_requests": plan.monthly_requests,
        "rate_limit_per_minute": plan.rate_limit_per_minute,
        "max_domains": plan.max_domains,
        "monitoring_interval_minutes": plan.monitoring_interval_minutes,
    }
    # Apply overrides if present
    if ent.limits_json:
        limits.update(ent.limits_json)
    return limits

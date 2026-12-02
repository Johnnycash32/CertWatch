from datetime import datetime
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.models import Organization, Plan, Entitlement, ApiUsage
from app.config import settings


async def get_active_entitlement(db: AsyncSession, organization_id: str) -> Optional[Entitlement]:
    """Get the active entitlement for an organization."""
    result = await db.execute(
        select(Entitlement)
        .where(
            Entitlement.organization_id == organization_id,
            Entitlement.status == "active",
        )
        .order_by(Entitlement.created_at.desc())
    )
    return result.scalar_one_or_none()


async def get_entitlement_limits(db: AsyncSession, organization_id: str) -> dict:
    """Get effective limits for an organization based on their active entitlement."""
    ent = await get_active_entitlement(db, organization_id)
    
    if not ent or not ent.plan:
        return {
            "monthly_requests": settings.FREE_MONTHLY_REQUESTS,
            "rate_limit_per_minute": settings.FREE_RATE_LIMIT_PER_MINUTE,
            "max_domains": 5,
            "monitoring_interval_minutes": 1440,
        }

    limits = {
        "monthly_requests": ent.plan.monthly_requests,
        "rate_limit_per_minute": ent.plan.rate_limit_per_minute,
        "max_domains": ent.plan.max_domains,
        "monitoring_interval_minutes": ent.plan.monitoring_interval_minutes,
    }
    if ent.limits_json:
        limits.update(ent.limits_json)
    return limits


async def check_quota(db: AsyncSession, organization_id: str) -> tuple[dict, int]:
    """Check if organization has exceeded their monthly quota. Returns (limits, used)."""
    limits = await get_entitlement_limits(db, organization_id)
    period = datetime.utcnow().strftime("%Y-%m")

    result = await db.execute(
        select(func.sum(ApiUsage.counted_units)).where(
            ApiUsage.organization_id == organization_id,
            ApiUsage.period_key == period,
        )
    )
    used = result.scalar() or 0

    return limits, used


async def increment_usage(db: AsyncSession, organization_id: str, api_key_id: Optional[str], endpoint: str, request_id: Optional[str] = None) -> ApiUsage:
    """Record an API usage event."""
    period = datetime.utcnow().strftime("%Y-%m")
    usage = ApiUsage(
        organization_id=organization_id,
        api_key_id=api_key_id,
        endpoint=endpoint,
        request_id=request_id,
        counted_units=1,
        period_key=period,
    )
    db.add(usage)
    await db.flush()
    return usage


async def get_usage_summary(db: AsyncSession, organization_id: str, period: Optional[str] = None) -> dict:
    """Get usage summary for a period."""
    if period is None:
        period = datetime.utcnow().strftime("%Y-%m")

    limits = await get_entitlement_limits(db, organization_id)
    
    result = await db.execute(
        select(func.sum(ApiUsage.counted_units)).where(
            ApiUsage.organization_id == organization_id,
            ApiUsage.period_key == period,
        )
    )
    used = result.scalar() or 0

    return {
        "period": period,
        "used": used,
        "limit": limits["monthly_requests"],
        "remaining": max(0, limits["monthly_requests"] - used),
        "rate_limit_per_minute": limits["rate_limit_per_minute"],
    }


async def create_entitlement(
    db: AsyncSession,
    organization_id: str,
    plan_code: str,
    status: str = "active",
    limits_override: Optional[dict] = None,
) -> Entitlement:
    """Create a new entitlement for an organization."""
    # Get the plan
    result = await db.execute(select(Plan).where(Plan.code == plan_code))
    plan = result.scalar_one_or_none()
    if not plan:
        raise ValueError(f"Plan '{plan_code}' not found")

    ent = Entitlement(
        organization_id=organization_id,
        plan_id=plan.id,
        status=status,
        limits_json=limits_override,
    )
    db.add(ent)
    await db.commit()
    await db.refresh(ent)
    return ent


async def suspend_entitlement(db: AsyncSession, organization_id: str) -> Optional[Entitlement]:
    """Suspend the active entitlement for an organization."""
    ent = await get_active_entitlement(db, organization_id)
    if ent:
        ent.status = "suspended"
        await db.commit()
        await db.refresh(ent)
    return ent
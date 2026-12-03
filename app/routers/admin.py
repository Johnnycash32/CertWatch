"""
Admin router - Super Admin endpoints for revenue and user tracking.
"""
import logging
from fastapi import APIRouter, Depends, HTTPException, Header, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import Optional

from app.database import get_db
from app.models import ApiKey, ApiUsage, User, Organization, Plan, Entitlement, PaymentRecord, SslCheck, Domain
from app.security import verify_api_key
from app.schemas import UserResponse

router = APIRouter(tags=["admin"])

logger = logging.getLogger(__name__)


async def get_current_api_key(
    authorization: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
) -> ApiKey:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "MISSING_API_KEY", "message": "API key required"}
        )
    token = authorization.removeprefix("Bearer ").strip()
    api_key = await verify_api_key(db, token)
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_API_KEY", "message": "Invalid or revoked API key"}
        )
    return api_key


async def require_superadmin(
    api_key: ApiKey = Depends(get_current_api_key),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Require the requesting user to be a super admin."""
    result = await db.execute(
        select(User).where(User.organization_id == api_key.organization_id).limit(1)
    )
    user = result.scalar_one_or_none()
    if not user or not user.is_superadmin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "SUPERADMIN_REQUIRED", "message": "Super admin access required"}
        )
    return user


@router.get("/admin/stats")
async def admin_stats(
    current_user: User = Depends(require_superadmin),
    db: AsyncSession = Depends(get_db),
):
    """Return admin dashboard stats: total users, revenue, scans, active plans."""
    # Total users
    total_users = await db.scalar(select(func.count(User.id)))

    # Total revenue (sum of successful payments)
    revenue_result = await db.execute(
        select(func.sum(PaymentRecord.amount)).where(PaymentRecord.status == "success")
    )
    total_revenue = revenue_result.scalar() or 0

    # Total scans
    total_scans = await db.scalar(select(func.count(SslCheck.id)))

    # Active plans count (organizations with active entitlements)
    active_plans = await db.scalar(
        select(func.count(Organization.id)).join(Entitlement).where(
            Entitlement.status == "active",
            Organization.id == Entitlement.organization_id,
        )
    )

    return {
        "total_users": total_users or 0,
        "total_revenue": total_revenue,
        "total_scans": total_scans or 0,
        "active_plans": active_plans or 0,
    }


@router.get("/admin/users")
async def admin_users(
    current_user: User = Depends(require_superadmin),
    db: AsyncSession = Depends(get_db),
):
    """Return list of all users with plan, usage, and signup date."""
    # Get all users with their organizations
    result = await db.execute(
        select(User, Organization)
        .join(Organization, User.organization_id == Organization.id)
        .order_by(User.created_at.desc())
    )
    rows = result.all()

    users_data = []
    for user, org in rows:
        # Get user's plan
        ent_result = await db.execute(
            select(Entitlement, Plan)
            .join(Plan)
            .where(
                Entitlement.organization_id == org.id,
                Entitlement.status == "active",
            )
        )
        ent_row = ent_result.first()
        plan_name = ent_row.Plan.name if ent_row else "Free"
        plan_code = ent_row.Plan.code if ent_row else "free"

        # Get user's API usage for current period
        from datetime import datetime
        period = datetime.utcnow().strftime("%Y-%m")
        usage_result = await db.execute(
            select(func.sum(ApiUsage.counted_units)).where(
                ApiUsage.organization_id == org.id,
                ApiUsage.period_key == period,
            )
        )
        usage = usage_result.scalar() or 0

        users_data.append({
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "is_superadmin": user.is_superadmin,
            "is_active": user.is_active,
            "organization": org.name,
            "plan": plan_name,
            "plan_code": plan_code,
            "usage": usage,
            "created_at": user.created_at.isoformat() if user.created_at else None,
            "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        })

    return {"users": users_data}

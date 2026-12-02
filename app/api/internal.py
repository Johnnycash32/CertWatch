"""
Operator/internal endpoints for administrative tasks.
"""
import logging
from typing import List, Optional
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Header, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, or_

from app.database import get_db
from app.models import Organization, Domain, SslCheck, Alert, User
from app.services.monitoring import run_check_now
from app.services.email import generate_monthly_report_html, send_monthly_report_email
from app.config import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/internal", tags=["internal"])


async def verify_operator_token(
    x_operator_token: Optional[str] = Header(None),
) -> str:
    """Verify the operator token from header."""
    expected_token = getattr(settings, "OPERATOR_TOKEN", None)
    if not expected_token:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Operator token not configured"
        )
    if not x_operator_token or not x_operator_token == expected_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid operator token"
        )
    return x_operator_token


@router.post("/check-now/{organization_id}")
async def internal_check_now(
    organization_id: str,
    token: str = Depends(verify_operator_token),
    db: AsyncSession = Depends(get_db),
):
    """
    Force an immediate SSL check on all monitored domains for an organization.
    Protected by OPERATOR_TOKEN.
    """
    # Verify organization exists
    result = await db.execute(select(Organization).where(Organization.id == organization_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    
    logger.info(f"Operator triggered immediate check for organization {organization_id}")
    
    checks = await run_check_now(organization_id)
    
    return {
        "message": f"Completed immediate check for {len(checks)} domains",
        "organization_id": organization_id,
        "domains_checked": len(checks),
        "checks": [
            {
                "domain_id": c.domain_id,
                "hostname": c.hostname,
                "status": c.status,
                "checked_at": c.checked_at.isoformat() if c.checked_at else None,
            }
            for c in checks
        ],
    }


@router.post("/send-monthly-report/{organization_id}")
async def internal_send_monthly_report(
    organization_id: str,
    token: str = Depends(verify_operator_token),
    db: AsyncSession = Depends(get_db),
):
    """
    Generate and send monthly SSL report for an organization.
    Protected by OPERATOR_TOKEN.
    """
    # Verify organization exists
    result = await db.execute(select(Organization).where(Organization.id == organization_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    
    # Calculate period (previous month)
    now = datetime.utcnow()
    first_day_this_month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    last_day_last_month = first_day_this_month - timedelta(days=1)
    first_day_last_month = last_day_last_month.replace(day=1)
    
    period_start = first_day_last_month.strftime("%Y-%m-%d")
    period_end = last_day_last_month.strftime("%Y-%m-%d")
    
    logger.info(f"Generating monthly report for organization {organization_id} ({period_start} to {period_end})")
    
    # Get all domains for the organization
    result = await db.execute(
        select(Domain).where(Domain.organization_id == organization_id)
    )
    domains = result.scalars().all()
    
    # Get checks for the period
    result = await db.execute(
        select(SslCheck).where(
            SslCheck.organization_id == organization_id,
            SslCheck.checked_at >= first_day_last_month,
            SslCheck.checked_at <= last_day_last_month + timedelta(days=1),
        )
    )
    checks = result.scalars().all()
    
    # Get alerts for the period
    result = await db.execute(
        select(Alert).where(
            Alert.organization_id == organization_id,
            Alert.created_at >= first_day_last_month,
            Alert.created_at <= last_day_last_month + timedelta(days=1),
        )
    )
    alerts = result.scalars().all()
    
    # Generate report HTML
    report_html = generate_monthly_report_html(domains, checks, alerts, period_start, period_end)
    
    # Send email
    success = await send_monthly_report_email(org, report_html)
    
    return {
        "message": "Monthly report generated and sent" if success else "Report generated but email failed (SMTP not configured)",
        "organization_id": organization_id,
        "period_start": period_start,
        "period_end": period_end,
        "domains_count": len(domains),
        "checks_count": len(checks),
        "alerts_count": len(alerts),
        "email_sent": success,
    }


@router.get("/stats")
async def internal_stats(
    token: str = Depends(verify_operator_token),
    db: AsyncSession = Depends(get_db),
):
    """Get system-wide statistics."""
    orgs_count = (await db.execute(select(func.count(Organization.id)))).scalar()
    domains_count = (await db.execute(select(func.count(Domain.id)))).scalar()
    checks_count = (await db.execute(select(func.count(SslCheck.id)))).scalar()
    alerts_count = (await db.execute(select(func.count(Alert.id)))).scalar()
    users_count = (await db.execute(select(func.count(User.id)))).scalar()
    
    # Active entitlements by plan
    from app.models import Entitlement, Plan
    result = await db.execute(
        select(Plan.code, func.count(Entitlement.id))
        .join(Entitlement, Entitlement.plan_id == Plan.id)
        .where(Entitlement.status == "active")
        .group_by(Plan.code)
    )
    plans_distribution = {row[0]: row[1] for row in result.all()}
    
    return {
        "organizations": orgs_count,
        "domains": domains_count,
        "total_checks": checks_count,
        "total_alerts": alerts_count,
        "users": users_count,
        "plans_distribution": plans_distribution,
    }
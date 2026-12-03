from fastapi import APIRouter, Depends, HTTPException, Header, Request, status, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, desc
from datetime import datetime
from typing import Optional, List
import uuid

from app.database import get_db
from app.models import ApiKey, ApiUsage, SslCheck, Organization, Domain, Alert, Plan, Entitlement, User
from app.security import verify_api_key, get_effective_limits, generate_api_key
from app.ssl_checker import check_ssl, check_ssl_tls_assessment
from app.workers.tasks import run_ssl_check_task
from app.schemas import (
    SslCheckRequest, SslCheckResponse, UsageResponse,
    ApiKeyCreate, ApiKeyCreated,
    DomainCreate, DomainUpdate, DomainResponse,
    AlertResponse
)

router = APIRouter()


async def get_api_key(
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


async def check_quota(api_key: ApiKey, db: AsyncSession):
    # Check superadmin status
    result = await db.execute(
        select(User).where(User.organization_id == api_key.organization_id).limit(1)
    )
    user = result.scalar_one_or_none()
    is_superadmin = user.is_superadmin if user else False

    limits = await get_effective_limits(db, api_key.organization_id, is_superadmin=is_superadmin)
    period = datetime.utcnow().strftime("%Y-%m")

    result = await db.execute(
        select(func.sum(ApiUsage.counted_units)).where(
            ApiUsage.organization_id == api_key.organization_id,
            ApiUsage.period_key == period,
        )
    )
    used = result.scalar() or 0

    if used >= limits["monthly_requests"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "QUOTA_EXCEEDED",
                "message": "Monthly request limit reached",
                "details": {
                    "limit": limits["monthly_requests"],
                    "used": used,
                    "reset_at": f"{period}-01T00:00:00Z",
                },
            },
        )
    return limits, used


@router.post("/ssl/check", response_model=SslCheckResponse)
async def ssl_check(
    payload: SslCheckRequest,
    request: Request,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    if "ssl:check" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "ssl:check scope required"}
        )

    limits, used = await check_quota(api_key, db)

    # Perform check
    result = check_ssl(payload.domain, payload.port or 443)

    # Record usage
    period = datetime.utcnow().strftime("%Y-%m")
    usage = ApiUsage(
        organization_id=api_key.organization_id,
        api_key_id=api_key.id,
        endpoint="/v1/ssl/check",
        request_id=result.get("request_id"),
        counted_units=1,
        period_key=period,
    )
    db.add(usage)

    # Persist check result
    check_record = SslCheck(
        organization_id=api_key.organization_id,
        hostname=result.get("domain", payload.domain),
        port=payload.port or 443,
        status=result.get("status", "unknown"),
        result_json=result,
        duration_ms=result.get("duration_ms"),
        request_id=result.get("request_id"),
    )
    db.add(check_record)
    await db.commit()
    await db.refresh(check_record)

    result["id"] = check_record.id
    return result


@router.get("/usage", response_model=UsageResponse)
async def get_usage(
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    if "usage:read" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "usage:read scope required"}
        )

    limits = await get_effective_limits(db, api_key.organization_id)
    period = datetime.utcnow().strftime("%Y-%m")

    result = await db.execute(
        select(func.sum(ApiUsage.counted_units)).where(
            ApiUsage.organization_id == api_key.organization_id,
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
        "plan": "free",  # simplified; later join properly
    }


@router.post("/keys", response_model=ApiKeyCreated)
async def create_api_key(
    payload: ApiKeyCreate,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    if "keys:write" not in (api_key.scopes or []) and "admin" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "keys:write scope required"}
        )

    full_key, prefix, key_hash = generate_api_key()

    new_key = ApiKey(
        organization_id=api_key.organization_id,
        label=payload.label,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=payload.scopes or ["ssl:check", "usage:read"],
    )
    db.add(new_key)
    await db.commit()
    await db.refresh(new_key)

    return {
        "id": new_key.id,
        "label": new_key.label,
        "key": full_key,
        "prefix": prefix,
        "scopes": new_key.scopes,
        "created_at": new_key.created_at,
    }


# Domain endpoints
@router.post("/domains", response_model=DomainResponse, status_code=status.HTTP_201_CREATED)
async def register_domain(
    payload: DomainCreate,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    if "ssl:check" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "ssl:check scope required"}
        )

    # Check superadmin status
    result = await db.execute(
        select(User).where(User.organization_id == api_key.organization_id).limit(1)
    )
    user = result.scalar_one_or_none()
    is_superadmin = user.is_superadmin if user else False

    # Check domain quota
    limits = await get_effective_limits(db, api_key.organization_id, is_superadmin=is_superadmin)
    result = await db.execute(
        select(func.count(Domain.id)).where(Domain.organization_id == api_key.organization_id)
    )
    domain_count = result.scalar() or 0

    if domain_count >= limits.get("max_domains", 5):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "DOMAIN_QUOTA_EXCEEDED",
                "message": f"Maximum domains ({limits.get('max_domains', 5)}) reached for this plan",
            },
        )

    # Check if domain already exists
    norm_host = payload.hostname.strip().lower()
    existing = await db.execute(
        select(Domain).where(
            Domain.organization_id == api_key.organization_id,
            Domain.hostname == norm_host,
            Domain.port == (payload.port or 443),
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "DOMAIN_EXISTS", "message": "Domain already registered"},
        )

    domain = Domain(
        organization_id=api_key.organization_id,
        hostname=norm_host,
        port=payload.port or 443,
        monitoring_interval_minutes=payload.monitoring_interval_minutes or 1440,
    )
    db.add(domain)
    await db.commit()
    await db.refresh(domain)

    # Trigger immediate SSL check via Celery background task
    run_ssl_check_task.delay(str(domain.id))

    return domain


@router.get("/domains", response_model=List[DomainResponse])
async def list_domains(
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    if "usage:read" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "usage:read scope required"}
        )

    result = await db.execute(
        select(Domain).where(Domain.organization_id == api_key.organization_id).order_by(Domain.created_at.desc())
    )
    domains = result.scalars().all()
    return domains


@router.get("/domains/{domain_id}", response_model=DomainResponse)
async def get_domain(
    domain_id: str,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Domain).where(
            Domain.id == domain_id,
            Domain.organization_id == api_key.organization_id,
        )
    )
    domain = result.scalar_one_or_none()
    if not domain:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Domain not found"})
    return domain


@router.patch("/domains/{domain_id}", response_model=DomainResponse)
async def update_domain(
    domain_id: str,
    payload: DomainUpdate,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Domain).where(
            Domain.id == domain_id,
            Domain.organization_id == api_key.organization_id,
        )
    )
    domain = result.scalar_one_or_none()
    if not domain:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Domain not found"})

    if payload.is_monitored is not None:
        domain.is_monitored = payload.is_monitored
    if payload.monitoring_interval_minutes is not None:
        domain.monitoring_interval_minutes = payload.monitoring_interval_minutes
    domain.updated_at = datetime.utcnow()

    await db.commit()
    await db.refresh(domain)
    return domain


@router.delete("/domains/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_domain(
    domain_id: str,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Domain).where(
            Domain.id == domain_id,
            Domain.organization_id == api_key.organization_id,
        )
    )
    domain = result.scalar_one_or_none()
    if not domain:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Domain not found"})

    await db.delete(domain)
    await db.commit()


# ------------------------------------------------------------------
# Domain History (Spec 7.2)
# ------------------------------------------------------------------
@router.get("/domains/{domain_id}/history", response_model=List[SslCheckResponse])
async def get_domain_history(
    domain_id: str,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    """Get past SSL checks for a domain, within the plan's retention limit."""
    # Verify domain belongs to org
    result = await db.execute(
        select(Domain).where(
            Domain.id == domain_id,
            Domain.organization_id == api_key.organization_id,
        )
    )
    domain = result.scalar_one_or_none()
    if not domain:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Domain not found"})

    # Get retention limit from plan
    limits = await get_effective_limits(db, api_key.organization_id)
    retention_days = limits.get("retention_days", 30)

    # Fetch checks within retention window
    from datetime import timedelta
    cutoff = datetime.utcnow() - timedelta(days=retention_days)

    result = await db.execute(
        select(SslCheck)
        .where(
            SslCheck.domain_id == domain_id,
            SslCheck.checked_at >= cutoff,
        )
        .order_by(desc(SslCheck.checked_at))
    )
    checks = result.scalars().all()

    # Transform SslCheck models to SslCheckResponse shape
    history = []
    for check in checks:
        data = dict(check.result_json or {})
        data["id"] = check.id
        data["hostname"] = check.hostname
        data["port"] = check.port
        data["checked_at"] = check.checked_at.isoformat() if check.checked_at else None
        data["status"] = check.status or data.get("status", "unknown")
        data["duration_ms"] = check.duration_ms or data.get("duration_ms")
        data["request_id"] = check.request_id or data.get("request_id")
        history.append(data)

    return history


# ------------------------------------------------------------------
# Account Plan (Spec 7.2)
# ------------------------------------------------------------------
class PlanResponse(BaseModel):
    plan_code: str
    plan_name: str
    monthly_requests: int
    rate_limit_per_minute: int
    max_domains: int
    monitoring_interval_minutes: int
    retention_days: int
    used: int
    remaining: int
    reset_at: str


@router.get("/account/plan", response_model=PlanResponse)
async def get_account_plan(
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    """Return the current plan code, limits, and usage summary."""
    # Check superadmin status
    result = await db.execute(
        select(User).where(User.organization_id == api_key.organization_id).limit(1)
    )
    user = result.scalar_one_or_none()
    is_superadmin = user.is_superadmin if user else False

    limits = await get_effective_limits(db, api_key.organization_id, is_superadmin=is_superadmin)
    period = datetime.utcnow().strftime("%Y-%m")

    # Get usage
    result = await db.execute(
        select(func.sum(ApiUsage.counted_units)).where(
            ApiUsage.organization_id == api_key.organization_id,
            ApiUsage.period_key == period,
        )
    )
    used = result.scalar() or 0

    # Get plan info
    ent_result = await db.execute(
        select(Entitlement, Plan)
        .join(Plan)
        .where(
            Entitlement.organization_id == api_key.organization_id,
            Entitlement.status == "active",
        )
        .order_by(Entitlement.created_at.desc())
    )
    row = ent_result.first()
    if row:
        ent, plan = row
        plan_code = plan.code
        plan_name = plan.name
    else:
        plan_code = "free"
        plan_name = "Free"

    reset_at = f"{period}-01T00:00:00Z"

    return {
        "plan_code": plan_code,
        "plan_name": plan_name,
        "monthly_requests": limits["monthly_requests"],
        "rate_limit_per_minute": limits["rate_limit_per_minute"],
        "max_domains": limits["max_domains"],
        "monitoring_interval_minutes": limits["monitoring_interval_minutes"],
        "retention_days": limits.get("retention_days", 30),
        "used": used,
        "remaining": max(0, limits["monthly_requests"] - used),
        "reset_at": reset_at,
    }


# ------------------------------------------------------------------
# Deep TLS Check (Spec 7.2)
# ------------------------------------------------------------------
@router.post("/tls/check", response_model=SslCheckResponse)
async def tls_check(
    payload: SslCheckRequest,
    request: Request,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    """Perform a deep TLS assessment including TLS 1.0/1.1 and cipher suite probing."""
    if "ssl:check" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "ssl:check scope required"}
        )

    limits, used = await check_quota(api_key, db)

    # Perform deep TLS check
    result = check_ssl_tls_assessment(payload.domain, payload.port or 443)

    # Record usage
    period = datetime.utcnow().strftime("%Y-%m")
    usage = ApiUsage(
        organization_id=api_key.organization_id,
        api_key_id=api_key.id,
        endpoint="/v1/tls/check",
        request_id=result.get("request_id"),
        counted_units=1,
        period_key=period,
    )
    db.add(usage)

    # Persist check result
    check_record = SslCheck(
        organization_id=api_key.organization_id,
        hostname=result.get("domain", payload.domain),
        port=payload.port or 443,
        status=result.get("status", "unknown"),
        result_json=result,
        duration_ms=result.get("duration_ms"),
        request_id=result.get("request_id"),
    )
    db.add(check_record)
    await db.commit()
    await db.refresh(check_record)

    result["id"] = check_record.id
    return result


# ------------------------------------------------------------------
# Alert endpoints
# ------------------------------------------------------------------
@router.get("/alerts", response_model=List[AlertResponse])
async def list_alerts(
    unread_only: bool = False,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    query = select(Alert).where(Alert.organization_id == api_key.organization_id)
    if unread_only:
        query = query.where(Alert.is_read == False)
    query = query.order_by(Alert.created_at.desc())

    result = await db.execute(query)
    alerts = result.scalars().all()
    return alerts


@router.patch("/alerts/{alert_id}/read", response_model=AlertResponse)
async def mark_alert_read(
    alert_id: str,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Alert).where(
            Alert.id == alert_id,
            Alert.organization_id == api_key.organization_id,
        )
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Alert not found"})

    alert.is_read = True
    await db.commit()
    await db.refresh(alert)
    return alert


@router.patch("/alerts/{alert_id}/resolve", response_model=AlertResponse)
async def resolve_alert(
    alert_id: str,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Alert).where(
            Alert.id == alert_id,
            Alert.organization_id == api_key.organization_id,
        )
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "Alert not found"})

    alert.is_resolved = True
    alert.resolved_at = datetime.utcnow()
    await db.commit()
    await db.refresh(alert)
    return alert


# ------------------------------------------------------------------
# Threat Detection (Mock)
# ------------------------------------------------------------------
@router.get("/threats")
async def get_threats(
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    """Return mock threat detection data for the dashboard widgets."""
    # Check superadmin status for full data
    result = await db.execute(
        select(User).where(User.organization_id == api_key.organization_id).limit(1)
    )
    user = result.scalar_one_or_none()
    is_superadmin = user.is_superadmin if user else False

    if is_superadmin:
        return {
            "injections": 0,
            "exfiltrations": 0,
            "waf_alerts": 1,
            "active_threats": 0,
            "anomalies": 0,
            "plan": "unlimited",
        }

    return {
        "injections": 0,
        "exfiltrations": 0,
        "waf_alerts": 1,
        "active_threats": 0,
        "anomalies": 0,
        "plan": "free",
    }

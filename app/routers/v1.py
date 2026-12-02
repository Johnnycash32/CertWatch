from fastapi import APIRouter, Depends, HTTPException, Header, Request, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_
from datetime import datetime
from typing import Optional, List
import uuid

from app.database import get_db
from app.models import ApiKey, ApiUsage, SslCheck, Organization, Domain, Alert
from app.security import verify_api_key, get_effective_limits, generate_api_key
from app.ssl_checker import check_ssl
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
    limits = await get_effective_limits(db, api_key.organization_id)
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

    # Check domain quota
    limits = await get_effective_limits(db, api_key.organization_id)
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


# Alert endpoints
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

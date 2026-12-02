"""
Monitoring service for scheduled SSL checks and alerting.
"""
import asyncio
import logging
from datetime import datetime, timedelta
from typing import List, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, or_

from app.database import AsyncSessionLocal
from app.models import Domain, SslCheck, Alert, Organization, ApiKey
from app.ssl_checker import check_ssl
from app.services.entitlement import get_entitlement_limits
from app.services.email import send_alert_email

logger = logging.getLogger(__name__)


async def check_domain(domain: Domain, db: AsyncSession) -> SslCheck:
    """Perform an SSL check for a domain and return the check record."""
    logger.info(f"Checking domain: {domain.hostname}:{domain.port}")
    
    # Perform the SSL check
    result = check_ssl(domain.hostname, domain.port)
    
    # Create check record
    check = SslCheck(
        organization_id=domain.organization_id,
        domain_id=domain.id,
        hostname=result.get("domain", domain.hostname),
        port=domain.port,
        status=result.get("status", "unknown"),
        result_json=result,
        duration_ms=result.get("duration_ms"),
        request_id=result.get("request_id"),
    )
    db.add(check)
    
    # Update domain last checked info
    domain.last_checked_at = datetime.utcnow()
    domain.last_status = result.get("status", "unknown")
    
    # Extract fingerprint for change detection
    cert = result.get("certificate", {})
    fingerprint = cert.get("sha256_fingerprint")
    if fingerprint:
        domain.last_fingerprint = fingerprint
    
    await db.flush()
    return check


async def check_fingerprint_change(domain: Domain, new_fingerprint: str, db: AsyncSession) -> Optional[Alert]:
    """Check if certificate fingerprint has changed and create alert if so."""
    if not domain.last_fingerprint or not new_fingerprint:
        return None
    
    if domain.last_fingerprint != new_fingerprint:
        alert = Alert(
            organization_id=domain.organization_id,
            domain_id=domain.id,
            alert_type="cert_changed",
            severity="critical",
            title=f"Certificate changed for {domain.hostname}",
            message=f"The SSL certificate for {domain.hostname}:{domain.port} has changed. This could indicate a renewal, reissue, or potential security issue.",
            metadata_json={
                "old_fingerprint": domain.last_fingerprint,
                "new_fingerprint": new_fingerprint,
                "hostname": domain.hostname,
                "port": domain.port,
            },
        )
        db.add(alert)
        await db.flush()
        
        # Send email notification
        try:
            org_result = await db.execute(select(Organization).where(Organization.id == domain.organization_id))
            org = org_result.scalar_one_or_none()
            if org:
                await send_alert_email(org, alert)
        except Exception as e:
            logger.error(f"Failed to send alert email: {e}")
        
        return alert
    
    return None


async def check_expiry_alert(domain: Domain, check_result: dict, db: AsyncSession) -> Optional[Alert]:
    """Check if certificate is expiring soon and create alert if so."""
    cert = check_result.get("certificate", {})
    days_remaining = cert.get("days_remaining")
    
    if days_remaining is None:
        return None
    
    # Check for expiring soon (7 days) or expired
    if days_remaining <= 7 and days_remaining >= 0:
        alert = Alert(
            organization_id=domain.organization_id,
            domain_id=domain.id,
            alert_type="cert_expiring_soon",
            severity="warning" if days_remaining > 0 else "critical",
            title=f"Certificate expiring soon for {domain.hostname}",
            message=f"The SSL certificate for {domain.hostname}:{domain.port} expires in {days_remaining} day(s). Please renew it.",
            metadata_json={
                "days_remaining": days_remaining,
                "not_after": cert.get("not_after"),
                "hostname": domain.hostname,
                "port": domain.port,
            },
        )
        db.add(alert)
        await db.flush()
        
        # Send email notification
        try:
            org_result = await db.execute(select(Organization).where(Organization.id == domain.organization_id))
            org = org_result.scalar_one_or_none()
            if org:
                await send_alert_email(org, alert)
        except Exception as e:
            logger.error(f"Failed to send expiry alert email: {e}")
        
        return alert
    
    elif days_remaining < 0:
        alert = Alert(
            organization_id=domain.organization_id,
            domain_id=domain.id,
            alert_type="cert_expiry",
            severity="critical",
            title=f"Certificate EXPIRED for {domain.hostname}",
            message=f"The SSL certificate for {domain.hostname}:{domain.port} expired {-days_remaining} day(s) ago. Immediate action required.",
            metadata_json={
                "days_expired": -days_remaining,
                "not_after": cert.get("not_after"),
                "hostname": domain.hostname,
                "port": domain.port,
            },
        )
        db.add(alert)
        await db.flush()
        
        # Send email notification
        try:
            org_result = await db.execute(select(Organization).where(Organization.id == domain.organization_id))
            org = org_result.scalar_one_or_none()
            if org:
                await send_alert_email(org, alert)
        except Exception as e:
            logger.error(f"Failed to send expiry alert email: {e}")
        
        return alert
    
    return None


async def run_monitoring_cycle() -> None:
    """Run one monitoring cycle - check all domains due for a check."""
    logger.info("Starting monitoring cycle")
    
    async with AsyncSessionLocal() as db:
        try:
            # Get all domains that are monitored and due for a check
            now = datetime.utcnow()
            
            # Find domains where last_checked_at is None or last_checked_at + interval < now
            # We need to fetch all monitored domains first, then filter in Python
            # since the interval is stored per-domain
            result = await db.execute(
                select(Domain).where(Domain.is_monitored == True)
            )
            domains = result.scalars().all()
            
            # Filter domains that are due for check
            due_domains = []
            for domain in domains:
                if domain.last_checked_at is None:
                    due_domains.append(domain)
                else:
                    next_check = domain.last_checked_at + timedelta(minutes=domain.monitoring_interval_minutes)
                    if next_check <= now:
                        due_domains.append(domain)
            
            logger.info(f"Found {len(due_domains)} domains due for check")
            
            for domain in due_domains:
                try:
                    check = await check_domain(domain, db)
                    
                    # Check for fingerprint change
                    cert = check.result_json.get("certificate", {})
                    new_fingerprint = cert.get("sha256_fingerprint")
                    if new_fingerprint:
                        await check_fingerprint_change(domain, new_fingerprint, db)
                    
                    # Check for expiry
                    await check_expiry_alert(domain, check.result_json, db)
                    
                except Exception as e:
                    logger.error(f"Error checking domain {domain.hostname}: {e}")
                    # Create a check_failed alert
                    alert = Alert(
                        organization_id=domain.organization_id,
                        domain_id=domain.id,
                        alert_type="check_failed",
                        severity="warning",
                        title=f"SSL check failed for {domain.hostname}",
                        message=f"Failed to perform SSL check for {domain.hostname}:{domain.port}: {str(e)}",
                        metadata_json={
                            "error": str(e),
                            "hostname": domain.hostname,
                            "port": domain.port,
                        },
                    )
                    db.add(alert)
            
            await db.commit()
            logger.info("Monitoring cycle completed")
            
        except Exception as e:
            logger.error(f"Error in monitoring cycle: {e}")
            await db.rollback()


async def run_check_now(organization_id: str) -> List[SslCheck]:
    """Force an immediate check on all domains for an organization (operator tool)."""
    logger.info(f"Running immediate check for organization {organization_id}")
    
    async with AsyncSessionLocal() as db:
        try:
            result = await db.execute(
                select(Domain).where(
                    Domain.organization_id == organization_id,
                    Domain.is_monitored == True,
                )
            )
            domains = result.scalars().all()
            
            checks = []
            for domain in domains:
                try:
                    check = await check_domain(domain, db)
                    
                    # Check for fingerprint change
                    cert = check.result_json.get("certificate", {})
                    new_fingerprint = cert.get("sha256_fingerprint")
                    if new_fingerprint:
                        await check_fingerprint_change(domain, new_fingerprint, db)
                    
                    # Check for expiry
                    await check_expiry_alert(domain, check.result_json, db)
                    
                    checks.append(check)
                    
                except Exception as e:
                    logger.error(f"Error checking domain {domain.hostname}: {e}")
            
            await db.commit()
            return checks
            
        except Exception as e:
            logger.error(f"Error in immediate check: {e}")
            await db.rollback()
            return []
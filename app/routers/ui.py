"""
UI Router for CertWatch web interface.
"""
import logging
from datetime import datetime, timedelta
from typing import Optional
from fastapi import APIRouter, Request, Depends, HTTPException, Form, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from pathlib import Path

from app.database import SessionLocal
from app.models import Organization, Domain, ApiKey, Plan, Entitlement, SslCheck, Alert, AcademicApplication, User, ApiUsage
from app.security import verify_api_key_sync
from app.routers.v1 import get_api_key
from app.ssl_checker import check_ssl
from app.workers.tasks import run_ssl_check_task

router = APIRouter()

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_org_from_request(request: Request, db: Session) -> Optional[Organization]:
    """Extract organization from request (API key or session)."""
    # Try to get API key from header
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        api_key = auth_header[7:]
        # Verify API key
        verified_key = verify_api_key_sync(db, api_key)
        if verified_key:
            return verified_key.organization
    return None


def get_current_org(request: Request, db: Session = Depends(get_db)) -> Organization:
    """Get current organization for UI pages."""
    org = get_org_from_request(request, db)
    if not org:
        # For demo purposes, get the demo org
        org = db.query(Organization).filter(Organization.slug == "demo").first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return org


@router.get("/", response_class=HTMLResponse)
async def landing_page(request: Request):
    """Landing page."""
    return templates.TemplateResponse("index.html", {"request": request})


# ------------------------------------------------------------------
# Auth Pages (UI)
# ------------------------------------------------------------------
@router.get("/auth/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Login page."""
    return templates.TemplateResponse("login.html", {"request": request})


@router.get("/auth/register", response_class=HTMLResponse)
async def register_page(request: Request):
    """Register page."""
    return templates.TemplateResponse("register.html", {"request": request})


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, db: Session = Depends(get_db), org: Organization = Depends(get_current_org)):
    """Dashboard page with stats and domain list."""
    # Check superadmin status
    user_result = db.query(User).filter(User.organization_id == org.id).first()
    is_superadmin = user_result.is_superadmin if user_result else False
    # Get domains
    domains = db.query(Domain).filter(Domain.organization_id == org.id).all()
    
    # Get latest checks for each domain
    domain_data = []
    for domain in domains:
        latest_check = db.query(SslCheck).filter(
            SslCheck.domain_id == domain.id
        ).order_by(desc(SslCheck.checked_at)).first()
        
        cert_info = {}
        days_remaining = None
        ssl_grade = None
        
        if latest_check and latest_check.result_json:
            cert_info = latest_check.result_json.get("certificate", {})
            tls_info = latest_check.result_json.get("tls", {})
            findings = latest_check.result_json.get("findings", [])
            days_remaining = latest_check.result_json.get("days_remaining")
            ssl_grade = latest_check.result_json.get("ssl_grade")
        
        # Calculate days remaining from cert expiry
        if cert_info.get("valid_to") and days_remaining is None:
            try:
                exp_date = datetime.fromisoformat(cert_info["valid_to"].replace("Z", "+00:00"))
                days_remaining = (exp_date - datetime.utcnow()).days
            except:
                pass
        
        domain_data.append({
            "id": domain.id,
            "hostname": domain.hostname,
            "port": domain.port,
            "is_monitored": domain.is_monitored,
            "monitoring_interval_minutes": domain.monitoring_interval_minutes,
            "last_checked_at": domain.last_checked_at,
            "last_status": domain.last_status,
            "certificate_issuer": cert_info.get("issuer"),
            "certificate_expires": cert_info.get("valid_to"),
            "days_remaining": days_remaining,
            "ssl_grade": ssl_grade,
            "last_status": latest_check.status if latest_check else domain.last_status,
        })
    
    # Get stats
    total_domains = len(domains)
    expiring_soon = sum(1 for d in domain_data if d["days_remaining"] is not None and d["days_remaining"] <= 30)
    
    # Get usage stats
    current_period = datetime.utcnow().strftime("%Y-%m")
    usage = db.query(ApiUsage).filter(
        ApiUsage.organization_id == org.id,
        ApiUsage.period_key == current_period
    ).all()
    api_used = sum(u.counted_units for u in usage)
    
    # Get plan limits
    entitlement = db.query(Entitlement).filter(
        Entitlement.organization_id == org.id,
        Entitlement.status == "active"
    ).first()
    
    plan = entitlement.plan if entitlement else None
    api_limit = plan.monthly_requests if plan else 1000
    api_percent = min(100, (api_used / api_limit * 100)) if api_limit > 0 else 0
    api_remaining = max(0, api_limit - api_used)
    
    # Average SSL grade
    grades = [d["ssl_grade"] for d in domain_data if d["ssl_grade"]]
    grade_order = {"A+": 7, "A": 6, "B+": 5, "B": 4, "C+": 3, "C": 2, "D": 1, "F": 0}
    avg_grade = "N/A"
    if grades:
        avg_score = sum(grade_order.get(g, 0) for g in grades) / len(grades)
        for g, s in grade_order.items():
            if s <= avg_score + 0.5 and s >= avg_score - 0.5:
                avg_grade = g
                break
    
    stats = {
        "total_domains": total_domains,
        "expiring_soon": expiring_soon,
        "api_used": api_used,
        "api_limit": api_limit,
        "api_percent": api_percent,
        "api_remaining": api_remaining,
        "avg_grade": avg_grade,
        "graded_domains": len(grades),
    }
    
    plan_name = plan.name if plan else "Free"
    
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "domains": domain_data,
        "stats": stats,
        "plan": plan_name,
        "is_superadmin": is_superadmin,
    })


@router.post("/dashboard/add")
async def add_domain(
    request: Request,
    domain: str = Form(...),
    db: Session = Depends(get_db),
    org: Organization = Depends(get_current_org)
):
    """Add a new domain to monitor."""
    # Check domain limit
    entitlement = db.query(Entitlement).filter(
        Entitlement.organization_id == org.id,
        Entitlement.status == "active"
    ).first()
    
    plan = entitlement.plan if entitlement else None
    max_domains = plan.max_domains if plan else 5
    
    current_count = db.query(Domain).filter(Domain.organization_id == org.id).count()
    if current_count >= max_domains:
        # Redirect back with error (simplified)
        return RedirectResponse(url="/dashboard?error=domain_limit", status_code=303)
    
    # Create domain
    new_domain = Domain(
        organization_id=org.id,
        hostname=domain,
        port=443,
        is_monitored=True,
        monitoring_interval_minutes=plan.monitoring_interval_minutes if plan else 1440,
    )
    db.add(new_domain)
    db.commit()
    db.refresh(new_domain)
    
    # Trigger immediate SSL check via Celery background task
    run_ssl_check_task.delay(str(new_domain.id))
    
    # Perform immediate SSL check
    try:
        result = check_ssl(new_domain.hostname, new_domain.port)
        
        # Create check record
        check = SslCheck(
            organization_id=org.id,
            domain_id=new_domain.id,
            hostname=result.get("domain", new_domain.hostname),
            port=new_domain.port,
            status=result.get("status", "unknown"),
            result_json=result,
            duration_ms=result.get("duration_ms"),
            request_id=result.get("request_id"),
        )
        db.add(check)
        
        # Update domain last checked info
        new_domain.last_checked_at = datetime.utcnow()
        new_domain.last_status = result.get("status", "unknown")
        
        # Extract fingerprint for change detection
        cert = result.get("certificate", {})
        fingerprint = cert.get("sha256_fingerprint")
        if fingerprint:
            new_domain.last_fingerprint = fingerprint
        
        db.commit()
        logger.info(f"Initial SSL check completed for {new_domain.hostname}: {result.get('status')}")
    except Exception as e:
        logger.error(f"Error performing initial SSL check for {new_domain.hostname}: {e}")
        # Don't fail the request if SSL check fails
    
    return RedirectResponse(url="/dashboard", status_code=303)


@router.get("/keys", response_class=HTMLResponse)
async def keys_page(request: Request, db: Session = Depends(get_db), org: Organization = Depends(get_current_org)):
    """API Keys management page."""
    keys = db.query(ApiKey).filter(
        ApiKey.organization_id == org.id
    ).order_by(desc(ApiKey.created_at)).all()
    
    key_data = []
    for key in keys:
        key_data.append({
            "id": key.id,
            "label": key.label,
            "key_prefix": key.key_prefix,
            "scopes": key.scopes or [],
            "created_at": key.created_at,
            "last_used_at": key.last_used_at,
            "revoked_at": key.revoked_at,
        })
    
    plan = org.entitlements[0].plan.name if org.entitlements else "Free"
    
    return templates.TemplateResponse("keys.html", {
        "request": request,
        "keys": key_data,
        "plan": plan,
    })


@router.post("/api/keys")
async def create_api_key(
    request: Request,
    db: Session = Depends(get_db),
    org: Organization = Depends(get_current_org)
):
    """Create a new API key (JSON API for UI)."""
    from app.security import generate_api_key
    
    body = await request.json()
    label = body.get("label", "New Key")
    scopes = body.get("scopes", ["ssl:check", "usage:read"])
    
    full_key, prefix, key_hash = generate_api_key("cw_live_")
    
    new_key = ApiKey(
        organization_id=org.id,
        label=label,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=scopes,
    )
    db.add(new_key)
    db.commit()
    db.refresh(new_key)
    
    return {
        "key": full_key,
        "key_id": new_key.id,
        "label": new_key.label,
        "scopes": new_key.scopes,
    }


@router.delete("/api/keys/{key_id}")
async def revoke_api_key(
    key_id: str,
    request: Request,
    db: Session = Depends(get_db),
    org: Organization = Depends(get_current_org)
):
    """Revoke an API key."""
    key = db.query(ApiKey).filter(
        ApiKey.id == key_id,
        ApiKey.organization_id == org.id
    ).first()
    
    if not key:
        raise HTTPException(status_code=404, detail="Key not found")
    
    key.revoked_at = datetime.utcnow()
    db.commit()
    
    return {"success": True}


@router.get("/documentation", response_class=HTMLResponse)
async def docs_page(request: Request):
    """Custom API docs page."""
    return templates.TemplateResponse("documentation.html", {"request": request})


# ------------------------------------------------------------------
# Settings Page
# ------------------------------------------------------------------
@router.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request,
    db: Session = Depends(get_db),
    org: Organization = Depends(get_current_org),
):
    """Settings page with CertWatch key and academic application."""
    # Check superadmin status
    user_result = db.query(User).filter(User.organization_id == org.id).first()
    is_superadmin = user_result.is_superadmin if user_result else False
    keys = db.query(ApiKey).filter(
        ApiKey.organization_id == org.id
    ).order_by(desc(ApiKey.created_at)).all()
    
    key_data = []
    for key in keys:
        key_data.append({
            "id": key.id,
            "label": key.label,
            "key_prefix": key.key_prefix,
            "scopes": key.scopes or [],
            "created_at": key.created_at,
            "last_used_at": key.last_used_at,
            "revoked_at": key.revoked_at,
        })
    
    plan = org.entitlements[0].plan if org.entitlements else None
    plan_name = plan.name if plan else "Free"
    plan_code = plan.code if plan else "free"
    
    # Get academic applications for this org's users
    academic_apps = db.query(AcademicApplication).filter(
        AcademicApplication.organization_id == org.id
    ).order_by(desc(AcademicApplication.created_at)).all()
    
    app_data = []
    for app in academic_apps:
        app_data.append({
            "id": app.id,
            "institution_name": app.institution_name,
            "institution_domain": app.institution_domain,
            "institution_email": app.institution_email,
            "academic_role": app.academic_role,
            "status": app.status,
            "review_notes": app.review_notes,
            "created_at": app.created_at,
            "reviewed_at": app.reviewed_at,
        })
    
    return templates.TemplateResponse("settings.html", {
        "request": request,
        "org": org,
        "keys": key_data,
        "plan": plan_name,
        "plan_code": plan_code,
        "academic_apps": app_data,
        "is_superadmin": is_superadmin,
    })


# ------------------------------------------------------------------
# History Page
# ------------------------------------------------------------------
@router.get("/history", response_class=HTMLResponse)
async def history_page(
    request: Request,
    db: Session = Depends(get_db),
    org: Organization = Depends(get_current_org),
):
    """History page showing past SSL checks."""
    # Get retention limit from plan
    plan = org.entitlements[0].plan if org.entitlements else None
    retention_days = 30  # default
    if plan:
        # Check limits_json for retention_days override
        ent = org.entitlements[0] if org.entitlements else None
        if ent and ent.limits_json and "retention_days" in ent.limits_json:
            retention_days = ent.limits_json["retention_days"]
    
    from datetime import datetime, timedelta
    cutoff = datetime.utcnow() - timedelta(days=retention_days)
    
    checks = db.query(SslCheck).filter(
        SslCheck.organization_id == org.id,
        SslCheck.checked_at >= cutoff,
    ).order_by(desc(SslCheck.checked_at)).all()
    
    check_data = []
    for check in checks:
        cert_info = check.result_json.get("certificate", {}) if check.result_json else {}
        check_data.append({
            "id": check.id,
            "hostname": check.hostname,
            "port": check.port,
            "status": check.status,
            "checked_at": check.checked_at,
            "duration_ms": check.duration_ms,
            "issuer": cert_info.get("issuer", "Unknown"),
            "fingerprint": cert_info.get("sha256_fingerprint", "Unknown"),
            "days_remaining": cert_info.get("days_remaining"),
            "ssl_grade": cert_info.get("ssl_grade"),
        })
    
    return templates.TemplateResponse("history.html", {
        "request": request,
        "org": org,
        "checks": check_data,
        "retention_days": retention_days,
        "plan": plan.name if plan else "Free",
    })


# ------------------------------------------------------------------
# About Page
# ------------------------------------------------------------------
@router.get("/about", response_class=HTMLResponse)
async def about_page(
    request: Request,
):
    """About page with developer profile."""
    return templates.TemplateResponse("about.html", {"request": request})


# ------------------------------------------------------------------
# Admin Page (Super Admin only)
# ------------------------------------------------------------------
@router.get("/admin", response_class=HTMLResponse)
async def admin_page(
    request: Request,
    db: Session = Depends(get_db),
    org: Organization = Depends(get_current_org),
):
    """Admin overview page (super admin only)."""
    # Check superadmin status
    user_result = db.query(User).filter(User.organization_id == org.id).first()
    is_superadmin = user_result.is_superadmin if user_result else False

    if not is_superadmin:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)

    return templates.TemplateResponse("admin.html", {
        "request": request,
        "is_superadmin": is_superadmin,
    })
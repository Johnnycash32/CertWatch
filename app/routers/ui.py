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
from sqlalchemy import func, desc, select
from pathlib import Path

from app.database import SessionLocal
from app.models import Organization, Domain, ApiKey, Plan, Entitlement, SslCheck, Alert, AcademicApplication, User, ApiUsage
from app.security import verify_api_key_sync
from app.routers.v1 import get_api_key
from app.ssl_checker import check_ssl
from app.workers.tasks import run_ssl_check_task
from app.services.auth import (
    authenticate_user_sync,
    register_user_sync,
    create_session_token,
    verify_session_token,
    delete_session_token,
    get_user_by_id,
    hash_password,
)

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


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Get current authenticated user from session cookie."""
    session_token = request.cookies.get("session_token")
    if not session_token:
        return None

    user_id = verify_session_token(session_token)
    if not user_id:
        return None

    from sqlalchemy import select as sync_select
    result = db.execute(sync_select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        return None

    return user


@router.get("/", response_class=HTMLResponse)
async def landing_page(request: Request):
    """Landing page."""
    return templates.TemplateResponse("index.html", {
        "request": request,
        "user": None,
        "is_superadmin": False,
    })


# ------------------------------------------------------------------
# Auth Pages (UI)
# ------------------------------------------------------------------
@router.get("/auth/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Login page."""
    return templates.TemplateResponse("login.html", {
        "request": request,
        "user": None,
        "is_superadmin": False,
    })


@router.get("/auth/register", response_class=HTMLResponse)
async def register_page(request: Request):
    """Register page."""
    return templates.TemplateResponse("register.html", {
        "request": request,
        "user": None,
        "is_superadmin": False,
    })


@router.get("/auth/forgot-password", response_class=HTMLResponse)
async def forgot_password_page(request: Request):
    """Forgot password page."""
    return templates.TemplateResponse("forgot_password.html", {
        "request": request,
        "user": None,
        "is_superadmin": False,
    })


@router.get("/auth/reset-password", response_class=HTMLResponse)
async def reset_password_page(request: Request):
    """Reset password page."""
    token = request.query_params.get("token", "")
    return templates.TemplateResponse("reset_password.html", {
        "request": request,
        "token": token,
        "user": None,
        "is_superadmin": False,
    })


# ------------------------------------------------------------------
# Cookie-based Auth (UI form handlers)
# ------------------------------------------------------------------
@router.post("/login", response_class=HTMLResponse)
async def login_post(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    """Handle login form submission, set HttpOnly session cookie."""
    user = authenticate_user_sync(db, email, password)
    if not user:
        return templates.TemplateResponse("login.html", {
            "request": request,
            "error": "Invalid email or password",
        })

    token = create_session_token(user.id)
    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=7 * 24 * 60 * 60,
        path="/",
    )
    return response


@router.post("/register", response_class=HTMLResponse)
async def register_post(
    request: Request,
    full_name: str = Form(None),
    email: str = Form(...),
    password: str = Form(...),
    organization_name: str = Form(...),
    db: Session = Depends(get_db),
):
    """Handle register form submission, create user + org, set HttpOnly session cookie."""
    try:
        user, org, _api_key, _token = register_user_sync(
            db,
            email=email,
            password=password,
            full_name=full_name,
            organization_name=organization_name,
        )
    except ValueError as e:
        return templates.TemplateResponse("register.html", {
            "request": request,
            "error": str(e),
        })

    session_token = create_session_token(user.id)
    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=7 * 24 * 60 * 60,
        path="/",
    )
    return response


@router.get("/logout")
async def logout(request: Request):
    """Clear session cookie and redirect to landing page."""
    session_token = request.cookies.get("session_token")
    if session_token:
        delete_session_token(session_token)
    response = RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
    response.delete_cookie(key="session_token", path="/")
    return response


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    """Dashboard page with stats and domain list."""
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    org = user.organization
    is_superadmin = user.is_superadmin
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
        "user": user,
        "is_superadmin": user.is_superadmin,
    })


@router.post("/dashboard/add")
async def add_domain(
    request: Request,
    domain: str = Form(...),
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    """Add a new domain to monitor."""
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    org = user.organization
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
async def keys_page(request: Request, db: Session = Depends(get_db), user: Optional[User] = Depends(get_current_user)):
    """API Keys management page."""
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    org = user.organization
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
        "user": user,
        "is_superadmin": user.is_superadmin,
    })


@router.post("/api/keys")
async def create_api_key(
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    """Create a new API key (JSON API for UI)."""
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")

    org = user.organization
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
    user: Optional[User] = Depends(get_current_user),
):
    """Revoke an API key."""
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")

    org = user.organization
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
async def docs_page(request: Request, user: Optional[User] = Depends(get_current_user)):
    """Custom API docs page."""
    return templates.TemplateResponse("documentation.html", {
        "request": request,
        "user": user,
        "is_superadmin": user.is_superadmin if user else False,
    })


# ------------------------------------------------------------------
# Settings Page
# ------------------------------------------------------------------
@router.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    """Settings page with CertWatch key and academic application."""
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    org = user.organization
    is_superadmin = user.is_superadmin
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
        "user": user,
        "is_superadmin": user.is_superadmin,
    })


# ------------------------------------------------------------------
# History Page
# ------------------------------------------------------------------
@router.get("/history", response_class=HTMLResponse)
async def history_page(
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    """History page showing past SSL checks."""
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    org = user.organization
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
        "user": user,
        "is_superadmin": user.is_superadmin,
    })


# ------------------------------------------------------------------
# About Page
# ------------------------------------------------------------------
@router.get("/about", response_class=HTMLResponse)
async def about_page(
    request: Request,
    user: Optional[User] = Depends(get_current_user),
):
    """About page with developer profile."""
    return templates.TemplateResponse("about.html", {
        "request": request,
        "user": user,
        "is_superadmin": user.is_superadmin if user else False,
    })


# ------------------------------------------------------------------
# Admin Page (Super Admin only)
# ------------------------------------------------------------------
@router.get("/admin", response_class=HTMLResponse)
async def admin_page(
    request: Request,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user),
):
    """Admin overview page (super admin only)."""
    if not user:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    if not user.is_superadmin:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)

    return templates.TemplateResponse("admin.html", {
        "request": request,
        "is_superadmin": user.is_superadmin,
        "user": user,
    })
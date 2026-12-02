from app.services.email import send_email, send_alert_email, generate_monthly_report_html, send_monthly_report_email
from app.services.entitlement import create_entitlement, suspend_entitlement, get_entitlement_limits
from app.services.monitoring import run_monitoring_cycle, run_check_now, check_domain
from app.services.auth import register_user, authenticate_user, create_access_token, hash_password, verify_password
from app.services.academic import (
    create_academic_application,
    get_academic_application,
    list_academic_applications,
    review_academic_application,
    get_user_academic_application,
)

__all__ = [
    "send_email",
    "send_alert_email",
    "generate_monthly_report_html",
    "send_monthly_report_email",
    "create_entitlement",
    "suspend_entitlement",
    "get_entitlement_limits",
    "run_monitoring_cycle",
    "run_check_now",
    "check_domain",
    "register_user",
    "authenticate_user",
    "create_access_token",
    "hash_password",
    "verify_password",
    "create_academic_application",
    "get_academic_application",
    "list_academic_applications",
    "review_academic_application",
    "get_user_academic_application",
]
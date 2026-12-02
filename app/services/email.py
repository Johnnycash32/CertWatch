"""
Email service for sending alerts and reports.
"""
import asyncio
import logging
from typing import Optional, List
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import aiosmtplib

from app.models import Organization, Alert, Domain, SslCheck
from app.config import settings

logger = logging.getLogger(__name__)


async def send_email(
    to_email: str,
    subject: str,
    html_content: str,
    text_content: Optional[str] = None,
) -> bool:
    """Send an email via SMTP."""
    smtp_host = getattr(settings, "SMTP_HOST", None)
    smtp_port = getattr(settings, "SMTP_PORT", 587)
    smtp_user = getattr(settings, "SMTP_USER", None)
    smtp_password = getattr(settings, "SMTP_PASSWORD", None)
    smtp_from = getattr(settings, "SMTP_FROM", "noreply@certwatch.local")
    smtp_use_tls = getattr(settings, "SMTP_USE_TLS", True)

    if not all([smtp_host, smtp_user, smtp_password]):
        logger.warning("SMTP not configured, skipping email send")
        return False

    message = MIMEMultipart("alternative")
    message["Subject"] = subject
    message["From"] = smtp_from
    message["To"] = to_email

    if text_content:
        message.attach(MIMEText(text_content, "plain"))
    message.attach(MIMEText(html_content, "html"))

    try:
        await aiosmtplib.send(
            message,
            hostname=smtp_host,
            port=smtp_port,
            username=smtp_user,
            password=smtp_password,
            use_tls=smtp_use_tls,
        )
        logger.info(f"Email sent to {to_email}: {subject}")
        return True
    except Exception as e:
        logger.error(f"Failed to send email to {to_email}: {e}")
        return False


async def send_alert_email(organization: Organization, alert: Alert) -> bool:
    """Send an alert email to the organization owner."""
    # Get the owner's email
    from app.models import User
    from sqlalchemy.ext.asyncio import AsyncSession
    from app.database import AsyncSessionLocal
    from sqlalchemy import select

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(User).where(
                User.organization_id == organization.id,
                User.role == "owner",
                User.is_active == True,
            )
        )
        owner = result.scalar_one_or_none()
        
        if not owner:
            logger.warning(f"No owner found for organization {organization.id}")
            return False

        subject = f"[CertWatch Alert] {alert.title}"
        
        html_content = f"""
        <html>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
            <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
                <h2 style="color: {'#dc3545' if alert.severity == 'critical' else '#ffc107' if alert.severity == 'warning' else '#17a2b8'};">
                    {alert.title}
                </h2>
                <p>{alert.message}</p>
                
                <div style="background-color: #f8f9fa; padding: 15px; border-radius: 5px; margin: 20px 0;">
                    <strong>Organization:</strong> {organization.name}<br>
                    <strong>Alert Type:</strong> {alert.alert_type}<br>
                    <strong>Severity:</strong> {alert.severity.upper()}<br>
                    <strong>Time:</strong> {alert.created_at.strftime('%Y-%m-%d %H:%M:%S UTC') if alert.created_at else 'Unknown'}
                </div>
                
                {f'<p><strong>Details:</strong></p><pre style="background: #f8f9fa; padding: 10px; border-radius: 5px;">{alert.metadata_json}</pre>' if alert.metadata_json else ''}
                
                <hr style="margin: 30px 0;">
                <p style="color: #6c757d; font-size: 12px;">
                    This is an automated message from CertWatch. 
                    <a href="{getattr(settings, 'APP_URL', 'https://certwatch.local')}">View in dashboard</a>
                </p>
            </div>
        </body>
        </html>
        """
        
        text_content = f"""
        CertWatch Alert: {alert.title}
        
        {alert.message}
        
        Organization: {organization.name}
        Alert Type: {alert.alert_type}
        Severity: {alert.severity.upper()}
        Time: {alert.created_at.strftime('%Y-%m-%d %H:%M:%S UTC') if alert.created_at else 'Unknown'}
        
        {str(alert.metadata_json) if alert.metadata_json else ''}
        
        ---
        This is an automated message from CertWatch.
        """
        
        return await send_email(owner.email, subject, html_content, text_content)


async def send_monthly_report_email(organization: Organization, report_html: str) -> bool:
    """Send the monthly report email to the organization owner."""
    from app.models import User
    from sqlalchemy.ext.asyncio import AsyncSession
    from app.database import AsyncSessionLocal
    from sqlalchemy import select

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(User).where(
                User.organization_id == organization.id,
                User.role == "owner",
                User.is_active == True,
            )
        )
        owner = result.scalar_one_or_none()
        
        if not owner:
            logger.warning(f"No owner found for organization {organization.id}")
            return False

        subject = f"[CertWatch] Monthly SSL Report for {organization.name}"
        
        html_content = f"""
        <html>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
            <div style="max-width: 800px; margin: 0 auto; padding: 20px;">
                <h1 style="color: #2c3e50;">Monthly SSL Certificate Report</h1>
                <p>Hello,</p>
                <p>Here is your monthly SSL certificate monitoring report for <strong>{organization.name}</strong>.</p>
                {report_html}
                <hr style="margin: 30px 0;">
                <p style="color: #6c757d; font-size: 12px;">
                    This is an automated message from CertWatch. 
                    <a href="{getattr(settings, 'APP_URL', 'https://certwatch.local')}">View in dashboard</a>
                </p>
            </div>
        </body>
        </html>
        """
        
        text_content = f"""
        Monthly SSL Certificate Report for {organization.name}
        
        This report contains the status of all monitored domains.
        
        ---
        This is an automated message from CertWatch.
        """
        
        return await send_email(owner.email, subject, html_content, text_content)


def generate_monthly_report_html(
    domains: List[Domain],
    checks: List[SslCheck],
    alerts: List[Alert],
    period_start: str,
    period_end: str,
) -> str:
    """Generate HTML for the monthly report."""
    # Summary stats
    total_domains = len(domains)
    monitored_domains = len([d for d in domains if d.is_monitored])
    total_checks = len(checks)
    
    # Status breakdown
    status_counts = {}
    for check in checks:
        status = check.status
        status_counts[status] = status_counts.get(status, 0) + 1
    
    # Alert counts
    alert_counts = {}
    for alert in alerts:
        alert_type = alert.alert_type
        alert_counts[alert_type] = alert_counts.get(alert_type, 0) + 1
    
    html = f"""
    <div style="background-color: #f8f9fa; padding: 20px; border-radius: 5px; margin: 20px 0;">
        <h3>Summary ({period_start} to {period_end})</h3>
        <ul style="list-style: none; padding: 0;">
            <li><strong>Total Domains:</strong> {total_domains}</li>
            <li><strong>Monitored Domains:</strong> {monitored_domains}</li>
            <li><strong>Total Checks Performed:</strong> {total_checks}</li>
            <li><strong>Alerts Generated:</strong> {len(alerts)}</li>
        </ul>
    </div>
    """
    
    if status_counts:
        html += """
        <div style="margin: 20px 0;">
            <h3>Certificate Status Breakdown</h3>
            <table style="width: 100%; border-collapse: collapse;">
                <thead>
                    <tr style="background-color: #2c3e50; color: white;">
                        <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Status</th>
                        <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Count</th>
                    </tr>
                </thead>
                <tbody>
        """
        for status, count in sorted(status_counts.items(), key=lambda x: x[1], reverse=True):
            color = "#28a745" if status == "valid" else "#dc3545" if status in ("expired", "not_yet_valid") else "#ffc107" if status == "hostname_mismatch" else "#6c757d"
            html += f"""
                    <tr>
                        <td style="padding: 10px; border: 1px solid #dee2e6;"><span style="color: {color}; font-weight: bold;">{status}</span></td>
                        <td style="padding: 10px; border: 1px solid #dee2e6;">{count}</td>
                    </tr>
            """
        html += """
                </tbody>
            </table>
        </div>
        """
    
    if alert_counts:
        html += """
        <div style="margin: 20px 0;">
            <h3>Alerts by Type</h3>
            <table style="width: 100%; border-collapse: collapse;">
                <thead>
                    <tr style="background-color: #2c3e50; color: white;">
                        <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Alert Type</th>
                        <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Count</th>
                    </tr>
                </thead>
                <tbody>
        """
        for alert_type, count in sorted(alert_counts.items(), key=lambda x: x[1], reverse=True):
            html += f"""
                    <tr>
                        <td style="padding: 10px; border: 1px solid #dee2e6;">{alert_type}</td>
                        <td style="padding: 10px; border: 1px solid #dee2e6;">{count}</td>
                    </tr>
            """
        html += """
                </tbody>
            </table>
        </div>
        """
    
    # Domain details table
    html += """
    <div style="margin: 20px 0;">
        <h3>Domain Details</h3>
        <table style="width: 100%; border-collapse: collapse; font-size: 14px;">
            <thead>
                <tr style="background-color: #2c3e50; color: white;">
                    <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Domain</th>
                    <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Port</th>
                    <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Monitored</th>
                    <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Last Check</th>
                    <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Status</th>
                    <th style="padding: 10px; text-align: left; border: 1px solid #dee2e6;">Days Remaining</th>
                </tr>
            </thead>
            <tbody>
    """
    
    for domain in domains:
        # Get latest check for this domain
        domain_checks = [c for c in checks if c.domain_id == domain.id]
        latest_check = max(domain_checks, key=lambda c: c.checked_at) if domain_checks else None
        
        status = latest_check.status if latest_check else "Unknown"
        days_remaining = "N/A"
        last_check = latest_check.checked_at.strftime('%Y-%m-%d %H:%M UTC') if latest_check else "Never"
        
        if latest_check and latest_check.result_json:
            cert = latest_check.result_json.get("certificate", {})
            dr = cert.get("days_remaining")
            if dr is not None:
                days_remaining = str(dr)
        
        status_color = "#28a745" if status == "valid" else "#dc3545" if status in ("expired", "not_yet_valid") else "#ffc107" if status == "hostname_mismatch" else "#6c757d"
        
        html += f"""
                <tr>
                    <td style="padding: 10px; border: 1px solid #dee2e6;">{domain.hostname}</td>
                    <td style="padding: 10px; border: 1px solid #dee2e6;">{domain.port}</td>
                    <td style="padding: 10px; border: 1px solid #dee2e6;">{'Yes' if domain.is_monitored else 'No'}</td>
                    <td style="padding: 10px; border: 1px solid #dee2e6;">{last_check}</td>
                    <td style="padding: 10px; border: 1px solid #dee2e6;"><span style="color: {status_color}; font-weight: bold;">{status}</span></td>
                    <td style="padding: 10px; border: 1px solid #dee2e6;">{days_remaining}</td>
                </tr>
        """
    
    html += """
            </tbody>
        </table>
    </div>
    """
    
    return html
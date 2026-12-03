"""
Celery tasks for background processing.
"""
import logging
from celery import shared_task
from sqlalchemy import select
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, max_retries=3, default_retry_delay=60)
def send_email_task(self, to_email: str, subject: str, html_content: str):
    """Send email asynchronously."""
    try:
        # Import here to avoid circular imports
        import asyncio
        from app.services.email import send_email

        asyncio.run(send_email(to_email, subject, html_content))
        logger.info(f"Email sent to {to_email}")
    except Exception as exc:
        logger.error(f"Failed to send email to {to_email}: {exc}")
        raise self.retry(exc=exc)


@celery_app.task(bind=True, max_retries=3, default_retry_delay=60)
def run_ssl_check_task(self, domain_id: str):
    """Run SSL check for a domain asynchronously."""
    try:
        import asyncio
        from app.database import AsyncSessionLocal
        from app.models import Domain
        from app.services.monitoring import check_domain

        async def _run():
            async with AsyncSessionLocal() as db:
                result = await db.execute(
                    select(Domain).where(Domain.id == domain_id)
                )
                domain = result.scalar_one_or_none()
                if domain:
                    await check_domain(domain, db)
                    await db.commit()

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_run())
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()

        logger.info(f"SSL check completed for domain {domain_id}")
    except Exception as exc:
        logger.error(f"Failed to run SSL check for domain {domain_id}: {exc}")
        raise self.retry(exc=exc)


@celery_app.task
def cleanup_old_checks_task(days: int = 90):
    """Clean up old SSL check records."""
    try:
        import asyncio
        from datetime import datetime, timedelta
        from app.database import AsyncSessionLocal
        from app.models import SslCheck
        from sqlalchemy import delete

        async def _run():
            async with AsyncSessionLocal() as db:
                cutoff = datetime.utcnow() - timedelta(days=days)
                result = await db.execute(
                    delete(SslCheck).where(SslCheck.checked_at < cutoff)
                )
                await db.commit()
                logger.info(f"Cleaned up {result.rowcount} old SSL check records")

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_run())
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()
    except Exception as exc:
        logger.error(f"Failed to cleanup old checks: {exc}")
        raise
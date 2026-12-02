"""
Academic application service for handling academic plan requests.
"""
import logging
from datetime import datetime
from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models import AcademicApplication, User, Organization, Plan, Entitlement

logger = logging.getLogger(__name__)


async def create_academic_application(
    db: AsyncSession,
    user_id: str,
    organization_id: str,
    institution_name: str,
    institution_domain: str,
    institution_email: str,
    academic_role: str,
    verification_document_url: Optional[str] = None,
) -> AcademicApplication:
    """Create a new academic application."""
    # Check if user already has a pending application
    existing = await db.execute(
        select(AcademicApplication).where(
            AcademicApplication.user_id == user_id,
            AcademicApplication.status.in_(["pending", "more_info"]),
        )
    )
    if existing.scalar_one_or_none():
        raise ValueError("You already have a pending academic application")

    application = AcademicApplication(
        organization_id=organization_id,
        user_id=user_id,
        institution_name=institution_name,
        institution_domain=institution_domain,
        institution_email=institution_email,
        academic_role=academic_role,
        verification_document_url=verification_document_url,
        status="pending",
    )
    db.add(application)
    await db.commit()
    await db.refresh(application)
    logger.info(f"Created academic application {application.id} for user {user_id}")
    return application


async def get_academic_application(
    db: AsyncSession,
    application_id: str,
) -> Optional[AcademicApplication]:
    """Get an academic application by ID."""
    result = await db.execute(
        select(AcademicApplication).where(AcademicApplication.id == application_id)
    )
    return result.scalar_one_or_none()


async def list_academic_applications(
    db: AsyncSession,
    status: Optional[str] = None,
    user_id: Optional[str] = None,
) -> List[AcademicApplication]:
    """List academic applications with optional filters."""
    query = select(AcademicApplication)
    if status:
        query = query.where(AcademicApplication.status == status)
    if user_id:
        query = query.where(AcademicApplication.user_id == user_id)
    query = query.order_by(AcademicApplication.created_at.desc())
    result = await db.execute(query)
    return result.scalars().all()


async def review_academic_application(
    db: AsyncSession,
    application_id: str,
    reviewer_id: str,
    status: str,
    review_notes: Optional[str] = None,
) -> Optional[AcademicApplication]:
    """Review an academic application (approve/reject/request more info)."""
    application = await get_academic_application(db, application_id)
    if not application:
        return None

    application.status = status
    application.reviewed_by = reviewer_id
    application.reviewed_at = datetime.utcnow()
    application.review_notes = review_notes
    application.updated_at = datetime.utcnow()

    # If approved, grant academic entitlement
    if status == "approved":
        from app.services.entitlement import create_entitlement
        await create_entitlement(db, application.organization_id, "academic")
        logger.info(f"Granted academic plan to organization {application.organization_id}")

    await db.commit()
    await db.refresh(application)
    logger.info(f"Reviewed academic application {application_id}: {status}")
    return application


async def get_user_academic_application(
    db: AsyncSession,
    user_id: str,
) -> Optional[AcademicApplication]:
    """Get the latest academic application for a user."""
    result = await db.execute(
        select(AcademicApplication)
        .where(AcademicApplication.user_id == user_id)
        .order_by(AcademicApplication.created_at.desc())
        .limit(1)
    )
    return result.scalar_one_or_none()
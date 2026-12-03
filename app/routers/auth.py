"""
Auth and academic application endpoints.
"""
import logging
import secrets
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.schemas import (
    UserRegister, UserLogin, UserResponse, TokenResponse,
    AcademicApplicationCreate, AcademicApplicationResponse, AcademicApplicationReview,
)
from app.services.auth import register_user, authenticate_user, update_last_login, create_access_token, hash_password
from app.services.academic import (
    create_academic_application, get_academic_application, list_academic_applications,
    review_academic_application, get_user_academic_application,
)
from app.security import verify_api_key
from app.routers.v1 import get_api_key
from app.models import ApiKey, User

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])


# Public endpoints (no auth required)
@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: UserRegister,
    db: AsyncSession = Depends(get_db),
):
    """Register a new user with organization."""
    try:
        user, org, api_key, access_token = await register_user(
            db,
            email=payload.email,
            password=payload.password,
            full_name=payload.full_name,
            organization_name=payload.organization_name,
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "REGISTRATION_FAILED", "message": str(e)},
        )

    return {
        "access_token": api_key,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "is_active": user.is_active,
            "created_at": user.created_at,
            "last_login_at": user.last_login_at,
        },
    }


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: UserLogin,
    db: AsyncSession = Depends(get_db),
):
    """Login with email and password."""
    user = await authenticate_user(db, payload.email, payload.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_CREDENTIALS", "message": "Invalid email or password"},
        )

    await update_last_login(db, user)

    # Get the user's API key
    result = await db.execute(
        select(ApiKey).where(
            ApiKey.organization_id == user.organization_id,
            ApiKey.revoked_at.is_(None),
        ).limit(1)
    )
    api_key = result.scalar_one_or_none()
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NO_API_KEY", "message": "No API key found for organization"},
        )

    return {
        "access_token": api_key.key_prefix + "..." + api_key.key_hash[:8],  # Can't return full key, use a placeholder
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "is_active": user.is_active,
            "created_at": user.created_at,
            "last_login_at": user.last_login_at,
        },
    }


# Forgot / Reset Password
@router.post("/forgot-password")
async def forgot_password(
    payload: dict,
    db: AsyncSession = Depends(get_db),
):
    """Request a password reset. Mocks email by printing reset URL."""
    email = payload.get("email")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "MISSING_EMAIL", "message": "Email is required"},
        )

    result = await db.execute(select(User).where(User.email == email, User.is_active == True))
    user = result.scalar_one_or_none()
    if not user:
        # Don't reveal whether email exists
        return {"message": "If an account exists, a reset link will be sent"}

    # Generate secure reset token
    token = secrets.token_urlsafe(32)
    user.reset_token = token
    user.reset_token_expires = datetime.utcnow() + timedelta(hours=1)
    await db.commit()

    # Mock email: print reset URL to terminal
    reset_url = f"http://localhost:8001/auth/reset-password?token={token}"
    print(f"\n{'='*60}")
    print(f"PASSWORD RESET LINK for {email}:")
    print(f"{reset_url}")
    print(f"{'='*60}\n")

    return {"message": "If an account exists, a reset link will be sent"}


@router.post("/reset-password")
async def reset_password(
    payload: dict,
    db: AsyncSession = Depends(get_db),
):
    """Verify token and update password."""
    token = payload.get("token")
    new_password = payload.get("password")

    if not token or not new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "MISSING_FIELDS", "message": "Token and password are required"},
        )

    result = await db.execute(
        select(User).where(
            User.reset_token == token,
            User.reset_token_expires > datetime.utcnow(),
        )
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_TOKEN", "message": "Invalid or expired reset token"},
        )

    user.hashed_password = hash_password(new_password)
    user.reset_token = None
    user.reset_token_expires = None
    await db.commit()

    return {"message": "Password reset successfully"}


# Protected endpoints (require API key)
async def get_current_user(
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Get current user from API key (simplified - in production use proper token)."""
    # For now, return the first user in the organization
    result = await db.execute(
        select(User).where(User.organization_id == api_key.organization_id).limit(1)
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "USER_NOT_FOUND", "message": "User not found"},
        )
    return user


@router.get("/me", response_model=UserResponse)
async def get_me(user: User = Depends(get_current_user)):
    """Get current user profile."""
    return user


@router.post("/academic/apply", response_model=AcademicApplicationResponse, status_code=status.HTTP_201_CREATED)
async def apply_academic(
    payload: AcademicApplicationCreate,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Apply for academic plan."""
    try:
        application = await create_academic_application(
            db,
            user_id=user.id,
            organization_id=user.organization_id,
            institution_name=payload.institution_name,
            institution_domain=payload.institution_domain,
            institution_email=payload.institution_email,
            academic_role=payload.academic_role,
            verification_document_url=str(payload.verification_document_url) if payload.verification_document_url else None,
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "APPLICATION_FAILED", "message": str(e)},
        )

    return application


@router.get("/academic/applications", response_model=list[AcademicApplicationResponse])
async def list_my_academic_applications(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List current user's academic applications."""
    applications = await list_academic_applications(db, user_id=user.id)
    return applications


@router.get("/academic/applications/{application_id}", response_model=AcademicApplicationResponse)
async def get_my_academic_application(
    application_id: str,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get a specific academic application."""
    application = await get_academic_application(db, application_id)
    if not application or application.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Application not found"},
        )
    return application


# Admin/operator endpoints for reviewing applications
@router.get("/admin/academic/applications", response_model=list[AcademicApplicationResponse])
async def admin_list_academic_applications(
    status: str = None,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    """List all academic applications (admin only)."""
    if "admin" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "admin scope required"},
        )
    applications = await list_academic_applications(db, status=status)
    return applications


@router.post("/admin/academic/applications/{application_id}/review", response_model=AcademicApplicationResponse)
async def admin_review_academic_application(
    application_id: str,
    payload: AcademicApplicationReview,
    api_key: ApiKey = Depends(get_api_key),
    db: AsyncSession = Depends(get_db),
):
    """Review an academic application (admin only)."""
    if "admin" not in (api_key.scopes or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INSUFFICIENT_SCOPE", "message": "admin scope required"},
        )

    # Get a user to use as reviewer (first admin user)
    result = await db.execute(
        select(User).where(User.organization_id == api_key.organization_id).limit(1)
    )
    reviewer = result.scalar_one_or_none()
    if not reviewer:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "REVIEWER_NOT_FOUND", "message": "No reviewer available"},
        )

    application = await review_academic_application(
        db,
        application_id=application_id,
        reviewer_id=reviewer.id,
        status=payload.status,
        review_notes=payload.review_notes,
    )
    if not application:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOT_FOUND", "message": "Application not found"},
        )
    return application
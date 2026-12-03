from pydantic import BaseModel, Field, EmailStr, HttpUrl
from typing import Optional, List, Any, Dict
from datetime import datetime
from uuid import UUID


class SslCheckRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253)
    port: Optional[int] = Field(443, ge=1, le=65535)
    include_tls_assessment: Optional[bool] = False


class SslCheckResponse(BaseModel):
    id: Optional[str] = None
    domain: str
    port: int
    checked_at: Optional[str] = None
    status: str
    certificate: Optional[Dict[str, Any]] = None
    tls: Optional[Dict[str, Any]] = None
    findings: Optional[List[Dict[str, Any]]] = None
    request_id: Optional[str] = None
    error: Optional[str] = None
    duration_ms: Optional[int] = None
    resolved_ips: Optional[List[str]] = None


class UsageResponse(BaseModel):
    period: str
    used: int
    limit: int
    remaining: int
    rate_limit_per_minute: int
    plan: str


class ApiKeyCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=255)
    scopes: Optional[List[str]] = None


class ApiKeyCreated(BaseModel):
    id: str
    label: str
    key: str  # only returned on creation
    prefix: str
    scopes: List[str]
    created_at: datetime


# Domain schemas
class DomainCreate(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=253)
    port: Optional[int] = Field(443, ge=1, le=65535)
    monitoring_interval_minutes: Optional[int] = Field(1440, ge=5)


class DomainUpdate(BaseModel):
    is_monitored: Optional[bool] = None
    monitoring_interval_minutes: Optional[int] = Field(None, ge=5)


class DomainResponse(BaseModel):
    id: str
    hostname: str
    port: int
    is_monitored: bool
    monitoring_interval_minutes: int
    last_checked_at: Optional[datetime] = None
    last_status: Optional[str] = None
    created_at: datetime
    updated_at: datetime


# Alert schemas
class AlertResponse(BaseModel):
    id: str
    domain_id: Optional[str] = None
    alert_type: str
    severity: str
    title: str
    message: Optional[str] = None
    metadata_json: Optional[Dict[str, Any]] = None
    is_read: bool
    is_resolved: bool
    created_at: datetime
    resolved_at: Optional[datetime] = None


# Webhook schemas
class WebhookResponse(BaseModel):
    received: bool


# User registration schemas
class UserRegister(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    full_name: Optional[str] = Field(None, max_length=255)
    organization_name: str = Field(..., min_length=1, max_length=255)


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    id: str
    email: EmailStr
    full_name: Optional[str] = None
    role: str
    is_active: bool
    is_superadmin: bool = False
    created_at: datetime
    last_login_at: Optional[datetime] = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


# Academic application schemas
class AcademicApplicationCreate(BaseModel):
    institution_name: str = Field(..., min_length=1, max_length=255)
    institution_domain: str = Field(..., min_length=1, max_length=255)
    institution_email: EmailStr
    academic_role: str = Field(..., pattern="^(student|researcher|faculty|staff)$")
    verification_document_url: Optional[HttpUrl] = None


class AcademicApplicationResponse(BaseModel):
    id: str
    institution_name: str
    institution_domain: str
    institution_email: str
    academic_role: str
    verification_document_url: Optional[str] = None
    status: str
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    review_notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class AcademicApplicationReview(BaseModel):
    status: str = Field(..., pattern="^(approved|rejected|more_info)$")
    review_notes: Optional[str] = None

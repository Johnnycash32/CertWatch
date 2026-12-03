import uuid
from datetime import datetime
from sqlalchemy import (
    Column, String, Integer, Boolean, DateTime, ForeignKey, Text, JSON, Index, Enum as SQLEnum
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from app.database import Base


def generate_uuid():
    return str(uuid.uuid4())


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    name = Column(String(255), nullable=False)
    slug = Column(String(100), unique=True, nullable=False)
    status = Column(String(50), default="active")
    created_at = Column(DateTime, default=datetime.utcnow)

    api_keys = relationship("ApiKey", back_populates="organization")
    entitlements = relationship("Entitlement", back_populates="organization")
    usages = relationship("ApiUsage", back_populates="organization")
    checks = relationship("SslCheck", back_populates="organization")
    domains = relationship("Domain", back_populates="organization")
    alerts = relationship("Alert", back_populates="organization")
    payments = relationship("PaymentRecord", back_populates="organization")
    users = relationship("User", back_populates="organization")


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=True)
    role = Column(String(50), default="member")  # owner, admin, member
    is_active = Column(Boolean, default=True)
    is_superadmin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login_at = Column(DateTime, nullable=True)
    reset_token = Column(String(255), nullable=True)
    reset_token_expires = Column(DateTime, nullable=True)

    organization = relationship("Organization", back_populates="users")


class Plan(Base):
    __tablename__ = "plans"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    code = Column(String(50), unique=True, nullable=False)  # free, academic, starter, professional, business
    name = Column(String(100), nullable=False)
    monthly_requests = Column(Integer, nullable=False, default=1000)
    rate_limit_per_minute = Column(Integer, nullable=False, default=5)
    max_domains = Column(Integer, default=5)
    monitoring_interval_minutes = Column(Integer, default=1440)  # daily by default
    active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Entitlement(Base):
    __tablename__ = "entitlements"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    plan_id = Column(UUID(as_uuid=False), ForeignKey("plans.id"), nullable=False)
    status = Column(String(50), default="active")  # active, suspended, expired
    starts_at = Column(DateTime, default=datetime.utcnow)
    ends_at = Column(DateTime, nullable=True)
    paid_through = Column(DateTime, nullable=True)
    limits_json = Column(JSON, nullable=True)  # overrides
    created_at = Column(DateTime, default=datetime.utcnow)

    organization = relationship("Organization", back_populates="entitlements")
    plan = relationship("Plan")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    label = Column(String(255), nullable=False)
    key_prefix = Column(String(20), nullable=False)  # e.g. cw_live_abc1
    key_hash = Column(String(255), nullable=False)
    scopes = Column(JSON, nullable=False, default=list)  # ["ssl:check", "usage:read", ...]
    created_at = Column(DateTime, default=datetime.utcnow)
    last_used_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)

    organization = relationship("Organization", back_populates="api_keys")

    __table_args__ = (
        Index("ix_api_keys_prefix", "key_prefix"),
    )


class ApiUsage(Base):
    __tablename__ = "api_usage"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    api_key_id = Column(UUID(as_uuid=False), ForeignKey("api_keys.id"), nullable=True)
    endpoint = Column(String(255), nullable=False)
    request_id = Column(String(100), nullable=True)
    counted_units = Column(Integer, default=1)
    occurred_at = Column(DateTime, default=datetime.utcnow)
    period_key = Column(String(20), nullable=False)  # YYYY-MM

    organization = relationship("Organization", back_populates="usages")

    __table_args__ = (
        Index("ix_api_usage_org_period", "organization_id", "period_key"),
    )


class SslCheck(Base):
    __tablename__ = "ssl_checks"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    domain_id = Column(UUID(as_uuid=False), ForeignKey("domains.id"), nullable=True)
    hostname = Column(String(255), nullable=False)
    port = Column(Integer, default=443)
    status = Column(String(50), nullable=False)  # valid, expired, hostname_mismatch, etc.
    result_json = Column(JSON, nullable=False)
    checked_at = Column(DateTime, default=datetime.utcnow)
    duration_ms = Column(Integer, nullable=True)
    request_id = Column(String(100), nullable=True)

    organization = relationship("Organization", back_populates="checks")
    domain = relationship("Domain", back_populates="checks")


class Domain(Base):
    __tablename__ = "domains"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    hostname = Column(String(255), nullable=False)
    port = Column(Integer, default=443)
    is_monitored = Column(Boolean, default=True)
    monitoring_interval_minutes = Column(Integer, default=1440)
    last_checked_at = Column(DateTime, nullable=True)
    last_status = Column(String(50), nullable=True)
    last_fingerprint = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    organization = relationship("Organization", back_populates="domains")
    checks = relationship("SslCheck", back_populates="domain")
    alerts = relationship("Alert", back_populates="domain")

    __table_args__ = (
        Index("ix_domains_org_hostname", "organization_id", "hostname", unique=True),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    domain_id = Column(UUID(as_uuid=False), ForeignKey("domains.id"), nullable=True)
    alert_type = Column(String(50), nullable=False)  # cert_expiry, cert_changed, cert_expiring_soon, check_failed
    severity = Column(String(20), nullable=False)  # info, warning, critical
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=True)
    metadata_json = Column(JSON, nullable=True)
    is_read = Column(Boolean, default=False)
    is_resolved = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)

    organization = relationship("Organization", back_populates="alerts")
    domain = relationship("Domain", back_populates="alerts")

    __table_args__ = (
        Index("ix_alerts_org_created", "organization_id", "created_at"),
    )


class PaymentRecord(Base):
    __tablename__ = "payment_records"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    reference = Column(String(255), unique=True, nullable=False)
    amount = Column(Integer, nullable=False)  # in kobo/cents
    currency = Column(String(3), default="NGN")
    status = Column(String(50), nullable=False)  # pending, success, failed, refunded
    plan_code = Column(String(50), nullable=True)
    paystack_data_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    paid_at = Column(DateTime, nullable=True)

    organization = relationship("Organization", back_populates="payments")

    __table_args__ = (
        Index("ix_payments_org_created", "organization_id", "created_at"),
    )


class ProcessedWebhook(Base):
    __tablename__ = "processed_webhooks"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    event_id = Column(String(255), unique=True, nullable=False)
    event_type = Column(String(100), nullable=False)
    processed_at = Column(DateTime, default=datetime.utcnow)
    payload_json = Column(JSON, nullable=True)


class AcademicApplication(Base):
    __tablename__ = "academic_applications"

    id = Column(UUID(as_uuid=False), primary_key=True, default=generate_uuid)
    organization_id = Column(UUID(as_uuid=False), ForeignKey("organizations.id"), nullable=False)
    user_id = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=False)
    institution_name = Column(String(255), nullable=False)
    institution_domain = Column(String(255), nullable=False)  # .edu, .ac.uk, etc.
    institution_email = Column(String(255), nullable=False)
    academic_role = Column(String(100), nullable=False)  # student, researcher, faculty, staff
    verification_document_url = Column(String(500), nullable=True)
    status = Column(String(50), default="pending")  # pending, approved, rejected, more_info
    reviewed_by = Column(UUID(as_uuid=False), ForeignKey("users.id"), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    review_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    organization = relationship("Organization")
    user = relationship("User", foreign_keys=[user_id])
    reviewer = relationship("User", foreign_keys=[reviewed_by])

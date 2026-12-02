"""
Paystack webhook handler for billing integration.
"""
import hmac
import hashlib
import json
import logging
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Request, HTTPException, Header, status, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.models import Organization, Plan, Entitlement, PaymentRecord, ProcessedWebhook
from app.config import settings
from app.services.entitlement import create_entitlement, suspend_entitlement

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def verify_paystack_signature(payload: bytes, signature: str, secret: str) -> bool:
    """Verify Paystack webhook signature using HMAC-SHA512."""
    if not signature or not secret:
        return False
    
    expected_signature = hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha512
    ).hexdigest()
    
    return hmac.compare_digest(expected_signature, signature)


async def get_organization_by_customer_email(db: AsyncSession, email: str) -> Optional[Organization]:
    """Find organization by customer email (stored in user table)."""
    from app.models import User
    result = await db.execute(
        select(Organization)
        .join(User)
        .where(User.email == email, User.is_active == True)
    )
    return result.scalar_one_or_none()


async def get_organization_by_reference(db: AsyncSession, reference: str) -> Optional[Organization]:
    """Find organization by payment reference."""
    result = await db.execute(
        select(PaymentRecord).where(PaymentRecord.reference == reference)
    )
    payment = result.scalar_one_or_none()
    if payment:
        result = await db.execute(select(Organization).where(Organization.id == payment.organization_id))
        return result.scalar_one_or_none()
    return None


@router.post("/paystack")
async def paystack_webhook(
    request: Request,
    x_paystack_signature: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db),
):
    """
    Handle Paystack webhook events.
    
    CRITICAL SECURITY: Verify the x-paystack-signature header using HMAC-SHA512
    and the PAYSTACK_SECRET_KEY to prevent replay attacks and spoofing.
    """
    # Read raw body for signature verification
    body = await request.body()
    
    # Verify signature
    paystack_secret = getattr(settings, "PAYSTACK_SECRET_KEY", None)
    if not paystack_secret:
        logger.error("PAYSTACK_SECRET_KEY not configured")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Webhook verification not configured"
        )
    
    if not verify_paystack_signature(body, x_paystack_signature, paystack_secret):
        logger.warning("Invalid Paystack signature")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid signature"
        )
    
    # Parse JSON
    try:
        event = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError:
        logger.warning("Invalid JSON in webhook payload")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON"
        )
    
    event_type = event.get("event")
    event_data = event.get("data", {})
    event_id = event.get("id")
    
    logger.info(f"Received Paystack webhook: {event_type} (id: {event_id})")
    
    # Check for duplicate webhook (replay protection)
    existing = await db.execute(
        select(ProcessedWebhook).where(ProcessedWebhook.event_id == event_id)
    )
    if existing.scalar_one_or_none():
        logger.info(f"Duplicate webhook ignored: {event_id}")
        return {"received": True, "duplicate": True}
    
    # Record processed webhook
    processed_webhook = ProcessedWebhook(
        event_id=event_id,
        event_type=event_type,
        payload_json=event_data,
    )
    db.add(processed_webhook)
    
    # Handle charge.success event
    if event_type == "charge.success":
        await handle_charge_success(event_data, db)
    
    # Handle other events as needed
    elif event_type == "subscription.create":
        await handle_subscription_create(event_data, db)
    elif event_type == "subscription.disable":
        await handle_subscription_disable(event_data, db)
    elif event_type == "subscription.not_renew":
        await handle_subscription_not_renew(event_data, db)
    elif event_type == "invoice.payment_failed":
        await handle_payment_failed(event_data, db)
    
    await db.commit()
    return {"received": True}


async def handle_charge_success(data: dict, db: AsyncSession):
    """Handle successful charge - activate or upgrade entitlement."""
    reference = data.get("reference")
    amount = data.get("amount")  # in kobo
    currency = data.get("currency", "NGN")
    customer = data.get("customer", {})
    customer_email = customer.get("email")
    plan = data.get("plan", {})
    plan_code = plan.get("plan_code") if plan else None
    metadata = data.get("metadata", {})
    
    logger.info(f"Processing charge.success: reference={reference}, email={customer_email}, amount={amount}")
    
    # Find organization
    org = None
    if metadata.get("organization_id"):
        result = await db.execute(select(Organization).where(Organization.id == metadata["organization_id"]))
        org = result.scalar_one_or_none()
    elif customer_email:
        org = await get_organization_by_customer_email(db, customer_email)
    
    if not org:
        logger.warning(f"Organization not found for charge: {reference}")
        return
    
    # Record payment
    payment = PaymentRecord(
        organization_id=org.id,
        reference=reference,
        amount=amount,
        currency=currency,
        status="success",
        plan_code=plan_code,
        paystack_data_json=data,
        paid_at=datetime.utcnow(),
    )
    db.add(payment)
    
    # Determine plan from metadata or plan_code
    target_plan_code = metadata.get("plan_code") or plan_code
    if target_plan_code and target_plan_code != "free":
        # Create or update entitlement
        await create_entitlement(db, org.id, target_plan_code)
        logger.info(f"Activated {target_plan_code} plan for organization {org.id}")
    else:
        # Default to academic if no plan specified (for backwards compatibility)
        await create_entitlement(db, org.id, "academic")
        logger.info(f"Activated academic plan for organization {org.id} (default)")


async def handle_subscription_create(data: dict, db: AsyncSession):
    """Handle subscription creation."""
    reference = data.get("reference")
    customer = data.get("customer", {})
    customer_email = customer.get("email")
    plan = data.get("plan", {})
    plan_code = plan.get("plan_code") if plan else None
    
    logger.info(f"Subscription created: reference={reference}, plan={plan_code}")
    
    org = None
    if customer_email:
        org = await get_organization_by_customer_email(db, customer_email)
    
    if org and plan_code:
        await create_entitlement(db, org.id, plan_code)


async def handle_subscription_disable(data: dict, db: AsyncSession):
    """Handle subscription disabled/cancelled."""
    customer = data.get("customer", {})
    customer_email = customer.get("email")
    
    logger.info(f"Subscription disabled for customer: {customer_email}")
    
    org = None
    if customer_email:
        org = await get_organization_by_customer_email(db, customer_email)
    
    if org:
        await suspend_entitlement(db, org.id)
        logger.info(f"Suspended entitlement for organization {org.id}")


async def handle_subscription_not_renew(data: dict, db: AsyncSession):
    """Handle subscription not renewed."""
    customer = data.get("customer", {})
    customer_email = customer.get("email")
    
    logger.info(f"Subscription not renewed for customer: {customer_email}")
    
    org = None
    if customer_email:
        org = await get_organization_by_customer_email(db, customer_email)
    
    if org:
        await suspend_entitlement(db, org.id)
        logger.info(f"Suspended entitlement for organization {org.id}")


async def handle_payment_failed(data: dict, db: AsyncSession):
    """Handle failed payment."""
    reference = data.get("reference")
    customer = data.get("customer", {})
    customer_email = customer.get("email")
    
    logger.warning(f"Payment failed: reference={reference}, customer={customer_email}")
    
    org = None
    if customer_email:
        org = await get_organization_by_customer_email(db, customer_email)
    
    if org:
        payment = PaymentRecord(
            organization_id=org.id,
            reference=reference,
            amount=data.get("amount", 0),
            currency=data.get("currency", "NGN"),
            status="failed",
            paystack_data_json=data,
        )
        db.add(payment)
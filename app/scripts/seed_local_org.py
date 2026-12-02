#!/usr/bin/env python3
"""
Seed script to create a test organization with an Academic entitlement and API key.
Run this inside the API container: docker compose exec api python app/scripts/seed_local_org.py
"""
import asyncio
import sys
import os

# Add the app directory to the path
sys.path.insert(0, "/app")

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy import select
from app.models import Organization, Plan, Entitlement, ApiKey, User
from app.security import generate_api_key
from app.config import settings

# Use async database URL
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://certwatch:certwatch@db:5432/certwatch")
if DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+asyncpg://", 1)


async def seed():
    engine = create_async_engine(DATABASE_URL, echo=True)
    AsyncSessionLocal = sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    async with AsyncSessionLocal() as db:
        # Check if plans exist, create if not
        plans_data = [
            {"code": "free", "name": "Free", "monthly_requests": 1000, "rate_limit_per_minute": 5, "max_domains": 5, "monitoring_interval_minutes": 1440},
            {"code": "academic", "name": "Academic", "monthly_requests": 10000, "rate_limit_per_minute": 20, "max_domains": 50, "monitoring_interval_minutes": 720},
            {"code": "starter", "name": "Starter", "monthly_requests": 100000, "rate_limit_per_minute": 50, "max_domains": 200, "monitoring_interval_minutes": 360},
            {"code": "professional", "name": "Professional", "monthly_requests": 1000000, "rate_limit_per_minute": 100, "max_domains": 1000, "monitoring_interval_minutes": 120},
            {"code": "business", "name": "Business", "monthly_requests": 10000000, "rate_limit_per_minute": 200, "max_domains": 5000, "monitoring_interval_minutes": 60},
        ]

        for plan_data in plans_data:
            from sqlalchemy import select
            result = await db.execute(select(Plan).where(Plan.code == plan_data["code"]))
            existing = result.scalar_one_or_none()
            if not existing:
                plan = Plan(**plan_data)
                db.add(plan)
                print(f"Created plan: {plan_data['code']}")
            else:
                print(f"Plan already exists: {plan_data['code']}")

        await db.commit()

        # Create test organization
        org_slug = "vulnscope-test"
        result = await db.execute(select(Organization).where(Organization.slug == org_slug))
        org = result.scalar_one_or_none()
        
        if not org:
            org = Organization(name="VulnScope Test Org", slug=org_slug)
            db.add(org)
            await db.commit()
            await db.refresh(org)
            print(f"Created organization: {org.name} ({org.id})")
        else:
            print(f"Organization already exists: {org.name} ({org.id})")

        # Get Academic plan
        result = await db.execute(select(Plan).where(Plan.code == "academic"))
        academic_plan = result.scalar_one()

        # Create entitlement
        result = await db.execute(
            select(Entitlement).where(
                Entitlement.organization_id == org.id,
                Entitlement.plan_id == academic_plan.id,
                Entitlement.status == "active",
            )
        )
        ent = result.scalar_one_or_none()
        if not ent:
            ent = Entitlement(
                organization_id=org.id,
                plan_id=academic_plan.id,
                status="active",
            )
            db.add(ent)
            await db.commit()
            print(f"Created Academic entitlement for organization")
        else:
            print(f"Academic entitlement already exists")

        # Create test user
        result = await db.execute(select(User).where(User.email == "test@vulnscope.local"))
        user = result.scalar_one_or_none()
        if not user:
            # Use a simple hash for testing (bcrypt has issues with newer versions)
            import hashlib
            test_password_hash = hashlib.sha256(b"testpassword123").hexdigest()
            user = User(
                organization_id=org.id,
                email="test@vulnscope.local",
                hashed_password=test_password_hash,  # Simple hash for testing
                full_name="Test User",
                role="owner",
            )
            db.add(user)
            await db.commit()
            print(f"Created test user: test@vulnscope.local")
        else:
            print(f"Test user already exists")

        # Create API key
        result = await db.execute(
            select(ApiKey).where(
                ApiKey.organization_id == org.id,
                ApiKey.label == "VulnScope Integration Key",
            )
        )
        api_key = result.scalar_one_or_none()
        if not api_key:
            full_key, prefix, key_hash = generate_api_key("cw_live_")
            api_key = ApiKey(
                organization_id=org.id,
                label="VulnScope Integration Key",
                key_prefix=prefix,
                key_hash=key_hash,
                scopes=["ssl:check", "usage:read", "keys:write", "domains:read", "domains:write", "alerts:read"],
            )
            db.add(api_key)
            await db.commit()
            print(f"\n{'='*60}")
            print("API KEY (save this - shown once):")
            print(full_key)
            print(f"{'='*60}\n")
        else:
            print(f"API key already exists")

        print("\nSeeding complete!")
        print(f"Organization: {org.name} ({org.id})")
        print(f"Plan: Academic")
        print(f"API Key Label: VulnScope Integration Key")


if __name__ == "__main__":
    asyncio.run(seed())
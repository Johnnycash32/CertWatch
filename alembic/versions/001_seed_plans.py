"""seed plans

Revision ID: 001_seed_plans
Revises: 
Create Date: 2026-11-24 00:00:00.000000

"""
from typing import Sequence, Union
from datetime import datetime
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID
import uuid


# revision identifiers, used by Alembic.
revision: str = '001_seed_plans'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def generate_uuid():
    return str(uuid.uuid4())


def upgrade() -> None:
    # Create tables first (they should already exist from Base.metadata.create_all)
    # But we'll seed the plans table
    
    now = datetime.utcnow()
    
    plans_table = sa.table(
        'plans',
        sa.column('id', UUID(as_uuid=False)),
        sa.column('code', sa.String(50)),
        sa.column('name', sa.String(100)),
        sa.column('monthly_requests', sa.Integer),
        sa.column('rate_limit_per_minute', sa.Integer),
        sa.column('max_domains', sa.Integer),
        sa.column('monitoring_interval_minutes', sa.Integer),
        sa.column('active', sa.Boolean),
        sa.column('created_at', sa.DateTime),
    )
    
    op.bulk_insert(plans_table, [
        {
            'id': generate_uuid(),
            'code': 'free',
            'name': 'Free',
            'monthly_requests': 1000,
            'rate_limit_per_minute': 5,
            'max_domains': 5,
            'monitoring_interval_minutes': 1440,
            'active': True,
            'created_at': now,
        },
        {
            'id': generate_uuid(),
            'code': 'academic',
            'name': 'Academic',
            'monthly_requests': 10000,
            'rate_limit_per_minute': 20,
            'max_domains': 50,
            'monitoring_interval_minutes': 720,
            'active': True,
            'created_at': now,
        },
        {
            'id': generate_uuid(),
            'code': 'starter',
            'name': 'Starter',
            'monthly_requests': 100000,
            'rate_limit_per_minute': 50,
            'max_domains': 200,
            'monitoring_interval_minutes': 360,
            'active': True,
            'created_at': now,
        },
        {
            'id': generate_uuid(),
            'code': 'professional',
            'name': 'Professional',
            'monthly_requests': 1000000,
            'rate_limit_per_minute': 100,
            'max_domains': 1000,
            'monitoring_interval_minutes': 120,
            'active': True,
            'created_at': now,
        },
        {
            'id': generate_uuid(),
            'code': 'business',
            'name': 'Business',
            'monthly_requests': 10000000,
            'rate_limit_per_minute': 200,
            'max_domains': 5000,
            'monitoring_interval_minutes': 60,
            'active': True,
            'created_at': now,
        },
    ])


def downgrade() -> None:
    op.execute("DELETE FROM plans WHERE code IN ('free', 'academic', 'starter', 'professional', 'business')")
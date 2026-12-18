"""add esxi and snmp credential fields

Revision ID: f3a9c4d2e8b1
Revises: e7c1b3a9f210
Create Date: 2026-12-11 18:25:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'f3a9c4d2e8b1'
down_revision: Union[str, Sequence[str], None] = 'e7c1b3a9f210'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('credential') as batch_op:
        batch_op.alter_column('username', existing_type=sa.String(length=255), nullable=True)
        batch_op.add_column(sa.Column('snmp_version', sa.String(length=10), nullable=True))
        batch_op.add_column(sa.Column('snmp_auth_algorithm', sa.String(length=20), nullable=True))
        batch_op.add_column(sa.Column('snmp_privacy_algorithm', sa.String(length=20), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("UPDATE credential SET username = '' WHERE username IS NULL")
    with op.batch_alter_table('credential') as batch_op:
        batch_op.drop_column('snmp_privacy_algorithm')
        batch_op.drop_column('snmp_auth_algorithm')
        batch_op.drop_column('snmp_version')
        batch_op.alter_column('username', existing_type=sa.String(length=255), nullable=False)

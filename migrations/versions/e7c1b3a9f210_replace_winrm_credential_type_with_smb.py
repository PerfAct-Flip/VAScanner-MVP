"""replace winrm credential type with smb

Revision ID: e7c1b3a9f210
Revises: d4f2a8b1c9e0
Create Date: 2026-12-10 18:50:00.000000

"""
from typing import Sequence, Union

from alembic import op


# revision identifiers, used by Alembic.
revision: str = 'e7c1b3a9f210'
down_revision: Union[str, Sequence[str], None] = 'd4f2a8b1c9e0'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.execute("UPDATE credential SET type = 'smb' WHERE type = 'winrm'")


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("UPDATE credential SET type = 'winrm' WHERE type = 'smb'")

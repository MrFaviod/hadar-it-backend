"""identity_security_settings.default_locale: the installation default is English

Revision ID: 0050_installation_locale_default
Revises: 0049_setup_backup_policy
Create Date: 2026-11-20

The language shown by default becomes English. Spanish remains the source
catalog: ``DEFAULT_LOCALE`` stays ``es`` and every missing translation still
falls back to it. Only the column server default changes; rows already stored,
including a locale an administrator saved, keep their value.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0050_installation_locale_default"
down_revision = "0049_setup_backup_policy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("identity_security_settings") as batch:
        batch.alter_column(
            "default_locale",
            existing_type=sa.String(length=35),
            existing_nullable=False,
            server_default="en",
        )


def downgrade() -> None:
    with op.batch_alter_table("identity_security_settings") as batch:
        batch.alter_column(
            "default_locale",
            existing_type=sa.String(length=35),
            existing_nullable=False,
            server_default="es",
        )

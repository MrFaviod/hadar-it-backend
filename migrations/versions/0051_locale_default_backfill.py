"""Rewrite the seeded installation locale to the English default.

Revision ID: 0051_locale_default_backfill
Revises: 0050_installation_locale_default
Create Date: 2026-11-20

The stored ``es`` came from 0038's column server default, not from an
administrator's choice, so the singleton row is moved to the installation
default; 0050 only changed the default for future inserts. The downgrade is the
same mechanical rewrite in reverse.
"""

from __future__ import annotations

from alembic import op

revision = "0051_locale_default_backfill"
down_revision = "0050_installation_locale_default"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE identity_security_settings SET default_locale = 'en' WHERE default_locale = 'es'"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE identity_security_settings SET default_locale = 'es' WHERE default_locale = 'en'"
    )

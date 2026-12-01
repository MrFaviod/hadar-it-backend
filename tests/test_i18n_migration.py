"""The i18n preference migrations upgrade, backfill and downgrade on SQLite."""

from __future__ import annotations

from collections.abc import Callable

from itsm.config import Settings
from itsm.i18n.settings import read_installation_settings
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session
from tests.conftest import BACKEND_ROOT, run_cli, run_migrations


def columns(settings: Settings, table: str) -> set[str]:
    engine = create_engine(settings.database_url)
    try:
        return {column["name"] for column in inspect(engine).get_columns(table)}
    finally:
        engine.dispose()


def alembic(settings: Settings, *args: str):
    return run_cli(
        ["-m", "alembic", "-c", str(BACKEND_ROOT / "alembic.ini"), *args],
        settings,
    )


def stored_locale(settings: Settings) -> str:
    engine = create_engine(settings.database_url)
    try:
        with engine.connect() as connection:
            value = connection.execute(
                text("SELECT default_locale FROM identity_security_settings WHERE id = 1")
            ).scalar_one()
            return str(value)
    finally:
        engine.dispose()


def installation_locale(settings: Settings) -> str:
    engine = create_engine(settings.database_url)
    try:
        with Session(engine) as session:
            return read_installation_settings(session).default_locale
    finally:
        engine.dispose()


def test_i18n_preferences_migration_upgrades_and_downgrades(
    settings_factory: Callable[..., Settings],
) -> None:
    settings = settings_factory()
    assert run_migrations(settings).returncode == 0

    assert "locale" in columns(settings, "identity_identities")
    assert {"default_locale", "timezone", "currency"} <= columns(
        settings, "identity_security_settings"
    )

    # Later i18n revisions sit on top; step back to the revision before 0038.
    downgrade = alembic(settings, "downgrade", "0037_ext_core_call_principal")
    assert downgrade.returncode == 0, downgrade.stderr
    assert "locale" not in columns(settings, "identity_identities")
    assert "default_locale" not in columns(settings, "identity_security_settings")

    assert run_migrations(settings).returncode == 0
    assert "locale" in columns(settings, "identity_identities")


def test_locale_backfill_moves_the_seeded_row_to_english(
    settings_factory: Callable[..., Settings],
) -> None:
    """0002 seeds the row and 0038's server default leaves it in Spanish; 0051 rewrites it."""
    settings = settings_factory()
    before = alembic(settings, "upgrade", "0050_installation_locale_default")
    assert before.returncode == 0, before.stderr
    assert stored_locale(settings) == "es"
    assert installation_locale(settings) == "es"

    upgraded = run_migrations(settings)
    assert upgraded.returncode == 0, upgraded.stderr
    assert stored_locale(settings) == "en"
    assert installation_locale(settings) == "en"

    downgraded = alembic(settings, "downgrade", "0050_installation_locale_default")
    assert downgraded.returncode == 0, downgraded.stderr
    assert stored_locale(settings) == "es"


def test_an_unknown_stored_locale_reads_as_the_installation_default(
    settings_factory: Callable[..., Settings],
) -> None:
    settings = settings_factory()
    assert run_migrations(settings).returncode == 0
    engine = create_engine(settings.database_url)
    try:
        with engine.begin() as connection:
            connection.execute(
                text("UPDATE identity_security_settings SET default_locale = 'de' WHERE id = 1")
            )
    finally:
        engine.dispose()

    assert installation_locale(settings) == "en"

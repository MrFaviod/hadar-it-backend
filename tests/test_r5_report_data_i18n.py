"""Report rows read like the interface: localized status/category, no fake cost."""

from __future__ import annotations

from decimal import Decimal
from types import SimpleNamespace
from typing import Any

from itsm.i18n.documents import default_document_locale
from itsm.reports.data import inventory_table

CATEGORIES = {"routers": "Routers", "virtualizacion": "Máquinas virtuales"}


def asset(**overrides: Any) -> Any:
    values: dict[str, Any] = {
        "id": "a1",
        "quick_code": "RTR-001",
        "name": "Router",
        "category": "routers",
        "site": "Sede",
        "location": "Piso 1",
        "status": "in_use",
        "responsible": "Ana",
        "serial": None,
        "brand": None,
        "model": None,
        "ip": None,
        "cost": None,
        "technical": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_rows_and_summary_use_visible_labels() -> None:
    document = default_document_locale()
    table = inventory_table(
        [asset(), asset(id="a2", category="virtualizacion", status="in_storage")],
        ["name", "category", "status"],
        document,
        CATEGORIES,
    )

    assert [row["status"] for row in table.rows] == ["En uso", "En resguardo"]
    assert table.rows[1]["category"] == "Máquinas virtuales"
    assert table.summary["byStatus"] == {"En uso": 1, "En resguardo": 1}
    assert table.summary["byCategory"] == {"Routers": 1, "Máquinas virtuales": 1}


def test_cost_is_omitted_when_no_asset_records_one() -> None:
    document = default_document_locale()
    empty = inventory_table([asset()], ["name"], document, CATEGORIES)
    assert "cost" not in empty.summary

    recorded = inventory_table([asset(cost=Decimal("0"))], ["name"], document, CATEGORIES)
    assert recorded.summary["cost"] == "0.00"


def test_unknown_values_pass_through_untouched() -> None:
    document = default_document_locale()
    table = inventory_table([asset(category="Red")], ["category"], document, CATEGORIES)
    assert table.rows[0]["category"] == "Red"

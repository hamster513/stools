"""Current InventoryFeed fields shared by SQL lists, fallback, selection and export."""
from typing import Any

from sqlalchemy import Integer, String, func, select, text
from sqlalchemy.orm import Session

FIELDS = {
    "inventory_cie_build": "CIE build",
    "inventory_infrastructure_group": "Infrastructure group",
    "inventory_status": "Status",
    "inventory_primary_role": "Primary role",
    "inventory_primary_owner": "Primary owner",
    "inventory_secondary_owner": "Secondary owner",
    "inventory_zone": "Zone",
}


def current() -> Any:
    # Same per-field fallback as the host overview. SQL aliases keep distinct values
    # in source-row order; XLSX fields override the aliases even when explicitly empty.
    return text("""
        SELECT DISTINCT ON (asset_id, key) asset_id, key, value
        FROM (
            SELECT o.asset_id, o.id, o.seen_at, f.key,
                btrim(CASE WHEN o.extra->'fields' ? f.label THEN o.extra->'fields'->>f.label
                    WHEN f.alias IS NOT NULL THEN (
                        SELECT string_agg(v.value, '; ' ORDER BY v.pos)
                        FROM (
                            SELECT btrim(r.value->>f.alias) AS value, min(r.pos) AS pos
                            FROM jsonb_array_elements(CASE WHEN jsonb_typeof(o.extra->'rows') = 'array'
                                THEN o.extra->'rows' ELSE '[]'::jsonb END)
                                WITH ORDINALITY AS r(value, pos)
                            WHERE btrim(r.value->>f.alias) <> ''
                            GROUP BY btrim(r.value->>f.alias)
                        ) v
                    ) END) AS value
            FROM asset_observation o
            CROSS JOIN (VALUES
                ('inventory_cie_build', 'CIE build', 'CIEbuild'),
                ('inventory_infrastructure_group', 'Infrastructure group', NULL),
                ('inventory_status', 'Status', NULL),
                ('inventory_primary_role', 'Primary role', 'PrimaryRole'),
                ('inventory_primary_owner', 'Primary owner', NULL),
                ('inventory_secondary_owner', 'Secondary owner', NULL),
                ('inventory_zone', 'Zone', NULL)
            ) AS f(key, label, alias)
            WHERE o.source = 'inventoryfeed' AND o.gone_at IS NULL
        ) values_by_observation
        WHERE value IS NOT NULL AND value <> ''
        ORDER BY asset_id, key, seen_at DESC NULLS LAST, id DESC
    """).columns(asset_id=Integer, key=String, value=String).cte("inventory_current")


def predicates(values: Any, asset_id: Any, selected: dict[str, frozenset[str]] | None) -> list[Any]:
    return [select(1).select_from(values).where(
        values.c.asset_id == asset_id, values.c.key == key, values.c.value.in_(choices),
    ).exists() for key, choices in (selected or {}).items() if choices]


def facets(db: Session, ids: list[int]) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {key: {} for key in FIELDS}
    if ids:
        values = current()
        for key, value, count in db.execute(select(values.c.key, values.c.value, func.count())
                .where(values.c.asset_id.in_(ids)).group_by(values.c.key, values.c.value)):
            result[key][value] = count
    return result

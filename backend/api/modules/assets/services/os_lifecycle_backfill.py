"""Backfill derived OS evidence in batches, also used during the schema upgrade."""
from __future__ import annotations

from collections import defaultdict

from sqlalchemy import Connection, text

from api.modules.assets.core.lifecycle_identity import inventory_identity
from api.modules.assets.core.matching import Observed


def backfill_os_identities(conn: Connection, *, rebuild: bool = False, include_label: bool = False) -> None:
    # Keep the SQL independent of later ORM schema changes. Old rows may have
    # an unmapped product even when inventory did supply an OS release.
    cursor = 0
    while True:
        ids = list(conn.scalars(text("""
            SELECT a.id FROM asset a LEFT JOIN asset_os_lifecycle_identity i ON i.asset_id = a.id
            WHERE a.id > :cursor AND (a.merged_into IS NULL OR i.asset_id IS NOT NULL)
              AND (:rebuild OR i.version_reported IS NULL) ORDER BY a.id LIMIT 500 FOR UPDATE OF a
        """), {"cursor": cursor, "rebuild": rebuild}))
        if not ids:
            return
        rows: dict[int, list[Observed]] = defaultdict(list)
        for aid, source, key, os_name, seen, vm_name, version in conn.execute(text("""
            SELECT asset_id, source, source_key, os, seen_at, extra->>'os_name', extra->>'os_version'
            FROM asset_observation WHERE asset_id = ANY(CAST(:ids AS integer[])) AND gone_at IS NULL
              AND source IN ('vm', 'ad', 'inventoryfeed')
        """), {"ids": ids}):
            rows[aid].append(Observed(source, key, os=os_name, seen_at=seen,
                                      extra={"os_name": vm_name, "os_version": version}))
        matches = [inventory_identity(rows[aid]) for aid in ids]
        # A concurrent sync takes precedence over a historical backfill.
        conn.execute(text("""
            INSERT INTO asset_os_lifecycle_identity AS i (asset_id, product, key, version_reported)
            SELECT * FROM unnest(CAST(:ids AS integer[]), CAST(:products AS text[]),
                                 CAST(:keys AS text[]), CAST(:reported AS boolean[]))
            ON CONFLICT (asset_id) DO UPDATE SET product=excluded.product, key=excluded.key,
                version_reported=excluded.version_reported WHERE :rebuild OR i.version_reported IS NULL
        """), {"ids": ids, "rebuild": rebuild, "products": [p for p, _, _ in matches], "keys": [k for _, k, _ in matches],
                "reported": [report is not None for _, _, report in matches]})
        # Earlier migrations also call this helper, before release_label exists.
        if include_label:
            conn.execute(text("""
                UPDATE asset_os_lifecycle_identity i SET release_label = s.label
                FROM unnest(CAST(:ids AS integer[]), CAST(:labels AS text[])) AS s(id, label)
                WHERE i.asset_id = s.id AND i.release_label IS DISTINCT FROM s.label
            """), {"ids": ids, "labels": [report["label"] if report else None for _, _, report in matches]})
        cursor = ids[-1]

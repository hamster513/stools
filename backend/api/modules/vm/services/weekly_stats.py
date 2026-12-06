"""Weekly UTC observations of the host findings visible in Vulnerability Management."""

import datetime as dt
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from api.modules.vm.weekly_models import VmWeeklyStats

_FAMILIES = ("all", "windows", "linux", "macos", "other", "unknown")
_DAY = dt.timedelta(days=1)
_WEEK = dt.timedelta(weeks=1)

# PostgreSQL gives one MVCC snapshot to all sources, including the import marker.
# Read the covering (host_id, cve_id) index separately for each canonical host.
# Deduplicate inside that host; the final accumulator holds just family/CVE counters.
_AGGREGATES = text(r"""
    WITH linked AS (
        SELECT h.id, coalesce(-a.id, h.id) AS host_key, h.hostname, h.ip,
               lower(btrim(a.os)) AS asset_os, lower(btrim(h.os_name)) AS vm_os
        FROM vm_host h
        LEFT JOIN asset_observation o ON o.source = 'vm' AND o.gone_at IS NULL
            AND o.source_key = h.hostname || '|' || h.ip
        LEFT JOIN asset a ON a.id = o.asset_id AND a.merged_into IS NULL
        UNION ALL
        SELECT h.id, -h.asset_id, h.hostname, h.ip, lower(btrim(h.os_name)), ''
        FROM vm_sbom_risk_host h WHERE h.id < 0
    ), os_candidates AS (
        SELECT *, CASE
            WHEN asset_os IS NOT NULL AND asset_os <> ALL (ARRAY['','-','unknown','n/a','неизвестно','не определена'])
                THEN asset_os
            WHEN vm_os <> ALL (ARRAY['','-','unknown','n/a','неизвестно','не определена'])
                THEN vm_os
        END AS os_name
        FROM linked
    ), host_os AS (
        SELECT host_key,
               (array_agg(os_name ORDER BY os_name IS NULL, hostname, ip, id))[1] AS os_name,
               array_agg(id) FILTER (WHERE id > 0) AS vm_ids
        FROM os_candidates GROUP BY host_key
    ), hosts AS MATERIALIZED (
        SELECT host_key, vm_ids, CASE
            WHEN os_name IS NULL THEN 'unknown'
            WHEN os_name ~ '\mwindows\M' THEN 'windows'
            WHEN os_name ~ '\m(macos|mac os|os x|darwin|mac)\M' THEN 'macos'
            WHEN os_name ~ '\m(linux|ubuntu|debian|centos|rhel|red ?hat|fedora|sles|suse|opensuse|alpine|astra|астра|альт|alt|ред ?ос|red ?os|rocky|alma(linux)?|mint|gentoo|archlinux)\M' THEN 'linux'
            ELSE 'other' END AS family
        FROM host_os
    ), by_cve AS MATERIALIZED (
        SELECT h.family, per_host.normalized, count(*) AS findings, sum(per_host.mp) AS raw_pairs
        FROM hosts h CROSS JOIN LATERAL (
            SELECT upper(btrim(e.cve_id)) AS normalized, count(*) FILTER (WHERE e.mp) AS mp
            FROM (
                SELECT p.cve_id, true AS mp FROM unnest(h.vm_ids) v(id) CROSS JOIN LATERAL (
                    SELECT cve_id FROM vm_host_cve WHERE host_id = v.id OFFSET 0
                ) p
                UNION ALL
                SELECT s.cve_id, false FROM vm_sbom_confirmed_cve s
                WHERE h.host_key < 0 AND s.asset_id = -h.host_key
            ) e GROUP BY upper(btrim(e.cve_id))
        ) per_host
        GROUP BY h.family, per_host.normalized
    ), totals AS (
        SELECT coalesce(family, 'all') AS family,
               count(DISTINCT normalized) FILTER (WHERE normalized ~ '^CVE-[0-9]{4}-[0-9]{4,}$') AS unique_cves,
               coalesce(sum(findings) FILTER (WHERE normalized ~ '^CVE-[0-9]{4}-[0-9]{4,}$'), 0) AS findings,
               coalesce(sum(raw_pairs), 0) AS raw_pairs
        FROM by_cve GROUP BY GROUPING SETS ((family), ())
    ), active_scans AS (
        SELECT sc.asset_id, (sc.status = 'ready' AND sc.scan_at IS NOT NULL
               AND sc.checked > 0 AND sc.checked = sc.scanned_components) IS TRUE AS complete
        FROM vm_host_sbom_scan sc JOIN asset a ON a.id = sc.asset_id
        WHERE a.merged_into IS NULL
          AND EXISTS (SELECT 1 FROM asset_observation o WHERE o.asset_id = a.id
                      AND o.source IN ('vm', 'ksc') AND o.gone_at IS NULL)
    ), sbom_assets AS (
        SELECT asset_id FROM vm_sbom_risk_host
        UNION
        SELECT asset_id FROM active_scans WHERE complete
            AND NOT EXISTS (SELECT 1 FROM active_scans WHERE NOT complete)
    ), sbom AS (
        SELECT count(*) > 0 AS has_sbom, max(sc.scan_at) AS sbom_at
        FROM sbom_assets s LEFT JOIN vm_host_sbom_scan sc ON sc.asset_id = s.asset_id
    ), mp AS (
        SELECT finished_at, hosts, pairs FROM vm_import ORDER BY finished_at DESC, id DESC LIMIT 1
    )
    SELECT t.*, sbom.*, mp.finished_at, mp.hosts AS expected_hosts, mp.pairs AS expected_pairs,
           (SELECT count(*) FROM vm_host) AS raw_hosts,
           (SELECT max(observed_at) FROM vm_host_cve_coverage) AS observed_at
    FROM totals t CROSS JOIN sbom LEFT JOIN mp ON true
""")


def _utc(now: dt.datetime | None) -> dt.datetime:
    if now is None:
        return dt.datetime.now(dt.UTC)
    if now.tzinfo is None:
        raise ValueError("A weekly observation requires a timezone")
    return now.astimezone(dt.UTC)


def _monday(day: dt.date) -> dt.date:
    return day - dt.timedelta(days=day.weekday())


def _week(day: dt.date, row: VmWeeklyStats | None) -> dict[str, Any]:
    return {
        "week_start": day.isoformat(),
        "measured_at": _utc(row.measured_at).isoformat() if row else None,
        "source_at": _utc(row.source_at).isoformat() if row and row.source_at else None,
        "coverage": row.coverage if row else None,
        "counts": row.counts if row else None,
    }


def measure_week(db: Session, *, now: dt.datetime | None = None) -> dict[str, Any]:
    measured = _utc(now)
    monday = _monday(measured.date())
    since = dt.datetime.combine(measured.date() - 89 * _DAY, dt.time(), dt.UTC)
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('vm_weekly_stats'))"))
    latest = db.scalar(select(VmWeeklyStats.measured_at).order_by(VmWeeklyStats.measured_at.desc()).limit(1))
    row = db.get(VmWeeklyStats, monday, populate_existing=True)
    saved = False
    if latest is None or latest < measured:
        # PG16 estimates just 200 hosts after the canonical grouping and sorts
        # millions of rows on disk. Hash this stream by family/CVE in this
        # transaction. Required small sorts still work with enable_sort off.
        db.execute(text("""
            SELECT set_config('work_mem', '32MB', true), set_config('enable_sort', 'off', true),
                   set_config('jit', 'off', true)
        """))
        rows = db.execute(_AGGREGATES).mappings().all()
        total = next(r for r in rows if r["family"] == "all")
        imported, observed, scanned = total["finished_at"], total["observed_at"], total["sbom_at"]
        # Import replaces raw rows and coverage before it commits its successful marker.
        # The timestamp catches even a partially finished replacement of exactly the same size.
        if imported is not None:
            comparable = (
                imported <= measured and (observed is None or observed <= imported)
                and total["raw_hosts"] == total["expected_hosts"] and total["raw_pairs"] == total["expected_pairs"]
            )
        else:
            comparable = total["has_sbom"] and not total["raw_hosts"] and observed is None
        if comparable and (scanned is None or scanned <= measured):
            counts = {family: {"unique_cves": 0, "findings": 0} for family in _FAMILIES}
            for r in rows:
                counts[r["family"]] = {"unique_cves": int(r["unique_cves"]), "findings": int(r["findings"])}
            if row is None:
                row = VmWeeklyStats(week_start=monday)
                db.add(row)
            row.measured_at = measured
            row.source_at = imported or scanned
            row.coverage = ("vm+sbom" if total["has_sbom"] else "vm") if imported else "sbom"
            row.counts = counts
            saved = True
        db.execute(delete(VmWeeklyStats).where(VmWeeklyStats.measured_at < since))
    result = {**_week(monday, row), "saved": saved}
    db.commit()
    return result


def weekly_history(db: Session, *, now: dt.datetime | None = None) -> dict[str, Any]:
    until = _utc(now)
    since = until.date() - 89 * _DAY
    start = dt.datetime.combine(since, dt.time(), dt.UTC)
    rows = {row.week_start: row for row in db.scalars(
        select(VmWeeklyStats).where(VmWeeklyStats.measured_at.between(start, until))
    )}
    weeks = []
    monday = _monday(since)
    while monday <= until.date():
        weeks.append(_week(monday, rows.get(monday)))
        monday += _WEEK
    return {"since": since.isoformat(), "until": until.date().isoformat(), "weeks": weeks}

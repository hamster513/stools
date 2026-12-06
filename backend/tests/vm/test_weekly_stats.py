import datetime as dt
from itertools import pairwise

from sqlalchemy import func, select

from api.modules.assets.models import Asset, AssetObservation
from api.modules.vm.models import VmCve, VmHost, VmHostCve, VmImage, VmImageCve, VmImport
from api.modules.vm.sbom_models import HostSbomScan, VmHostCoverage, VmSbomConfirmedCve
from api.modules.vm.services.weekly_stats import measure_week, weekly_history
from api.modules.vm.weekly_models import VmWeeklyStats

MONDAY = dt.datetime(2026, 11, 30, 3, 30, tzinfo=dt.UTC)
DAY = dt.timedelta(days=1)
CVE = "CVE-2026-10001"
EXTRA = "CVE-2026-10002"


def _import(db, when=MONDAY - DAY, hosts=0, pairs=0):
    marker = VmImport(finished_at=when, source="file", hosts=hosts, pairs=pairs)
    db.add(marker)
    db.commit()
    return marker


def _observation(asset, source, key):
    return AssetObservation(asset_id=asset.id, source=source, source_key=key, seen_at=MONDAY - DAY)


def _counts(unique, findings):
    return {"unique_cves": unique, "findings": findings}


def test_canonical_host_pairs_and_cross_family_uniques(db_session):
    db = db_session
    linux = Asset(name="linux", os="Альт Сервер")
    mac = Asset(name="mac", os="macOS 15")
    hosts = [VmHost(hostname=f"host-{i}", ip=f"192.0.2.{i}", os_name=os_name) for i, os_name in enumerate(
        ["", "Linux", "Microsoft Windows Server 2022", "FreeBSD", "unknown"]
    )]
    identifiers = [CVE, CVE.lower(), EXTRA, "BDU:2026-00001"]
    image = VmImage(project="internal", repository="example", digest="test")
    db.add_all([linux, mac, image, *hosts, *(VmCve(cve_id=value) for value in identifiers)])
    db.flush()
    for h in hosts[:2]:
        db.add(_observation(linux, "vm", f"{h.hostname}|{h.ip}"))
    db.add(_observation(mac, "ksc", "ksc:mac"))
    pairs = [(0, CVE), (1, CVE), (1, CVE.lower()), (2, CVE), (2, "BDU:2026-00001"), (3, EXTRA), (4, EXTRA)]
    for idx, cve in pairs:
        db.add(VmHostCve(host_id=hosts[idx].id, cve_id=cve))
    db.add_all([VmSbomConfirmedCve(asset_id=linux.id, cve_id=value) for value in (CVE, EXTRA)])
    db.add(VmSbomConfirmedCve(asset_id=mac.id, cve_id=EXTRA))
    db.add(VmImageCve(image_id=image.id, cve_id="CVE-2026-99999", package="demo", trivy_severity="high"))
    _import(db, hosts=len(hosts), pairs=len(pairs))

    week = measure_week(db, now=MONDAY)
    assert week["coverage"] == "vm+sbom" and week["source_at"] == (MONDAY - DAY).isoformat()
    assert week["counts"] == {
        "all": _counts(2, 6), "linux": _counts(2, 2), "windows": _counts(1, 1),
        "macos": _counts(1, 1), "other": _counts(1, 1), "unknown": _counts(1, 1),
    }
    # A newer check observes current data. Older retries cannot replace it.
    db.delete(db.get(VmSbomConfirmedCve, (mac.id, EXTRA)))
    db.commit()
    updated = measure_week(db, now=MONDAY + DAY)
    assert updated["counts"]["all"] == _counts(2, 5)
    assert measure_week(db, now=MONDAY) == {**updated, "saved": False}
    assert measure_week(db, now=MONDAY + DAY) == {**updated, "saved": False}
    # The next weekly check stays independent of an earlier week's check.
    next_week = measure_week(db, now=MONDAY + 7 * DAY)
    assert next_week["counts"] == updated["counts"]
    assert db.scalar(select(func.count()).select_from(VmWeeklyStats)) == 2
    assert updated.pop("saved") and next_week.pop("saved")
    assert weekly_history(db, now=MONDAY + 7 * DAY)["weeks"][-2:] == [updated, next_week]


def test_empty_partial_and_stale_maxpatrol_sources(db_session):
    db = db_session
    assert measure_week(db, now=MONDAY)["counts"] is None
    imported = MONDAY - 12 * DAY
    _import(db, when=imported)
    zero = measure_week(db, now=MONDAY)
    assert zero["counts"]["all"] == _counts(0, 0)
    assert zero["source_at"] == imported.isoformat()
    assert zero["coverage"] == "vm"
    # Coverage is replaced earlier than the completion marker. Equal row counts
    # in two successive imports do not make an unfinished one trustworthy.
    db.add(VmHostCoverage(source_key="zero|192.0.2.1", observed_at=MONDAY + DAY))
    db.commit()
    assert measure_week(db, now=MONDAY + 7 * DAY)["counts"] is None
    assert measure_week(db, now=MONDAY + DAY) == {**zero, "saved": False}
    # The committed marker must also agree with the number of live raw rows.
    _import(db, when=MONDAY + DAY, hosts=2)
    assert measure_week(db, now=MONDAY + 7 * DAY)["counts"] is None
    _import(db, when=MONDAY + 2 * DAY, pairs=1)
    assert measure_week(db, now=MONDAY + 7 * DAY)["counts"] is None
    assert db.scalar(select(func.count()).select_from(VmWeeklyStats)) == 1


def test_sbom_only_and_partial_scan_do_not_manufacture_zero(db_session):
    db = db_session
    host = Asset(name="ksc", os="Windows")
    db.add(host)
    db.flush()
    db.add(_observation(host, "ksc", "1:host"))
    scan = HostSbomScan(asset_id=host.id, target="v1", requested_at=MONDAY - DAY, scan_at=MONDAY - DAY,
                        status="partial", scanned_components=2, checked=1)
    db.add(scan)
    db.commit()
    assert measure_week(db, now=MONDAY)["counts"] is None
    scan.status, scan.checked = "ready", 2
    db.commit()
    zero = measure_week(db, now=MONDAY)
    assert zero["coverage"] == "sbom" and zero["source_at"] == (MONDAY - DAY).isoformat()
    assert zero["counts"]["all"] == _counts(0, 0)
    other = Asset(name="unchecked")
    db.add(other)
    db.flush()
    db.add(_observation(other, "ksc", "1:unchecked"))
    db.add(HostSbomScan(asset_id=other.id, target="v2", requested_at=MONDAY, status="pending"))
    db.commit()
    assert measure_week(db, now=MONDAY + 7 * DAY)["counts"] is None
    db.add(VmCve(cve_id=CVE))
    db.flush()
    db.add(VmSbomConfirmedCve(asset_id=host.id, cve_id=CVE))
    db.commit()
    positive = measure_week(db, now=MONDAY + DAY)
    assert positive["counts"]["windows"] == _counts(1, 1)
    # A raw host without any successful import signals a partial replacement.
    db.add(VmHost(hostname="unpublished"))
    db.commit()
    assert measure_week(db, now=MONDAY + 7 * DAY)["counts"] is None


def test_90_calendar_days_in_utc_with_partial_week_and_gaps(db_session):
    db = db_session
    # Monday local time is still Sunday in UTC.
    local = dt.datetime(2026, 12, 7, 1, 0, tzinfo=dt.timezone(dt.timedelta(hours=3)))
    until = local.astimezone(dt.UTC)
    since = until.date() - 89 * DAY
    first = dt.datetime.combine(since, dt.time(), dt.UTC)
    _import(db, when=first - 14 * DAY)
    expired = measure_week(db, now=first - 7 * DAY)
    before = measure_week(db, now=first - dt.timedelta(microseconds=1))
    history = weekly_history(db, now=local)
    assert all(w["counts"] is None for w in history["weeks"])
    boundary = measure_week(db, now=first)
    assert boundary["week_start"] == before["week_start"]
    last = measure_week(db, now=local)
    assert last["week_start"] == "2026-11-30"
    history = weekly_history(db, now=local)
    assert (history["since"], history["until"]) == (since.isoformat(), until.date().isoformat())
    assert boundary.pop("saved") and last.pop("saved")
    assert history["weeks"][0] == boundary and history["weeks"][-1] == last
    assert all(w["counts"] is None and w["measured_at"] is None for w in history["weeks"][1:-1])
    dates = [dt.date.fromisoformat(w["week_start"]) for w in history["weeks"]]
    assert all(b - a == 7 * DAY for a, b in pairwise(dates))
    assert db.get(VmWeeklyStats, dt.date.fromisoformat(expired["week_start"])) is None

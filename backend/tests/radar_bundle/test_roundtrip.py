import datetime as dt
import hashlib
import io
import json
import zipfile

import pytest
from alembic import command
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from api.db.models import AppSetting
from api.modules.assets.models import Asset, AssetExternalDomain, AssetExternalDomainIp
from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    NettraceSnapshot,
    RadarAddressBinding,
    RadarServer,
    RadarSnapshot,
)
from api.modules.radar.parser import parse_dump
from api.platform.radar_bundle import install as installer
from api.platform.radar_bundle.archive import Bundle, Limits, encoded
from api.platform.radar_bundle.errors import BundleError
from api.platform.radar_bundle.install import ACTIVE, install, preview, rollback
from api.platform.radar_bundle.runtime import package_session
from api.platform.radar_bundle.worker import export
from tests.api.test_access_migration import scratch as empty_destination  # noqa: F401
from tests.api.test_access_migration import scratch as empty_source  # noqa: F401

WHEN = dt.datetime(2026, 1, 4, tzinfo=dt.UTC)
SOURCE = "fixture-source-only.example.org"
LOCAL = "stand-only.example.org"


def populate(engine, *, production):
    domain = SOURCE if production else LOCAL
    addr = "10.55.0.15" if production else "10.77.0.15"
    with Session(engine) as db, db.begin():
        asset = Asset(id=43619, name=domain.split(".")[0], name_key=domain.split(".")[0], fqdn=domain, ip=addr)
        server = RadarServer(id=43619, hostname=domain)
        db.add_all([asset, server])
        db.flush()
        snap = RadarSnapshot(id=43619, server_id=server.id, filename=domain + ".conf",
                             original_encrypted="DO-NOT-EXPORT-ORIGINAL", sha256="c" * 64,
                             document=parse_dump(domain + ".conf", f"http {{ server {{ listen 443 ssl; "
                                                 f"server_name {domain}; location / {{ proxy_pass http://{addr}:8443; }} }} }}"))
        db.add_all([snap, RadarAddressBinding(server_id=server.id, addresses=[addr])])
        server.latest_snapshot_id = snap.id
        db.add(AssetExternalDomain(name=domain, dns={"zone": domain, "records": {}, "errors": []}, sources=[],
                                   checked_at=WHEN, verified_at=WHEN))
        db.flush()
        db.add(AssetExternalDomainIp(domain=domain, address="93.184.216.34"))
        if production:
            ordinary = Asset(id=43620, name="unrelated-private-host", ip="10.88.0.8")
            net = NettraceSnapshot(id=43619, generation=7, snapshot_set_id="synthetic-set", snapshot_set={}, device_count=1, warnings=[])
            db.add_all([ordinary, net])
            db.flush()
            db.add(NettraceConfig(id=1, url="https://fixture-source-only.example.org", enabled=True,
                                  token_encrypted="DO-NOT-EXPORT-TOKEN", generation=7, latest_snapshot_id=net.id))
            db.add(NettraceDevice(id=43619, snapshot_id=net.id, device_id="11111111-1111-1111-1111-111111111111",
                                  name="fixture-source-firewall", document={
                                      "publications_meta": {"status": "ok"}, "rules_meta": {"snapshot": {"id": "p1"}},
                                      "rules": [{"id": "r1", "service": "Original"}],
                                      "publications": [{"external": "93.184.216.34", "internal": addr, "protocol": "tcp",
                                                        "ports": "443", "kind": "static", "nat_rule_id": "r1"},
                                                       {"external": "93.184.216.35", "internal": "10.55.0.88",
                                                        "protocol": "tcp", "ports": "8080", "kind": "static", "nat_rule_id": "r1"}]}))
        else:
            db.add(AppSetting(key="fixture.keep", value_json='{"stand":true}'))


def changed_manifest(stream, change):
    result = io.BytesIO()
    with zipfile.ZipFile(stream) as original, zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED) as changed:
        for item in original.infolist():
            data = original.read(item)
            if item.filename == "manifest.json":
                manifest = json.loads(data)
                change(manifest)
                data = encoded(manifest)
            changed.writestr(item, data)
    return result


def test_two_databases_graph_isolation_retry_and_rollback(empty_source, empty_destination, tmp_path, monkeypatch):  # noqa: F811
    source, dest = empty_source[0], empty_destination[0]
    assert source.url != dest.url
    for engine, config in (empty_source, empty_destination):
        monkeypatch.setenv("STOOLS_DATABASE_URL", engine.url.render_as_string(hide_password=False))
        command.upgrade(config, "head")
    populate(source, production=True)
    populate(dest, production=False)
    files = tmp_path / "source"
    files.mkdir()
    stream = io.BytesIO()
    export(source, files, stream, bytes(range(32)), Limits())
    with zipfile.ZipFile(stream) as packed:
        for name in packed.namelist():
            content = packed.read(name)
            assert all(s not in content for s in [SOURCE.encode(), b"DO-NOT-EXPORT", b"unrelated-private-host",
                                                  b"fixture-source-firewall", b"10.55.0.15", b"93.184.216.34"])
    data_dir = tmp_path / "stand"
    data_dir.mkdir()
    with Bundle(stream) as bundle:
        report = preview(dest, data_dir, bundle)
        assert report["tables"]["asset"] == 1
        assert report["current_radar_rows"]["radar_server"] == 1
        assert report["topology_verified"]
        other_volume = tmp_path / "other-stand"
        other_volume.mkdir()
        assert preview(dest, other_volume, bundle)["apply"] != report["apply"]
        with pytest.raises(BundleError, match="предпросмотр"):
            install(dest, other_volume, bundle, report["apply"])
        pid = report["package_id"]
        assert install(dest, data_dir, bundle, report["apply"])["status"] == "activated"
        assert install(dest, data_dir, bundle, report["apply"])["status"] == "already_active"
        with Session(dest) as live:
            assert live.get(Asset, 43619).fqdn == LOCAL
            assert live.get(RadarServer, 43619).hostname == LOCAL
            assert live.get(AppSetting, "fixture.keep").value_json == '{"stand":true}'
            with package_session(live, pid) as reader:
                joined = reader.get(RadarServer, 43619)
                imported = reader.get(Asset, 43619)
                assert imported.fqdn == joined.hostname != LOCAL
                assert joined.hostname in joined.search_text
                assert reader.get(RadarSnapshot, joined.latest_snapshot_id).original_encrypted == ""
                assert reader.get(NettraceConfig, 1).enabled is False
                assert reader.scalar(select(AssetExternalDomain.name)) == imported.fqdn
                pubs = reader.get(NettraceDevice, 43619).document["publications"]
                assert len(pubs) == 2 and pubs[0]["internal"] == imported.ip
                assert {p["ports"] for p in pubs} == {"443", "8080"}
    def damage(manifest):
        manifest["package_id"] = "a" * 32
        first = next(iter(manifest["topology"].values()))
        first["sha256"] = hashlib.sha256(b"different graph").hexdigest()

    with Bundle(changed_manifest(stream, damage)) as bad, pytest.raises(BundleError, match="Топология"):
        preview(dest, data_dir, bad)
    with Session(dest) as db:
        assert json.loads(db.get(AppSetting, ACTIVE).value_json)["package_id"] == pid
        assert db.scalar(text("SELECT to_regnamespace(:name)"), {"name": "stools_radar_" + "a" * 32}) is None
    assert not (data_dir / "radar-diagnostics" / ("a" * 32)).exists()
    assert rollback(dest, data_dir, pid)["package_id"] is None
    with Session(dest) as live:
        assert live.get(RadarServer, 43619).hostname == LOCAL
        assert live.get(Asset, 43619).fqdn == LOCAL

    # Losing the database transaction after the atomic file rename must leave
    # the live Radar readable and the very same export safe to retry.
    def interrupted(*_):
        raise OSError("synthetic disk interruption")

    next_package = "f" * 32
    with Bundle(changed_manifest(stream, lambda m: m.update(package_id=next_package))) as bundle:
        token = preview(dest, data_dir, bundle)["apply"]
        with monkeypatch.context() as patch:
            patch.setattr(installer, "_activate", interrupted)
            with pytest.raises(OSError, match="synthetic"):
                install(dest, data_dir, bundle, token)
        with Session(dest) as db:
            assert json.loads(db.get(AppSetting, ACTIVE).value_json)["package_id"] is None
            assert db.scalar(text("SELECT to_regnamespace(:s)"), {"s": "stools_radar_" + next_package}) is None
        assert (data_dir / "radar-diagnostics" / next_package).is_dir()
        assert install(dest, data_dir, bundle, token)["status"] == "activated"
    with Bundle(stream) as first:
        assert install(dest, data_dir, first, preview(dest, data_dir, first)["apply"])["status"] == "activated"
    prior_files = data_dir / "radar-diagnostics" / next_package
    saved = prior_files.rename(tmp_path / "unavailable-files")
    with pytest.raises(BundleError, match="каталог"):
        rollback(dest, data_dir, pid)
    with Session(dest) as live:
        assert json.loads(live.get(AppSetting, ACTIVE).value_json)["package_id"] == pid
    saved.rename(prior_files)
    assert rollback(dest, data_dir, pid)["package_id"] == next_package

import csv
import datetime as dt
import io
import json

from sqlalchemy import func, select

from api.modules.assets.services.assets import apply_observation
from api.modules.assets.services.sync import observations_from_vm
from api.modules.vm.models import VmHost, VmHostCve
from api.modules.vm.sbom_models import VmPackageFeed, VmPackageHost
from tests.vm.test_import import _upload


def test_vm_os_reaches_host_card_and_survives_repeat_import(auth_client, db_session):
    host = "release.example.test (192.0.2.21)"
    clean = "clean.example.test (192.0.2.22)"
    stream = io.StringIO()
    writer = csv.writer(stream, delimiter=";")
    writer.writerow(["@Host", "Host.OsName", "Host.OsVersion", "Host.@Vulners.CVEs"])
    writer.writerows([(host, "Debian", "", "CVE-2025-12345"), (host, "Debian", "12", "CVE-2025-12345"),
                      (clean, "Ubuntu", "22.04", "")])
    for _ in range(2):
        assert _upload(auth_client, "hosts.csv", stream.getvalue().encode())["status"] == "done"
        assert db_session.scalar(select(func.count()).select_from(VmHost)) == 1
        assert db_session.scalar(select(func.count()).select_from(VmHostCve)) == 1
    expected = {"release.example.test|192.0.2.21": "Debian 12", "clean.example.test|192.0.2.22": "Ubuntu 22.04"}
    observations = list(observations_from_vm(db_session))
    assert {row.source_key for row in observations} == set(expected)
    for row in observations:
        asset, _ = apply_observation(db_session, row)
        db_session.commit()
        detail = auth_client.get(f"/api/assets/assets/{asset.id}").json()
        assert detail["reported_os"] == {"source": "vm", "label": expected[row.source_key]}


def test_json_and_legacy_snapshot_versions(auth_client, db_session):
    current = {"host": "json.example.test", "os_name": "Linux", "os_version": "6.1", "cve": "CVE-2025-56789"}
    for expected in ("6.1", ""):
        assert _upload(auth_client, "hosts.json", json.dumps([current]).encode())["status"] == "done"
        observation, = observations_from_vm(db_session)
        assert observation.extra.get("os_version", "") == expected
        current.pop("os_version", None)


def test_vm_preserves_finding_os_and_uses_version_from_other_vm_inventory(auth_client, db_session):
    rows = [
        {"host": "repeat.example.test", "os_name": "Linux", "cve": "CVE-2025-12345"},
        {"host": "repeat.example.test", "os_name": "Debian 12", "cve": "CVE-2025-12346"},
        {"host": "packages.example.test", "os_name": "Linux", "cve": "CVE-2025-12345"},
    ]
    assert _upload(auth_client, "vm.json", json.dumps(rows).encode())["status"] == "done"
    now = dt.datetime.now(dt.UTC)
    db_session.add(VmPackageFeed(kind="unix", checked_at=now, collected_at=now))
    for host in ("repeat.example.test", "packages.example.test"):
        db_session.add(VmPackageHost(kind="unix", source_key=f"{host}|", hostname=host, ip="",
                                     os_name="Ubuntu 22.04", packages=[], changed_at=now))
    db_session.commit()
    assert set(db_session.scalars(select(VmHost.os_name))) == {"Linux"}
    expected = {"repeat.example.test|": "Debian 12", "packages.example.test|": "Ubuntu 22.04"}
    for row in observations_from_vm(db_session):
        assert row.os == "Linux"
        asset, _ = apply_observation(db_session, row)
        db_session.commit()
        card = auth_client.get(f"/api/assets/assets/{asset.id}").json()
        assert card["reported_os"] == {"source": "vm", "label": expected.pop(row.source_key)}
    assert not expected


def test_rhel_minor_version_reaches_lifecycle_identity(auth_client, db_session):
    row = {'host':'rhel.example.test','os_name':'rhel','os_version':'8.10','cve':'CVE-2025-56789'}
    assert _upload(auth_client,'rhel.json',json.dumps([row]).encode())['status']=='done'
    observation, = observations_from_vm(db_session)
    asset,_ = apply_observation(db_session,observation)
    db_session.commit()
    detail=auth_client.get(f'/api/assets/assets/{asset.id}').json()
    assert detail['reported_os']['label']=='rhel 8.10'
    assert detail['os_lifecycle']['identified_release']=='8.10'
    assert detail['os_lifecycle']['reason_code']=='catalog_unavailable'

import gzip
import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from api.modules.ad.models import AdFinding, AdSnapshot
from api.modules.ksc.models import KscChange, KscHost, KscPolicy, KscPolicyScope, KscSnapshot
from api.platform.change_analysis.directory import (
    coverage,
    global_journal_observations,
    journal_observations,
    observations,
)

ROOT = "DC=corp,DC=test"
OU = f"OU=Servers,{ROOT}"
GPO = f"CN={{101}},CN=Policies,CN=System,{ROOT}"
SID = "S-1-5-21-2-1001"
HOST = rf"CN=Web\, East,{OU}"


def archive(folder: Path, source: str, sid: int, raw):
    target = folder / source / f"{sid}.json.gz"
    target.parent.mkdir(exist_ok=True)
    with gzip.open(target, "wt", encoding="utf-8") as out:
        json.dump(raw, out)


def ad_export():
    return {
        "format": "stools-ad/1", "domain": {"dn": ROOT, "sid": "S-1-5-21-2"}, "collected_at": "2026-01-01T00:00:00Z",
        "objects": [
            {"class": "domainDNS", "dn": ROOT, "gpLink": f"[LDAP://{GPO};0]"},
            {"class": "organizationalUnit", "dn": OU, "gpLink": "", "gpOptions": 0},
            {"class": "groupPolicyContainer", "dn": GPO, "displayName": "Managed", "flags": 0},
            {"class": "computer", "sid": SID, "dn": HOST, "dNSHostName": "WEB.CORP.TEST.", "primaryGroupID": 515},
            {"class": "group", "dn": f"CN=Operators,{ROOT}", "sid": "S-1-5-21-2-1010", "name": "Operators", "member": [HOST]},
        ],
        "gpo": {GPO: {"audit": [], "registry": [], "gpp": [], "scripts": []}}, "sysvol": {},
    }


def test_ad_changes_and_incomplete_sections(tmp_path):
    def read(raw, n):
        archive(tmp_path, "ad", n, raw)
        return list(observations(None, "ad", AdSnapshot(id=n), tmp_path))

    raw = ad_export()
    base = read(raw, 1)
    key, _, aliases, old = base[0]
    assert key == "ad-sid:" + SID.lower() and aliases == [key, "host:web.corp.test"]
    assert old["ou"] == OU.lower() and old["groups"][0]["name"] == "Operators"
    assert old["primary_group"] == "S-1-5-21-2-515"
    assert old["policies"] == [{"id": GPO.lower(), "name": "Managed"}]
    assert coverage("ad", None, base) == []
    raw["objects"][4]["member"] = []
    raw["gpo"][GPO]["scripts"] = [{"scope": "Machine", "phase": "Startup", "command": "startup", "parameters": "private-value"}]
    new = read(raw, 2)[0][3]
    assert new["groups"] == [] and new["policy_content"] != old["policy_content"]
    assert "private-value" not in str(new)
    assert read(raw, 3)[0][3] == new

    raw["objects"][1]["gpOptions"] = 1
    assert read(raw, 4)[0][3]["policies"] == []
    raw["objects"][0]["gpLink"] = f"[LDAP://{GPO};2]"
    assert read(raw, 5)[0][3]["policies"] == old["policies"]
    del raw["objects"][4]["member"]
    raw["gpo"][GPO]["notes"] = ["file read failed"]
    incomplete = read(raw, 6)
    assert coverage("ad", None, incomplete) == ["groups", "policy_content"]
    del raw["objects"][1]["gpLink"]
    assert "policies" not in read(raw, 7)[0][3]
    raw = ad_export()
    del raw["sysvol"]
    assert "policy_content" not in read(raw, 8)[0][3]
    raw["objects"][0]["gpLink"] = "unreadable link"
    assert "policies" not in read(raw, 9)[0][3]


def ksc_export():
    return {
        "format": "stools-ksc/1", "server": {"name": "main", "collected_at": "2026-01-01T00:00:00Z"},
        "groups": [{"id": 1, "name": "A"}, {"id": 2, "name": "B"}],
        "hosts": [
            {"type": "params", "value": {"KLHST_WKS_HOSTNAME": "h1", "KLHST_WKS_GROUPID": 1, "KLHST_WKS_FQDN": "a.corp.test"}},
            {"KLHST_WKS_HOSTNAME": "h2", "KLHST_WKS_GROUPID": 2, "KLHST_WKS_FQDN": "192.0.2.1"},
        ],
        "effective_policies": {"1": [{"KLPOL_ID": 7, "KLPOL_DN": "Base"}], "2": []},
    }


def test_ksc_group_assignment_empty_missing_and_failed_scope(tmp_path):
    def read(raw, n):
        archive(tmp_path, "ksc", n, raw)
        return list(observations(None, "ksc", KscSnapshot(id=n, server_id=3), tmp_path))

    raw = ksc_export()
    first, other = read(raw, 1)
    assert first[0] == "ksc-id:3:h1" and first[2] == [first[0], "host:a.corp.test"]
    assert first[3] == {"management_group": {"id": 1, "name": "A"}, "policies": [{"id": 7, "name": "Base"}]}
    assert other[3]["policies"] == [] and other[2] == [other[0]]
    raw["hosts"][0]["value"]["KLHST_WKS_GROUPID"] = 2
    changed = read(raw, 2)[0][3]
    assert changed == {"management_group": {"id": 2, "name": "B"}, "policies": []}
    raw["server"]["warnings"] = ["политики группы 2: отказ"]
    assert "policies" not in read(raw, 3)[0][3]
    del raw["server"]["warnings"]
    del raw["effective_policies"]["2"]
    raw["hosts"][1]["KLHST_WKS_FQDN"] = "A.CORP.TEST."
    incomplete = read(raw, 4)
    assert coverage("ksc", None, incomplete) == ["policies"]
    assert all(len(r[2]) == 1 for r in incomplete)


def test_journal_compares_only_host_and_policy_retained_on_both_dates():
    engine = create_engine("sqlite://")
    KscChange.__table__.create(engine)
    with Session(engine) as db:
        for previous_id, kind, pid in ((8, "setting", 7), (8, "scope", 7), (8, "setting", 9), (6, "profile", 7)):
            db.add(KscChange(snapshot_id=10, prev_snapshot_id=previous_id, kind=kind, policy_id=pid,
                             action="changed", before_json='"private"', after_json='"another-private"'))
        db.flush()
        fields = {"policies": [{"id": 7, "name": "Base"}]}
        before = {"one": fields, "moved": {"policies": []}, "missing": {}}
        after = dict.fromkeys(["one", "moved", "missing", "new-host"], fields)
        results = list(journal_observations(db, 8, 10, before, after))
        assert len(results) == 1
        key, field, old, new = results[0]
        assert (key, field) == ("one", "policy_journal")
        assert old == [{"id": 7, "name": "Base", "snapshot_id": 8}]
        assert new == [{"id": 7, "name": "Base", "snapshot_id": 10, "changes": {"setting": {"changed": 1}}}]


def test_missing_archive(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(observations(None, "ksc", KscSnapshot(id=8, server_id=3), tmp_path))


def test_saved_ksc_rows_and_global_journal_without_archives(tmp_path):
    engine = create_engine("sqlite://")
    for model in (KscHost, KscPolicy, KscPolicyScope, KscChange):
        model.__table__.create(engine)
    with Session(engine) as db:
        for sid in (8, 10):
            db.add_all([
                KscHost(snapshot_id=sid, host_id="h1", fqdn="a.corp.test", group_id=1, group_path="A"),
                KscHost(snapshot_id=sid, host_id="h2", group_id=2, group_path="B"),
                KscPolicy(snapshot_id=sid, policy_id=7, name="Base", active=True),
                KscPolicyScope(snapshot_id=sid, group_id=1, group_path="A", policy_id=7),
            ])
        for pid, kind, path in ((7, "setting", "private path"), (7, "scope", "A"), (7, "scope", "B"),
                                (9, "profile", ""), (9, "profile", "")):
            db.add(KscChange(snapshot_id=10, prev_snapshot_id=8, policy_id=pid, policy_name=f"P{pid}",
                             kind=kind, action="changed", path=path, before_json='"secret"'))
        db.flush()
        snapshot = KscSnapshot(id=10, server_id=3)
        first, second = list(observations(db, "ksc", snapshot, tmp_path))
        assert first == ("ksc-id:3:h1", "a.corp.test", ["ksc-id:3:h1", "host:a.corp.test"],
                         {"management_group": {"id": 1, "name": "A"}, "policies": [{"id": 7, "name": "Base"}]})
        assert second[3] == {"management_group": {"id": 2, "name": "B"}}
        base, unscoped = list(global_journal_observations(db, 8, snapshot))
        assert base[:4] == ("ksc-policy:3:7", "Base", [], "policy_journal")
        assert base[5]["changes"] == {"scope": {"changed": 1}, "setting": {"changed": 1}}
        assert unscoped[0] == "ksc-policy:3:9" and unscoped[5]["changes"] == {"profile": {"changed": 2}}
        assert "private" not in str(base) and "secret" not in str(base)


def test_saved_ad_findings_distinguish_computers_from_trustees(tmp_path):
    engine = create_engine("sqlite://")
    AdFinding.__table__.create(engine)
    with Session(engine) as db:
        for check, sid, dn in (("ObsoleteOs", SID, HOST), ("ComputerPasswordAge", SID, HOST),
                               ("DcOwner", "S-1-5-21-2-888", HOST)):
            db.add(AdFinding(snapshot_id=9, check=check, identity_sid=sid, identity="Web", target=dn,
                             key=check, severity="Low", severity_original="Low"))
        db.flush()
        rows = list(observations(db, "ad", AdSnapshot(id=9), tmp_path))
        key = "ad-sid:" + SID.lower()
        assert rows == [(key, "Web", [key], {"ou": OU.lower()})]
        assert coverage("ad", None, rows) == ["groups", "policies", "policy_content"]

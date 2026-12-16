"""Render both representations exclusively from one published, read-only snapshot."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from datetime import date
from typing import Any

from api.modules.vm.core.priority import AssetContext, priority_policy, priority_score
from api.modules.vm.core.risk import level
from api.modules.vm.models import VmCve
from api.modules.vm.services.irp_feed_build import CVE, digest
from api.modules.vm.services.risk_view import cve_inputs, risk_view
from api.modules.vm.services.settings import VmSettings

Record = dict[str, Any]


def _component(item: Record) -> Record:
    return {
        "product": item["package"][:250],
        "installed_version": (item.get("installed_version") or "")[:150] or None,
        "fixed_version": (item.get("fixed_version") or "")[:150] or None,
        "evidence": f"SBOM / {item['bulletin']}"[:500],
    }


def _context(cve: str, data: Record, primary: Record, settings: VmSettings, refs: Record) -> Record:
    # Freeze all reference inputs, including the distinction between absent and unloaded KEV.
    for field in ("published", "kev_added", "kev_due"):
        if data[field]:
            data[field] = date.fromisoformat(data[field])
    model = VmCve(cve_id=cve, **{**data, "kev": bool(data["kev"])})
    inputs = cve_inputs(model, kev_loaded="kev" in refs)
    ctx = AssetContext(primary["criticality"], primary["internet_access"], primary["confidential_data"])
    score = priority_score(inputs, ctx)
    view = risk_view(score, settings, primary["risk"], primary["risk_raw"])
    view["stored_model_version"] = None
    reasons = [b["source"] for b in view["blocks"].values()] + [r["label"] for r in view["rules"]]
    description = data.pop("description") or ""
    data["nvd_url"] = f"https://nvd.nist.gov/vuln/detail/{cve}"
    data["published_at"] = data.pop("published")
    data["references_loaded_at"] = refs
    return {
        "risk_view": view,
        "floor": view["floor"],
        "reasons": reasons,
        "missing": view["missing"],
        "cve_context": data,
        "vector": None,
        "description": description[:16000],
        "description_truncated": len(description) > 16000,
        "service_exposed": None,
    }


class Snapshot:
    def __init__(self, cache: sqlite3.Connection) -> None:
        self.db = cache
        header, policy = cache.execute("SELECT header,policy FROM metadata").fetchone()
        self.header = json.loads(header)
        self.policy = json.loads(policy)
        if self.policy["model"] != priority_policy():
            raise ValueError("Risk model changed")
        self.settings = VmSettings(threshold=self.policy["threshold"])
        self.policy_hash = digest(self.policy)
        self.hosts: dict[int, Record] = {}
        self.assets: dict[int, tuple[str, Record]] = {}

    def coverage(self, after: int, limit: int) -> Iterator[tuple[int, Record]]:
        for seq, row in self.db.execute(
            "SELECT seq,data FROM coverage WHERE seq>? ORDER BY seq LIMIT ?", (after, limit)
        ):
            yield seq, json.loads(row)

    def findings(self, after: int, cve: str, limit: int) -> Iterator[tuple[int, str, Record]]:
        for a, code, evidence in self.db.execute(
            "SELECT a,c,evidence FROM pairs WHERE (a,c)>(?,?) ORDER BY a,c LIMIT ?", (after, cve, limit)
        ):
            yield a, code, self._render(a, code, evidence, False)

    def detail(self, key: str) -> Record | None:
        prefix, _, cve = key.partition(".")
        if not CVE.fullmatch(cve) or len(prefix) != 64:
            return None
        row = self.db.execute(
            """SELECT p.a,p.evidence FROM assets s JOIN pairs p ON p.a=s.a
                                 WHERE s.prefix=? AND p.c=?""",
            (prefix, cve),
        ).fetchone()
        return self._render(row[0], cve, row[1], True) if row else None

    def _render(self, aid: int, cve: str, evidence: str, detail: bool) -> Record:
        if aid not in self.assets:
            prefix, data = self.db.execute("SELECT prefix,data FROM assets WHERE a=?", (aid,)).fetchone()
            self.assets[aid] = prefix, json.loads(data)
        prefix, asset = self.assets[aid]
        key = f"{prefix}.{cve}"
        (raw,) = self.db.execute("SELECT summary FROM cves WHERE c=?", (cve,)).fetchone()
        summary = json.loads(raw)
        extra = {
            kind: json.loads(data)
            for kind, data in self.db.execute("SELECT kind,data FROM extras WHERE a=? AND c=?", (aid, cve))
        }
        scores = json.loads(evidence)
        suppressed = "sbom" in extra and all(h > 0 for h, _, _ in scores)
        if suppressed:
            scores.append([-aid, *extra["sbom"]])
        rows = []
        for h, risk, raw_risk in scores:
            if h not in self.hosts:
                self.hosts[h] = json.loads(self.db.execute("SELECT data FROM hosts WHERE h=?", (h,)).fetchone()[0])
            host = self.hosts[h]
            state = extra.get(str(h), {})
            shadow = suppressed and h < 0
            rows.append(
                dict(
                    host,
                    risk=risk,
                    risk_raw=raw_risk,
                    scored=not shadow,
                    status=state.get("status", "new") if not shadow else None,
                    risk_until=state.get("risk_until") if not shadow else None,
                    due_date=state.get("due_date") if not shadow else None,
                    first_seen_at=state.get("first_seen_at") if not shadow else None,
                    last_seen_at=None,
                )
            )
        rows.sort(key=lambda r: (not r["scored"], -r["risk"], r["source"] != "vm", r["source_key"]))
        primary = rows[0]
        statuses = {r["status"] for r in rows if r["scored"]}
        deadlines = {r["risk_until"] for r in rows if r["scored"]}
        status = primary["status"] if len(statuses) == 1 else "mixed"
        packages = extra.get("packages", []) if "sbom" in extra else []
        # Importing an identical file again is not a new scan. Do not hash transient database host IDs.
        fingerprint = [dict(r, observed_at=None) if r["source"] == "vm" else r for r in rows]
        revision = digest([key, asset, fingerprint, packages, summary.pop("fingerprint"), self.policy_hash])
        result: Record = {
            "key": key,
            "revision": revision,
            "evidence": rows,
            "cve": cve,
            "sources": sorted({r["source"] for r in rows}),
            "asset_id": asset["asset_id"],
            "mapping": asset["mapping"],
            "published": asset["published"],
        }
        if not packages:
            result["components_unknown_reason"] = (
                "scanner_has_no_package_link" if "sbom" not in extra else "confirmed_package_unavailable"
            )
        if detail:
            (full,) = self.db.execute("SELECT data FROM cves WHERE c=?", (cve,)).fetchone()
            result.update(_context(cve, json.loads(full), primary, self.settings, self.policy["references"]))
            result.update(status="ok", finding_status=status, asset=asset)
            if packages:
                result["components"] = packages
            return result
        score = primary["risk"]
        result.update(
            summary,
            host=primary["host"],
            ip=primary["ip"],
            fqdn=asset["fqdn"],
            addresses=asset["addresses"],
            source=primary["source"],
            status=status,
            risk=score,
            level=level(score, self.settings.weights.levels),
            observed_at=primary["observed_at"],
            time_source=primary["time_source"],
            risk_until=primary["risk_until"] if status == "risk_accepted" and len(deadlines) == 1 else None,
            model_version=self.policy["model"]["version"],
            stored_model_version=None,
            criticality=primary["criticality"],
            zone=(primary["zone"] or "")[:120] or None,
            zone_marked=primary["zone_marked"],
            internet_access=primary["internet_access"],
            confidential_data=primary["confidential_data"],
            os=(primary["os"] or asset["os"] or "")[:200] or None,
        )
        if packages:
            result.update(
                components=[_component(p) for p in packages[:100]],
                component_count=len(packages),
                components_truncated=len(packages) > 100,
            )
        return result

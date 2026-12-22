"""Compare stored web observations at the same requested page and final URL."""

from collections import Counter
from urllib.parse import urlsplit

from sqlalchemy import select

from api.modules.assets.external_scan_models import ExternalScanImport as ScanImport
from api.modules.assets.external_scan_models import ExternalScanResult as Result
from api.modules.assets.services.external_collection import redirect_domain
from api.modules.radar.technology_catalog import _name, _proofs, _version

from .radar import _bounded

_STATUS = {
    "completed": "Завершён",
    "partial": "Неполный",
    "skipped": "Пропущен",
    "aborted": "Прерван",
}
_TLS = {
    "issuer": "Издатель",
    "not_after_utc": "Действует до",
    "sha256_fingerprint": "SHA-256",
    "verification_status": "Проверка TLS",
}


def _url(value):
    if not redirect_domain(value):
        return None
    parsed = urlsplit(value)
    return _bounded(parsed._replace(query="", fragment="").geturl())


def _technologies(page):
    technologies = {}
    for item in page.get("technologies", []):
        name = _name(item.get("name"))
        key = name.casefold()
        if not key or key == "hsts":
            continue
        _, versions = technologies.setdefault(key, (_bounded(name), set()))
        candidates = [item.get("version")]
        for field in ("versions", "version_conflicts"):
            if isinstance(item.get(field), list):
                candidates.extend(item[field])
        proofs, _ = _proofs(item)
        candidates.extend(proofs)
        versions.update(_bounded(v, 90) for raw in candidates if (v := _version(raw)))
    return technologies


def _certificate(page):
    tls = page.get("tls") or {}
    legacy = tls.get("certificate")
    if isinstance(legacy, dict):
        tls = {**legacy, **tls}
    return {caption: _bounded(tls[key]) for key, caption in _TLS.items()
            if isinstance(tls.get(key), str) and tls[key].strip()}


def _complete(page):
    return (page["scan_status"] == "completed" and not page.get("errors") and not page.get("skip_reason")
            and page["http"].get("status_code") == 200 and bool(redirect_domain(page.get("final_url"))))


def projection(db, ref):
    row = db.execute(select(Result.domain, Result.data, ScanImport.metadata_json["manifest"]["scanner_sha256"])
                     .join(ScanImport, Result.import_id == ScanImport.id)
                     .where(Result.id == ref.id, Result.target == ref.scope, ScanImport.digest == ref.token)).one_or_none()
    if row is None:
        raise FileNotFoundError()
    return report_projection(*row)


def report_projection(domain, site, scanner):
    pages = [site, *site.get("pages", [])]
    counts = Counter(page["target"] for page in pages)
    complete = all(_complete(page) for page in pages) and max(counts.values()) == 1
    notes = [] if complete else ["Неполный сбор. Исчезновение технологий не оценивалось"]
    children = sorted(url for page in pages[1:] if (url := _url(page["target"])))
    rows = {}
    for page in pages:
        target = page["target"]
        if counts[target] != 1:
            continue
        final = page.get("final_url")
        state = _STATUS.get(page["scan_status"], "Статус неизвестен")
        if page["scan_status"] == "completed" and not _complete(page):
            state = _STATUS["partial"]
        redirects = page["http"].get("redirects")
        hops = [_url(hop.get("to_url")) for hop in redirects if isinstance(hop, dict)] if isinstance(redirects, list) else []
        rows[target] = {
            "domain": domain, "final": final, "status": state, "code": page["http"].get("status_code"),
            "complete": complete, "scanner": scanner, "tls": _certificate(page), "tech": _technologies(page),
            "redirects": [url for url in hops if url],
            "pages": children if page is site else [],
        }
    return rows, notes


def _page_changes(old, new):
    for key, field in (("status", "Состояние сбора"), ("code", "Код HTTP"), ("pages", "Обследованные страницы")):
        if old[key] != new[key] and old[key] is not None and new[key] is not None:
            yield field, old[key], new[key]

    complete = old["complete"] and new["complete"]
    if old["redirects"] != new["redirects"] and (complete or old["redirects"] and new["redirects"]):
        yield "Цепочка перенаправлений", old["redirects"], new["redirects"]
    if old["final"] != new["final"]:
        # A redirect can switch applications without changing anything on either site.
        before, after = _url(old["final"]), _url(new["final"])
        if before and after and before != after and old["redirects"] == new["redirects"]:
            yield "Конечная страница", before, after
        return
    if not redirect_domain(old["final"]):
        return

    tls = old["tls"].keys() & new["tls"].keys()
    changed = sorted(key for key in tls if old["tls"][key] != new["tls"][key])
    if changed:
        yield "Сертификат TLS", {key: old["tls"][key] for key in changed}, {key: new["tls"][key] for key in changed}
    if old["code"] != 200 or new["code"] != 200:
        return
    for key in sorted(old["tech"].keys() | new["tech"].keys()):
        before, after = old["tech"].get(key), new["tech"].get(key)
        name = (after or before)[0]
        if not before or not after:
            if not complete:
                continue
            same_scanner = old["scanner"] and old["scanner"] == new["scanner"]
            if after:
                field = "Обнаружена технология" if same_scanner else "Обнаружена другим комплектом"
            elif same_scanner:
                field = "Технология больше не обнаружена"
            else:
                continue
            value = sorted((after or before)[1]) or ["Версия неизвестна"]
            yield f"{field} · {name}", value if before else None, value if after else None
        elif before[1] != after[1] and complete:
            yield f"Версии · {name}", sorted(before[1]) or ["Версия неизвестна"], sorted(after[1]) or ["Версия неизвестна"]


def changes(previous, current):
    for target in sorted(previous.keys() & current.keys()):
        old, new = previous[target], current[target]
        label = _url(target) or new["domain"]
        final = _url(new["final"])
        if final and final != label and old["final"] == new["final"]:
            label += " → " + final
        for field, before, after in _page_changes(old, new):
            yield new["domain"], label, (), field, before, after

"""Снимок состава пилота и однозначные связи в пределах одного запуска SIEM."""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy import case, func, or_, select
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.orm import Session

from api.hosts import validate_host
from api.modules.assets.core.matching import normalize_fqdn, normalize_ip
from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services.assets import load_settings as asset_settings
from api.modules.vm.core.mpvm import ConnectionLike, MpVmClient, MpVmError, make_client
from api.modules.vm.core.sources import iter_csv_records
from api.modules.vm.services.settings import load_settings as vm_settings

_PILOT_LIMIT = 100
_DC = (
    select(AssetObservation.id)
    .where(
        AssetObservation.asset_id == Asset.id,
        AssetObservation.source == "ad",
        AssetObservation.gone_at.is_(None),
        AssetObservation.extra["dc"].as_boolean().is_(True),
    )
    .exists()
)


def _card(asset: Asset, dc: bool) -> dict[str, Any]:
    ip = normalize_ip(asset.ip)
    return {
        "id": asset.id,
        "name": asset.name,
        "os": asset.os,
        "dc": dc,
        "fqdn": normalize_fqdn(asset.fqdn) or normalize_fqdn(asset.name),
        "ip": ip,
        "ips": list(dict[str, Any].fromkeys(filter(None, [ip, *asset.preserved_ips]))),
        "seen_at": asset.last_seen.isoformat() if asset.last_seen else "",
        "uuid": "",
    }


def candidates(db: Session, q: str, limit: int = 50) -> list[dict[str, Any]]:
    """Приоритет контроллеров из AD и Windows Server, включая активы без событий."""
    query = select(Asset, _DC).where(Asset.merged_into.is_(None))
    if term := q.strip():
        query = query.where(
            or_(
                *(
                    col.icontains(term, autoescape=True)
                    for col in (Asset.name, Asset.fqdn, Asset.ip, Asset.os)
                )
            )
        )
    priority = case((_DC, 0), (Asset.os.ilike("%windows%server%"), 1), else_=2)
    query = query.order_by(priority, Asset.name, Asset.id).limit(min(_PILOT_LIMIT, max(limit, 0)))
    return [_card(asset, dc) for asset, dc in db.execute(query)]


def targets(db: Session, asset_ids: list[int]) -> list[dict[str, Any]]:
    """Сохранить порядок выбора, не добавлять исчезнувшие или объединённые активы."""
    if not asset_ids:
        return []
    cards = _snapshot(db, asset_ids)
    return [cards[key] for key in dict[str, Any].fromkeys(asset_ids) if key in cards]


def inventory(db: Session) -> list[dict[str, Any]]:
    """Только для явно выбранного режима всех источников."""
    return list(_snapshot(db, None).values())


def _snapshot(db: Session, ids: list[int] | None) -> dict[int, dict[str, Any]]:
    query = select(Asset, _DC).where(Asset.merged_into.is_(None))
    obs = AssetObservation
    observations = (
        select(obs.asset_id, obs.ip, obs.ips, obs.seen_at, obs.gone_at)
        .join(Asset, Asset.id == obs.asset_id)
        .where(Asset.merged_into.is_(None))
    )
    if ids is not None:
        query = query.where(Asset.id.in_(ids))
        observations = observations.where(obs.asset_id.in_(ids))
    days = int(asset_settings(db)["stale_days"])
    cards = {asset.id: dict(_card(asset, dc), stale_days=days) for asset, dc in db.execute(query)}
    if not cards:
        return {}
    owners: dict[str, set[int]] = defaultdict(set)
    names: dict[str, set[int]] = defaultdict(set)
    for key, card in cards.items():
        names[card["fqdn"]].add(key)
        for ip in card["ips"]:
            owners[ip].add(key)
    for key, primary, ips, seen, gone in db.execute(observations):
        # Свежая запись AD без IP не продлевает срок действия старого адреса VM.
        stamps = cards[key].setdefault("ip_seen", {})
        for ip in filter(None, map(normalize_ip, [primary, *ips])):
            owners[ip].add(key)
            if gone is None:
                stamps[ip] = max(stamps.get(ip, ""), seen.isoformat())
                if ip not in cards[key]["ips"]:
                    cards[key]["ips"].append(ip)

    if ids is not None:
        # Узнать о коллизиях за пределами пилота, не включая эти активы в результат.
        addresses = {ip for card in cards.values() for ip in card["ips"]}
        outside = (Asset.merged_into.is_(None), Asset.id.not_in(ids))
        fqdn = func.lower(func.rtrim(Asset.fqdn, "."))
        for key, name in db.execute(
            select(Asset.id, fqdn).where(*outside, fqdn.in_(set(names) - {""}))
        ):
            names[name].add(key)
        if addresses:
            for key, primary, ips in (
                (Asset.id, Asset.ip, Asset.preserved_ips),
                (obs.asset_id, obs.ip, obs.ips),
            ):
                lookup = select(key, primary, ips)
                if key is obs.asset_id:
                    lookup = lookup.join(Asset, Asset.id == obs.asset_id)
                lookup = lookup.where(
                    *outside,
                    or_(primary.in_(addresses), ips.bool_op("?|")(array(sorted(addresses)))),
                )
                for owner, address, extras in db.execute(lookup):
                    for ip in addresses.intersection([address, *extras]):
                        owners[ip].add(owner)

    for card in cards.values():
        card["ambiguous_ips"] = [ip for ip in card["ips"] if len(owners[ip]) > 1]
        card["ambiguous_fqdn"] = bool(card["fqdn"] and len(names[card["fqdn"]]) > 1)
    return cards


def _uuid(value: str) -> str:
    try:
        uid = UUID(value.strip())
        return str(uid) if uid.int else ""
    except ValueError:
        return ""


def _fresh(card: dict[str, Any], ip: str, row: dict[str, Any]) -> bool:
    stamp = card.get("ip_seen", {}).get(ip) if "ip_seen" in card else card.get("seen_at")
    if not stamp:
        return False
    try:
        seen = dt.datetime.fromisoformat(stamp)
    except ValueError:
        return False
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=dt.UTC)
    instant = (
        row.get("last_ms") or row.get("first_ms") or dt.datetime.now(dt.UTC).timestamp() * 1000
    )
    return bool(abs(seen.timestamp() * 1000 - instant) <= card.get("stale_days", 30) * 86_400_000)


class Matcher:
    """Индексы принадлежат конкретному снимку и одной инсталляции MP."""

    def __init__(self, targets: list[dict[str, Any]]) -> None:
        self.cards = {card["id"]: card for card in targets}
        self.by_uuid: dict[str, set[int]] = defaultdict(set)
        self.by_name: dict[str, set[int]] = defaultdict(set)
        self.by_ip: dict[str, set[int]] = defaultdict(set)
        self.shared_ips: set[str] = set()
        self.shared_names: set[str] = set()
        for key, item in self.cards.items():
            if uid := _uuid(item.get("uuid") or ""):
                self.by_uuid[uid].add(key)
            if name := normalize_fqdn(item.get("fqdn") or ""):
                self.by_name[name].add(key)
                if item.get("ambiguous_fqdn"):
                    self.shared_names.add(name)
            self.shared_ips.update(item.get("ambiguous_ips", []))
            for value in [item.get("ip") or "", *item.get("ips", [])]:
                if address := normalize_ip(value):
                    self.by_ip[address].add(key)

    def match(self, row: dict[str, Any]) -> tuple[int | None, str]:
        uid = _uuid(row.get("uuid") or "")
        host = (row.get("host") or "").strip().lower().rstrip(".")
        name = normalize_fqdn(host)
        ip = normalize_ip(row.get("ip") or "")
        uuids = self.by_uuid.get(uid, set())
        names = self.by_name.get(name, set())
        addresses = self.by_ip.get(ip, set())
        if (
            ip in self.shared_ips
            or name in self.shared_names
            or any(len(keys) > 1 for keys in (uuids, names, addresses))
        ):
            return None, "ambiguous"
        owners = uuids | names | addresses
        if not owners:
            return None, "unmatched"
        if len(owners) > 1:
            return None, "conflict"
        key = next(iter(owners))
        card = self.cards[key]
        if row.get("uuid") and card.get("uuid") and not uuids:
            return None, "conflict"
        if name and card.get("fqdn") and not names:
            return None, "conflict"
        if host and not names and not normalize_ip(host):
            short = (card.get("fqdn") or card.get("name") or "").lower().split(".")[0]
            if short and short != host.split(".")[0]:
                return None, "conflict"
        if ip and not addresses and (card.get("ip") or card.get("ips")):
            return None, "conflict"
        if uuids:
            return key, "uuid"
        if names:
            return key, "fqdn"
        if not _fresh(card, ip, row):
            return None, "stale"
        return key, "ip"


_VM_COLUMNS = ("Host.@id", "Host.Fqdn", "Host.Hostname", "Host.IpAddress")


def _vm_filters(items: list[dict[str, Any]]) -> list[str]:
    conditions = set()
    for item in items:
        try:
            if name := normalize_fqdn(item.get("fqdn") or ""):
                conditions.add(f"Host.Fqdn = '{validate_host(name)}'")
            elif ip := normalize_ip(item.get("ip") or ""):
                short = validate_host(item.get("name") or "")
                conditions.add(
                    f"(Host.Hostname = '{short}' and Host.IpAddress = '{validate_host(ip)}')"
                )
        except ValueError:
            continue
    return sorted(conditions)


def _vm_rows(conn: ConnectionLike, conditions: list[str], cap: int) -> list[dict[str, Any]]:
    query = f"select({', '.join(_VM_COLUMNS)}) | filter({' or '.join(conditions)}) | limit({cap})"

    def check_size(size: int) -> None:
        if size > 512 * 1024:
            raise ValueError("VM CSV limit")

    with TemporaryDirectory() as tmp, make_client(conn, timeout=10) as http:
        path = Path(tmp) / "identity.csv"
        MpVmClient(conn, http).export_csv(query, path, on_bytes=check_size)
        with path.open(encoding="utf-8-sig", newline="") as stream:
            return list(iter_csv_records(stream, required=_VM_COLUMNS))


def enrich_vm(
    db: Session, targets: list[dict[str, Any]], siem_host: str
) -> tuple[list[dict[str, Any]], str]:
    """Отдельная малая выборка. Не меняет активы, ключи наблюдений и основной импорт."""
    if not targets or len(targets) > _PILOT_LIMIT:
        return targets, "Проверка UUID доступна для пилота до 100 активов."
    try:
        conn = vm_settings(db).connection
        if not conn.configured:
            return targets, "MP VM не настроен. Сверка UUID пропущена."
        if validate_host(conn.host).lower() != validate_host(siem_host).lower():
            return targets, "Адреса MP VM и SIEM различаются. Сверка UUID пропущена."
        conditions = _vm_filters(targets)
        if not conditions:
            return targets, "Для сверки UUID нужны FQDN либо имя и адрес."
        cap = min(conn.limit or _PILOT_LIMIT + 1, len(conditions) + 1)
        rows = _vm_rows(conn.unsealed(), conditions, cap)
        if len(rows) >= cap:
            return targets, "Достигнут лимит MP VM. Неполная выборка UUID отклонена."
    except (MpVmError, httpx.HTTPError, OSError, ValueError, RuntimeError, AttributeError):
        # В ошибках клиента могут присутствовать фрагменты ответа и адрес сервера.
        return targets, "Не удалось проверить Host.@id в MP VM. Сбор продолжен без сверки UUID."

    matcher = Matcher(targets)
    links: dict[int, set[str]] = defaultdict(set)
    owners: dict[str, set[int | None]] = defaultdict(set)
    for row in rows:
        uid = _uuid(row["Host.@id"])
        host = row["Host.Fqdn"].strip() or row["Host.Hostname"].strip()
        address = normalize_ip(row["Host.IpAddress"])
        key, basis = matcher.match({"host": host, "ip": address})
        owners[uid].add(key)
        if (
            key is not None
            and host
            and (basis == "fqdn" or (basis == "ip" and not normalize_ip(host)))
        ):
            links[key].add(uid)

    confirmed = {}
    for key, values in links.items():
        if len(values) == 1:
            uid = next(iter(values))
            if uid and len(owners[uid]) == 1:
                confirmed[key] = uid
    result = [dict(item, uuid=confirmed.get(item["id"], item.get("uuid", ""))) for item in targets]
    return (
        result,
        f"Найден Host.@id MP VM для {len(confirmed)} из {len(targets)} активов. Совпадение с SIEM проверяется по событиям.",
    )

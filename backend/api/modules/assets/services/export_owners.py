"""Owners shown on the host card, batched for a single page of the Assets export."""
from collections import defaultdict
from collections.abc import Collection

from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from api.modules.assets.models import AssetObservation, AssetUser, AssetUserHost
from api.modules.assets.services.user_views import collected_assets


def page_owners(db: Session, ids: Collection[int]) -> dict[int, dict[str, str]]:
    obs = AssetObservation
    fields, links = obs.extra["fields"], obs.extra["owners"]
    # InventoryFeedSummary selects the newest live nonempty observation separately for each role.
    roles = ("Primary owner", "Secondary owner")
    inventory: dict[tuple[int, str], tuple[str, int | None]] = {}
    for asset_id, primary, secondary, primary_link, secondary_link in db.execute(
        select(obs.asset_id, fields[roles[0]].as_string(), fields[roles[1]].as_string(),
               links[roles[0]], links[roles[1]])
        .where(obs.asset_id.in_(ids), obs.source == "inventoryfeed", obs.gone_at.is_(None))
        .order_by(obs.asset_id, obs.seen_at.desc().nulls_last(), obs.id.desc())
    ):
        for key, raw, link in (("primary_owner", primary, primary_link),
                               ("secondary_owner", secondary, secondary_link)):
            if raw and raw.strip() and (asset_id, key) not in inventory:
                uid = link.get("user_id") if isinstance(link, dict) else None
                inventory[asset_id, key] = (raw.strip(), uid if type(uid) is int else None)

    # The card resolves linked owners to their current AD name, including a merged account.
    linked_ids = {uid for _, uid in inventory.values() if uid is not None}
    names: dict[int, str] = {}
    if linked_ids:
        current = aliased(AssetUser)
        names = {uid: display or upn or sam for uid, display, upn, sam in db.execute(
            select(AssetUser.id, current.display_name, current.upn, current.sam)
            .join(current, current.id == func.coalesce(AssetUser.merged_into, AssetUser.id))
            .where(AssetUser.id.in_(linked_ids)))}
    owners: dict[int, dict[str, str]] = defaultdict(dict)
    for (asset_id, key), (raw, uid) in inventory.items():
        owners[asset_id][key] = (names.get(uid) if uid is not None else None) or raw

    # As on the card, KSC links are current only if users were collected on every live KSC observation.
    collected = collected_assets(db, ids)
    if collected:
        device: dict[int, list[str]] = defaultdict(list)
        for aid, uid, sam, display, domain in db.execute(
            select(AssetUserHost.asset_id, AssetUser.id, AssetUser.sam, AssetUser.display_name, AssetUser.domain)
            .join(AssetUser, AssetUser.id == AssetUserHost.user_id)
            .where(AssetUserHost.asset_id.in_(collected), AssetUserHost.source == "ksc",
                   AssetUserHost.kind == "owner", AssetUserHost.gone_at.is_(None), AssetUser.merged_into.is_(None))
            .order_by(AssetUserHost.asset_id, func.lower(AssetUser.sam), AssetUser.id)
        ):
            account = f"{domain}\\{sam}" if domain and sam and "\\" not in sam and "@" not in sam else sam
            label = f"{account} ({display})" if account and display and display != sam else account or display
            device[aid].append(label or f"пользователь #{uid}")
        for aid, labels in device.items():
            owners[aid]["device_owner"] = "; ".join(labels)
    return owners

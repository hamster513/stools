"""Product → versions → hosts from version summaries prepared during KSC import."""
from sqlalchemy import Integer, Numeric, String, and_, case, cast, column, func, literal, or_, select, true, tuple_
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from api.modules.assets.models import Asset, AssetObservation
from api.modules.ksc.models import KscHost, KscSnapshot
from api.modules.ksc.software_models import KscSoftwareCatalogVersion as CatalogVersion
from api.modules.vm.services.software import latest_snapshot_ids


def _catalog(product=None, *, version_op=None, version_value=None):
    v = CatalogVersion
    query = select(v.vendor_key, v.product_key, v.version, v.publisher, v.host_ids, v.snapshot_id).where(
        v.snapshot_id.in_(latest_snapshot_ids()))
    if product is not None:
        vendor_key, product_key = product
        query = query.where(v.vendor_key == vendor_key, v.product_key == product_key)
    return _version_range(query, v.version, version_op, version_value)


def _host_rows(versions):
    # Resolve live observations so a merge, unlink or disappearance updates counts immediately.
    ids = func.unnest(versions.c.host_ids).table_valued(column("id", Integer)).render_derived()
    source_key = cast(KscSnapshot.server_id, String) + ":" + KscHost.host_id
    host_key = case((Asset.id.is_not(None), literal("asset:") + cast(Asset.id, String)),
                    else_=literal("ksc:") + source_key)
    return select(versions.c.vendor_key, versions.c.product_key, versions.c.version, host_key.label("host_key"),
                  Asset.id.label("asset_id"), func.coalesce(func.nullif(Asset.name, ""),
                  func.nullif(KscHost.name, ""), KscHost.host_id).label("host_name"),
                  KscSnapshot.server_id, versions.c.snapshot_id, KscHost.host_id, KscSnapshot.collected_at
                  ).select_from(versions).join(ids, true()).join(KscHost, KscHost.id == ids.c.id).join(
        KscSnapshot, KscSnapshot.id == versions.c.snapshot_id).outerjoin(
        AssetObservation, and_(AssetObservation.source == "ksc", AssetObservation.source_key == source_key,
                               AssetObservation.gone_at.is_(None))).outerjoin(
        Asset, and_(Asset.id == AssetObservation.asset_id, Asset.merged_into.is_(None))).subquery()


def _page(db, query, limit, offset):
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    return {'total': total, 'items': [dict(row) for row in db.execute(query.limit(limit).offset(offset)).mappings()]}


def _version_key(value):
    # Guard the cast inside CASE: SQL may reorder independent WHERE predicates.
    # Numeric arrays compare components, with trailing zero components removed.
    return case((and_(func.length(value) <= 512, value.op('~')(r'^[0-9]+(\.[0-9]+)*$')),
                 cast(func.string_to_array(func.regexp_replace(value, r'(\.0+)+$', ''), '.'), ARRAY(Numeric))))


def _version_range(query, version, version_op, version_value):
    if version_op is None:
        return query
    left, right = _version_key(version), _version_key(literal(version_value))
    if version_op == 'eq':
        return query.where(left == right)
    return query.where(left > right if version_op == 'gt' else left < right)


def products(db: Session, q: str, limit: int, offset: int, *, version_op: str | None = None,
             version_value: str | None = None) -> dict:
    v = CatalogVersion
    matching = _catalog(version_op=version_op, version_value=version_value)
    if needle := q.strip():
        terms = func.unnest(v.search_terms).table_valued(column("term", String)).render_derived()
        term_match = select(1).select_from(terms).where(terms.c.term.icontains(needle, autoescape=True)).exists()
        # Search is product-wide, even when the version filter selects other installations.
        keys = select(v.vendor_key, v.product_key).where(v.snapshot_id.in_(latest_snapshot_ids()), or_(
            v.product_key.icontains(needle, autoescape=True), v.version.icontains(needle, autoescape=True), term_match))
        matching = matching.where(tuple_(v.vendor_key, v.product_key).in_(keys))

    versions = matching.cte("matching_versions").prefix_with("NOT MATERIALIZED")
    c = versions.c
    grouped = select(c.vendor_key, c.product_key, func.min(c.publisher).label("publisher"),
                     func.count(func.distinct(c.version)).label("version_count")).group_by(c.product_key, c.vendor_key)
    total = db.scalar(select(func.count()).select_from(grouped.subquery()))
    inventory_count = db.scalar(select(func.coalesce(func.sum(KscSnapshot.catalog_inventory_count), 0)).where(
        KscSnapshot.id.in_(latest_snapshot_ids())))
    if offset >= total:
        return {"total": total, "items": [], "inventory_count": inventory_count}

    page = grouped.order_by(c.product_key, c.vendor_key).limit(limit).offset(offset).cte("page")
    on_page = select(versions).join(page, and_(c.product_key == page.c.product_key,
                                               c.vendor_key == page.c.vendor_key)).subquery()
    h = _host_rows(on_page).c
    counts = select(h.vendor_key, h.product_key, func.count(func.distinct(h.host_key)).label("host_count")).group_by(
        h.product_key, h.vendor_key).subquery()
    rows = select(page, counts.c.host_count).join(counts, and_(page.c.product_key == counts.c.product_key,
        page.c.vendor_key == counts.c.vendor_key)).order_by(page.c.product_key, page.c.vendor_key)
    items = [dict(row) for row in db.execute(rows).mappings()]
    for item in items:
        item["name"] = "Без названия" if item["product_key"].startswith("@unnamed:") else item["product_key"].replace("_", " ")
    return {"total": total, "items": items, "inventory_count": inventory_count}


def versions(db: Session, vendor_key: str, product_key: str, limit: int, offset: int, *,
             version_op: str | None = None, version_value: str | None = None) -> dict:
    matching = _catalog((vendor_key, product_key), version_op=version_op, version_value=version_value)
    c = _host_rows(matching.subquery()).c
    query = select(c.version, func.count(func.distinct(c.host_key)).label('host_count')).group_by(c.version).order_by(c.version)
    return _page(db, query, limit, offset)


def hosts(db: Session, vendor_key: str, product_key: str, version: str | None, limit: int, offset: int, *,
          version_op: str | None = None, version_value: str | None = None) -> dict:
    matching = _catalog((vendor_key, product_key), version_op=version_op, version_value=version_value)
    if version is not None:
        matching = matching.where(CatalogVersion.version == version)
    c = _host_rows(matching.subquery()).c
    query = select(c.host_key, func.min(c.asset_id).label('asset_id'), func.min(c.host_name).label('name'),
                   func.array_agg(func.distinct(c.version)).label('versions'),
                   func.min(c.server_id).label('server_id'), func.min(c.snapshot_id).label('snapshot_id'),
                   func.min(c.host_id).label('host_id'), func.max(c.collected_at).label('collected_at'))
    result = _page(db, query.group_by(c.host_key).order_by(func.min(c.host_name), c.host_key), limit, offset)
    for item in result['items']:
        item['versions'].sort()
    return result

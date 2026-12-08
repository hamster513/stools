"""Активы — модуль STools.

Реестр хостов из VM, KSC, AD, DNS и RackTables: актив и наблюдения источников,
сети с зонами, расхождения между источниками. DNS, RackTables и синхронизация с
модулями — задачи модуля, их запускают вручную и планировщик платформы.
"""
from __future__ import annotations

from fastapi import APIRouter

from api.jobs import make_jobs_router
from api.modules.assets import data_status as data_status  # регистрирует провайдера свежести данных
from api.modules.assets import external_scan_models as external_scan_models
from api.modules.assets import models as models  # таблицы должны попасть в metadata
from api.modules.assets import topology_models as topology_models
from api.modules.assets.findings_adapter import ADAPTER as FINDINGS_ADAPTER
from api.modules.assets.models import AssetJob
from api.modules.assets.routers import (
    assets,
    container_images,
    dns,
    external_domains,
    groups,
    inventory_xlsx,
    inventoryfeed,
    logons,
    networks,
    overview,
    racktables,
    sbom,
    settings,
    software,
    users,
    zone_rules,
    zones,
)
from api.modules.assets.services.dns import schedule_handler as dns_schedule_handler
from api.modules.assets.services.inventoryfeed import schedule_handler as feed_schedule_handler
from api.modules.assets.services.racktables import schedule_handler as rt_schedule_handler
from api.modules.assets.services.sync import schedule_handler as sync_schedule_handler

# platform_schedule — цель внешних ключей DNS и RackTables, её модель должна быть в metadata.
from api.platform import scheduler as scheduler
from api.platform.findings.adapters import register_adapter

router = APIRouter(prefix="/api/assets", tags=["assets"])
# zone_rules — до networks: иначе `/networks/{network_id}` перехватит `/networks/zone-rules`.
for sub in (
    sbom.router,
    software.router,
    logons.router,
    container_images.router,
    external_domains.router,
    inventoryfeed.router,
    inventory_xlsx.router,
    assets.router, dns.router, groups.router, zone_rules.router, networks.router, overview.router, racktables.router, settings.router, users.router, zones.router,
    make_jobs_router(AssetJob, "assets"),
):
    router.include_router(sub)

scheduler.register_schedule_kind("assets", "dns", dns_schedule_handler)
scheduler.register_schedule_kind("assets", "rt", rt_schedule_handler)
scheduler.register_schedule_kind("assets", "inventoryfeed", feed_schedule_handler)
scheduler.register_schedule_kind("assets", "sync", sync_schedule_handler)
register_adapter(FINDINGS_ADAPTER)

__all__ = ["router"]

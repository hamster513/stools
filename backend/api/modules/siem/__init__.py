"""SIEM Rules Analyzer — модуль STools: анализ базы знаний MaxPatrol SIEM.

Роутеры модуля знают только свой хвост пути (`/snapshots`, `/findings`, …);
префикс модуля задаётся здесь один раз, чтобы адрес модуля нельзя было
перепутать в отдельном файле.
"""
from __future__ import annotations

from fastapi import APIRouter

from api.modules.attack.layers import register_layer
from api.modules.siem import data_status as data_status  # регистрирует провайдера свежести данных
from api.modules.siem.findings_adapter import ADAPTER as FINDINGS_ADAPTER
from api.modules.siem.hunting import (
    models as _hunting_models,  # noqa: F401 — таблицы Threat Hunting в Base.metadata
)
from api.modules.siem.hunting.attack_layer import TH_LAYER
from api.modules.siem.hunting.dispatcher import dispatch_handler, nightly_handler
from api.modules.siem.hunting.findings_adapter import TH_ADAPTER, keys_by_filter
from api.modules.siem.monitoring.service import start as start_monitoring
from api.modules.siem.routers import (
    attack,
    clones,
    divergences,
    findings,
    graph,
    jobs,
    kb,
    logons,
    profile,
    rules,
    settings,
    snapshots,
    tables,
)

# Под другим именем: `hunting` в этом пакете — подпакет с моделями и сервисами, имя нельзя занимать.
from api.modules.siem.routers.hunting import router as hunting_router
from api.modules.siem.routers.monitoring import router as monitoring_router
from api.modules.siem.services.attack_layer import LAYER as ATTACK_LAYER
from api.platform import scheduler
from api.platform.findings.adapters import register_adapter, register_bulk_filter
from api.platform.sync_jobs import scheduled

router = APIRouter(prefix="/api/siem")
for sub in (
    attack.router,
    clones.router,
    divergences.router,
    findings.router,
    graph.router,
    hunting_router,
    jobs.router,
    logons.router,
    monitoring_router,
    kb.router,
    profile.router,
    rules.router,
    settings.router,
    snapshots.router,
    tables.router,
):
    router.include_router(sub)

# Покрытие правилами — слой платформенной матрицы: модуль знает про
# `attack`, `attack` про модули — нет.
register_layer(ATTACK_LAYER)
# Ханты с техникой — второй слой покрытия того же модуля.
register_layer(TH_LAYER)
register_adapter(FINDINGS_ADAPTER)
# Находки Threat Hunting — отдельный модуль статусов (`siem_th`): своя область и свои ключи.
register_adapter(TH_ADAPTER)
register_bulk_filter(TH_ADAPTER.module, keys_by_filter)
# Ночной прогон заводит задачу; диспетчер очереди работает в тике (без своей задачи).
scheduler.register_schedule_kind("siem", "kb_collect", scheduled(kb.start_kb_collect))
scheduler.register_schedule_kind("siem", "th_nightly", nightly_handler)
scheduler.register_schedule_kind("siem", "th_dispatch", dispatch_handler, jobless=True)

from api.modules.siem.logons.service import start_import as start_logons_import

scheduler.register_schedule_kind("siem", "logons", scheduled(start_logons_import))
scheduler.register_schedule_kind("siem", "sources", scheduled(start_monitoring))

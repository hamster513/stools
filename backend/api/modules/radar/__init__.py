"""Радар: внешние наблюдения и конфигурационные пути до приложений."""
from api.modules.radar import models as models
from api.modules.radar.application_findings import RadarFindings
from api.modules.radar.application_router import router as application_router
from api.modules.radar.domain_router import router as domain_router
from api.modules.radar.external_domains_router import router as external_domains_router
from api.modules.radar.nettrace_router import router as nettrace_api_router
from api.modules.radar.path_router import router as path_router
from api.modules.radar.routers import router
from api.modules.radar.scanfactory_router import router as scanfactory_router
from api.platform.findings.adapters import register_adapter

register_adapter(RadarFindings())
router.include_router(application_router)
router.include_router(scanfactory_router)
router.include_router(nettrace_api_router)
router.include_router(path_router)
router.include_router(domain_router)
router.include_router(external_domains_router)

__all__ = ['router']

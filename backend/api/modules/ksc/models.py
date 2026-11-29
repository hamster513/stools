"""Таблицы модуля KSC: сервер, подключения, снапшоты, хосты, находки, политики, задачи (статусы находок — api/platform/findings)."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from api.db.models import Base, _utcnow
from api.jobs import JobColumns
from api.modules.ksc import software_models  # noqa: F401


class KscServer(Base):
    __tablename__ = "ksc_server"

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Имя сервера из выгрузки (KLADMSRV_SERVER_HOSTNAME); аналог домена в AD.
    name: Mapped[str] = mapped_column(String(255), unique=True)
    version: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class KscConnection(Base):
    """Онлайн-подключение к Open API. Пароль зашифрован, как у AD-подключений (api/crypto.py)."""

    __tablename__ = "ksc_connection"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(255), default="")
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer, default=13299)
    username: Mapped[str] = mapped_column(String(255), default="")
    password: Mapped[str] = mapped_column(Text, default="")
    totp_secret: Mapped[str] = mapped_column(Text, default="", server_default="")
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    #: Внутренняя учётка KSC (internal="1") или доменная с именем домена.
    internal: Mapped[bool] = mapped_column(Boolean, default=True)
    domain: Mapped[str] = mapped_column(String(255), default="")
    server_id: Mapped[int | None] = mapped_column(ForeignKey("ksc_server.id", ondelete="SET NULL"), nullable=True)
    #: Не собирать содержимое политик (секция policy_contents) — файл заметно больше.
    skip_policy_contents: Mapped[bool] = mapped_column(Boolean, default=False)


class KscSnapshot(Base):
    __tablename__ = "ksc_snapshot"

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("ksc_server.id", ondelete="CASCADE"), index=True)
    collected_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    imported_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    #: file | online
    source: Mapped[str] = mapped_column(String(16))
    collector: Mapped[str] = mapped_column(String(255), default="")
    filename: Mapped[str] = mapped_column(String(255), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    hosts: Mapped[int] = mapped_column(Integer, default=0)
    findings: Mapped[int] = mapped_column(Integer, default=0)
    history_counts: Mapped[dict | None] = mapped_column(JSONB)
    catalog_inventory_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    #: {"checks": {code: {severity: n}}, "coverage": {...}}
    stats_json: Mapped[str] = mapped_column(Text, default="{}")
    analyzer_version: Mapped[str] = mapped_column(String(16), default="")
    #: Версия таблиц политик (services/policy_store.POLICY_STORE_VERSION), с которой они записаны; 0 — до её появления.
    policy_store_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")


class KscHost(Base):
    """Инвентарь снапшота: одна строка на хост KSC, для экрана хостов и карточек покрытия."""

    __tablename__ = "ksc_host"
    __table_args__ = (Index("ix_ksc_host_snapshot_host", "snapshot_id", "host_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(255), default="")
    fqdn: Mapped[str] = mapped_column(String(255), default="")
    domain: Mapped[str] = mapped_column(String(255), default="")
    group_path: Mapped[str] = mapped_column(String(1024), default="")
    #: KLHST_WKS_GROUPID; NULL — строки, записанные до появления столбца.
    group_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    os: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    agent_installed: Mapped[bool] = mapped_column(Boolean, default=False)
    agent_alive: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    agent_version: Mapped[str] = mapped_column(String(64), default="")
    product: Mapped[str] = mapped_column(String(255), default="")
    product_version: Mapped[str] = mapped_column(String(64), default="")
    #: none | off | on — из KLHST_WKS_STATUS и KLHST_WKS_RTP_STATE
    protection: Mapped[str] = mapped_column(String(8), default="none")
    rtp_state: Mapped[int] = mapped_column(Integer, default=0)
    bases_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_fullscan_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: ok | warning | critical
    status: Mapped[str] = mapped_column(String(16), default="ok")
    threats: Mapped[int] = mapped_column(Integer, default=0)
    unassigned: Mapped[bool] = mapped_column(Boolean, default=False)
    #: both | ksc_only | NULL — нет данных AD
    in_ad: Mapped[str | None] = mapped_column(String(16), nullable=True)
    components_json: Mapped[str] = mapped_column(Text, default="[]")
    #: {os_build, cpu_arch, vm_type, reboot_required, reboot_requested_at, reboot_reason, edr_status, managed_by_other_server,
    #: status_mask, status_text}; у строк, записанных до разбора причин статуса, последних двух ключей нет.
    extra_json: Mapped[str] = mapped_column(Text, default="{}")


class KscFinding(Base):
    __tablename__ = "ksc_finding"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(String(64), index=True)
    check: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    severity_original: Mapped[str] = mapped_column(String(16))
    #: Имя хоста; пусто для находок про группы и лицензии.
    host: Mapped[str] = mapped_column(String(255), default="")
    #: FQDN хоста (иначе имя в нижнем регистре) — по нему находки связываются с хостом.
    host_key: Mapped[str] = mapped_column(String(255), default="", index=True)
    #: Группа, политика, задача, лицензия.
    target: Mapped[str] = mapped_column(String(1024), default="")
    allowlisted: Mapped[bool] = mapped_column(Boolean, default=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}")


class KscPolicy(Base):
    """Политика снапшота (все политики выгрузки, включая агента и сервера) со счётчиками для списка."""

    __tablename__ = "ksc_policy"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(255), default="")
    product: Mapped[str] = mapped_column(String(64), default="")
    version: Mapped[str] = mapped_column(String(64), default="")
    #: Группа, в которой политика создана.
    group_id: Mapped[int] = mapped_column(Integer, default=0)
    group_path: Mapped[str] = mapped_column(String(1024), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    accept_parent: Mapped[bool] = mapped_column(Boolean, default=False)
    modified_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: Содержимое (секции настроек) есть в выгрузке.
    has_contents: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Содержимое есть, но часть секций не прочиталась (`errors` записи содержимого не пуст): оценка не бывает «нормальной»
    #: или «хорошей». У строк, записанных до появления признака, — False до пересчёта снапшота.
    contents_partial: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Для продукта есть извлекатель исключений и сетевых правил (core/policy_model.EXTRACTORS).
    described: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Групп, где действует (своя и наследники), и хостов прямо в них — из ksc_policy_scope.
    groups: Mapped[int] = mapped_column(Integer, default=0)
    hosts: Mapped[int] = mapped_column(Integer, default=0)
    #: NULL — профили не собраны.
    profiles: Mapped[int | None] = mapped_column(Integer, nullable=True)
    exclusions: Mapped[int] = mapped_column(Integer, default=0)
    net_rules: Mapped[int] = mapped_column(Integer, default=0)
    settings_total: Mapped[int] = mapped_column(Integer, default=0)
    #: Настроек (листьев `flat_settings`), распознанных словарём продукта; 0 — словаря нет.
    settings_known: Mapped[int] = mapped_column(Integer, default=0)


class KscPolicyScope(Base):
    """Где действует политика: строка на (группа, политика) из effective_policies."""

    __tablename__ = "ksc_policy_scope"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[int] = mapped_column(Integer, index=True)
    group_id: Mapped[int] = mapped_column(Integer, index=True)
    group_path: Mapped[str] = mapped_column(String(1024), default="")
    #: Политика создана в этой группе; False — унаследована.
    own: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Хостов прямо в группе (без подгрупп).
    hosts: Mapped[int] = mapped_column(Integer, default=0)


class KscProfile(Base):
    __tablename__ = "ksc_profile"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(255), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    #: С 0; профили не из списка приоритетов — в конец по имени.
    priority: Mapped[int] = mapped_column(Integer, default=0)
    #: Атрибуты профиля как пришли (KLSSPOL_PRF_ENABLED, EXPRESSION — условие активации).
    condition_json: Mapped[str] = mapped_column(Text, default="{}")
    settings: Mapped[int] = mapped_column(Integer, default=0)
    errors_json: Mapped[str] = mapped_column(Text, default="[]")


class KscExclusion(Base):
    __tablename__ = "ksc_exclusion"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[int] = mapped_column(Integer)
    #: Имя профиля; "" — сама политика.
    profile: Mapped[str] = mapped_column(String(255), default="")
    kind: Mapped[str] = mapped_column(String(32))
    value: Mapped[str] = mapped_column(Text, default="")
    components_json: Mapped[str] = mapped_column(Text, default="[]")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    comment: Mapped[str] = mapped_column(Text, default="")
    #: Коды рисков (core/exclusion_risks) по спискам настроек на момент импорта или пересчёта.
    risks_json: Mapped[str] = mapped_column(Text, default="[]")
    #: core/policy_model.exclusion_key — без политики и профиля, для поиска дублей.
    key: Mapped[str] = mapped_column(String(64), index=True)


class KscNetRule(Base):
    __tablename__ = "ksc_net_rule"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[int] = mapped_column(Integer)
    #: Имя профиля; "" — сама политика.
    profile: Mapped[str] = mapped_column(String(255), default="")
    #: Пакетное правило или сетевое правило программы.
    layer: Mapped[str] = mapped_column(String(16))
    position: Mapped[int] = mapped_column(Integer, default=0)
    name: Mapped[str] = mapped_column(String(255), default="")
    #: Подписи словами («по правилам программ», «исходящий (поток)») — до 32 символов.
    action: Mapped[str] = mapped_column(String(32), default="")
    direction: Mapped[str] = mapped_column(String(32), default="")
    protocol: Mapped[str] = mapped_column(String(32), default="")
    local_ports: Mapped[str] = mapped_column(String(255), default="")
    remote_ports: Mapped[str] = mapped_column(String(255), default="")
    addresses: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    #: core/policy_model.net_rule_key — без политики, профиля и позиции.
    key: Mapped[str] = mapped_column(String(64), index=True)
    #: Адреса структурой (core/policy_model.scope_to_json); None — строка записана до миграции, дозаполняется из выгрузки.
    scope_json: Mapped[str | None] = mapped_column(Text, nullable=True)


class KscPolicyFirewall(Base):
    """Сетевой экран и HIPS политики или профиля (core/policy_model.FirewallSettings): строка есть, только если есть секция HIPS
    или флаг компонента Firewall (`KLPRSS_Components`)."""

    __tablename__ = "ksc_policy_firewall"

    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[int] = mapped_column(Integer)
    #: Имя профиля; "" — сама политика.
    profile: Mapped[str] = mapped_column(String(255), default="")
    #: None — листа нет или значение не bool.
    enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    notify_only: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    hips_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    hips_notify_only: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    #: Флаги компонентов Firewall и HIPS из `KLPRSS_Components`; None — флага нет или значение не bool.
    component_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    hips_component_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    #: Группа доверия по умолчанию (`hips.defaultAppGroupId`); None — нет или не int.
    default_app_group: Mapped[int | None] = mapped_column(Integer, nullable=True)
    zones_json: Mapped[str] = mapped_column(Text, default="[]")
    app_groups_json: Mapped[str] = mapped_column(Text, default="[]")
    locks_json: Mapped[str] = mapped_column(Text, default="{}")


class KscChange(Base):
    """Журнал изменений политик относительно предыдущего снапшота сервера (заполняет журнал изменений)."""

    __tablename__ = "ksc_change"

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Снапшот, в котором изменение замечено.
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), index=True)
    prev_snapshot_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: policy | scope | profile | setting | net_rule | exclusion
    kind: Mapped[str] = mapped_column(String(16), index=True)
    #: added | removed | changed
    action: Mapped[str] = mapped_column(String(8))
    policy_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    policy_name: Mapped[str] = mapped_column(String(255), default="")
    profile: Mapped[str] = mapped_column(String(255), default="")
    section: Mapped[str] = mapped_column(String(255), default="")
    path: Mapped[str] = mapped_column(Text, default="")
    before_json: Mapped[str] = mapped_column(Text, default="null")
    after_json: Mapped[str] = mapped_column(Text, default="null")


class KscJob(JobColumns, Base):
    """kind: import_file | collect | reanalyze."""

    __tablename__ = "ksc_job"

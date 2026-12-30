"""Read-only ScanFactory project/hosts API and the latest imported IPv4 observations."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import delete, text
from sqlalchemy.orm import Session

from api.crypto import SecretUnreadable, decrypt, encrypt
from api.db.models import AppSetting
from api.jobs import JobCancelled, JobHandle
from api.modules.radar.observed_ports import Endpoint, collect_open_ports
from api.outbound_proxy import load_proxy
from api.platform.secret_fields import put_setting
from api.settings import get_settings
from kbaudit.outbound_http import client_options, proxy_error_message

CONFIG = 'radar.scanfactory.connection'
SNAPSHOT = 'radar.scanfactory.hosts'
HOST_LIMIT = 2000  # Limit in the vendor's download_reports example.
MAX_BYTES = 16 * 1024 * 1024


class ScanFactoryError(ValueError):
    pass


class ConnectionForm(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
    url: str = Field(default='', max_length=1024)
    project_id: UUID | None = None
    api_token: SecretStr | None = None
    clear_token: bool = False
    enabled: bool = False


def _origin(value: str) -> str:
    if not value:
        return ''
    try:
        parsed = urlsplit(value)
        if (parsed.scheme == 'https' and parsed.hostname and parsed.username is None
                and parsed.password is None and parsed.path in ('', '/', '/api', '/api/')
                and not any(c in value for c in ('?', '#', '\\'))
                and all(ord(c) > 32 and ord(c) != 127 for c in value)
                and (parsed.port is None or 0 < parsed.port <= 65535)):
            return str(httpx.URL('https://' + parsed.netloc)).rstrip('/')
    except (ValueError, httpx.InvalidURL):
        pass
    raise ScanFactoryError('Укажите HTTPS-адрес кабинета ScanFactory, например https://example.sf-cloud.ru/api/')


def _read(db: Session, key: str) -> dict[str, Any]:
    row = db.get(AppSetting, key, populate_existing=True)
    return json.loads(row.value_json) if row else {}


def _lock(db: Session) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('radar.scanfactory.connection'))"))


def view(db: Session) -> dict[str, Any]:
    cfg = _read(db, CONFIG)
    return {'url': cfg.get('url', ''), 'project_id': cfg.get('project_id', ''),
            'enabled': bool(cfg.get('enabled')), 'api_token_set': bool(cfg.get('token_encrypted')),
            'generation': cfg.get('generation', 0)}


def save(db: Session, form: ConnectionForm, actor: str) -> None:
    url = _origin(form.url.strip())
    token = form.api_token.get_secret_value().strip() if form.api_token else ''
    if token:
        token = re.sub(r'^Bearer\s+', '', token, flags=re.IGNORECASE)
        if not re.fullmatch(r'[A-Za-z0-9._~+/\-]+=*', token) or len(token) > 16384 or token.lower() == 'bearer':
            raise ScanFactoryError('Неверный формат токена ScanFactory')
        if form.clear_token:
            raise ScanFactoryError('Выберите замену или удаление токена')
        if not get_settings().session_secret:
            raise ScanFactoryError('Не настроен ключ шифрования STools')
    _lock(db)
    old = _read(db, CONFIG)
    sealed = old.get('token_encrypted', '')
    if sealed and old.get('url') != url and not (token or form.clear_token):
        raise ScanFactoryError('Для смены адреса введите токен заново или удалите прежний')
    if token or form.clear_token:
        sealed = encrypt(token)
    project = str(form.project_id) if form.project_id else ''
    if form.enabled and not (url and project and sealed):
        raise ScanFactoryError('Для подключения нужны адрес, UUID проекта и токен')
    cfg = {'url': url, 'project_id': project, 'enabled': form.enabled, 'token_encrypted': sealed}
    if all(old.get(k) == v for k, v in cfg.items()):
        return
    cfg['generation'] = old.get('generation', 0) + 1
    db.execute(delete(AppSetting).where(AppSetting.key == SNAPSHOT))
    put_setting(db, CONFIG, json.dumps(cfg), actor)


def connection(db: Session) -> dict[str, Any]:
    cfg = _read(db, CONFIG)
    if not cfg.get('enabled') or not cfg.get('token_encrypted'):
        raise ScanFactoryError('Подключение ScanFactory выключено или не настроено')
    try:
        cfg['proxy'] = load_proxy(db).url_for('scanfactory')
    except ValueError as exc:
        raise ScanFactoryError(str(exc)) from None
    return cfg


def _get(client: httpx.Client, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    deadline = time.monotonic() + 45
    try:
        with client.stream('GET', path, params=params) as response:
            if response.status_code in (401, 403):
                raise ScanFactoryError('ScanFactory отклонил токен или доступ к проекту')
            if response.status_code == 429:
                raise ScanFactoryError('ScanFactory ограничил частоту запросов. Повторите позже')
            if response.status_code != 200:
                raise ScanFactoryError(f'ScanFactory вернул HTTP {response.status_code}')
            body = bytearray()
            for chunk in response.iter_bytes(chunk_size=65536):
                if time.monotonic() > deadline:
                    raise ScanFactoryError('Превышено время ожидания ответа ScanFactory')
                if len(body) + len(chunk) > MAX_BYTES:
                    raise ScanFactoryError('Ответ ScanFactory больше 16 МиБ')
                body.extend(chunk)
    except httpx.ProxyError as exc:
        raise ScanFactoryError(proxy_error_message(exc)) from None
    except httpx.HTTPError:
        raise ScanFactoryError('Не удалось получить ответ ScanFactory. Проверьте сеть и TLS') from None
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        raise ScanFactoryError('ScanFactory вернул некорректный JSON') from None
    if not isinstance(data, dict):
        raise ScanFactoryError('Неожиданный формат ответа ScanFactory')
    return data


def fetch(cfg: dict[str, Any], limit: int = HOST_LIMIT) -> dict[str, Any]:
    project = cfg['project_id']
    try:
        token = decrypt(cfg['token_encrypted'])
    except SecretUnreadable:
        raise ScanFactoryError('Не удалось расшифровать токен ScanFactory. Сохраните его заново') from None
    proxy = cfg.get('proxy')
    with httpx.Client(base_url=cfg['url'] + '/api/', timeout=20, follow_redirects=False,
                      **client_options(proxy, trust_env=False),
                      headers={'Authorization': 'Bearer ' + token}) as client:
        info = _get(client, f'projects/{project}')
        if not isinstance(info.get('name'), str) or not info['name'].strip() or info.get('id', info.get('_id', project)) != project:
            raise ScanFactoryError('Не удалось подтвердить выбранный проект ScanFactory')
        data = _get(client, 'hosts/', {'project_id': project, 'alive': 1, 'hidden': 0, 'limit': limit})
    items = data.get('items')
    if not isinstance(items, list) or len(items) > limit:
        raise ScanFactoryError('Неожиданный формат списка хостов ScanFactory')
    addresses: set[ipaddress.IPv4Address] = set()
    observations: dict[Endpoint, str | None] = {}
    for host in items:
        if not isinstance(host, dict) or not isinstance(host.get('ipv4'), str):
            raise ScanFactoryError('В записи хоста ScanFactory отсутствует IPv4')
        try:
            address = ipaddress.IPv4Address(host['ipv4'])
            addresses.add(address)
        except ValueError:
            raise ScanFactoryError('Запись хоста ScanFactory содержит некорректный IPv4') from None
        collect_open_ports(str(address), host, observations)
        if len(observations) > 100_000:
            raise ScanFactoryError('В проекте ScanFactory больше 100 000 открытых портов. Сузьте выборку проекта.')
    total = data.get('total')
    complete = (len(items) == total if type(total) is int else len(items) < limit)
    return {'project': info['name'][:256], 'ips': [str(ip) for ip in sorted(addresses)], 'complete': complete,
            'port_observations': [{'ip': ip, 'protocol': proto, 'port': port,
                                   **({'observed_at': stamp} if stamp else {})}
                                  for (ip, proto, port), stamp in sorted(observations.items())]}


def synchronize(db: Session, handle: JobHandle) -> dict[str, Any]:
    handle.stage('hosts', message='Загрузка активных хостов ScanFactory')
    cfg = connection(db)
    db.commit()
    result = fetch(cfg)
    if handle.cancelled():
        raise JobCancelled()
    _lock(db)
    if connection(db)['generation'] != cfg['generation']:
        raise ScanFactoryError('Настройки ScanFactory изменились во время загрузки. Повторите синхронизацию')
    result['imported_at'] = dt.datetime.now(dt.UTC).isoformat()
    put_setting(db, SNAPSHOT, json.dumps(result), None)
    return {'hosts': len(result['ips']), 'complete': result['complete']}


def host_snapshot(db: Session) -> dict[str, Any]:
    """The saved host list is readable independently of connection credentials."""
    return _read(db, SNAPSHOT)


def inventory(db: Session, query: str, offset: int, limit: int) -> dict[str, Any]:
    snapshot = host_snapshot(db)
    ips = snapshot.get('ips', [])
    matches = [ip for ip in ips if query in ip]
    return {'items': matches[offset:offset + limit], 'total': len(matches), 'hosts': len(ips),
            'project': snapshot.get('project'), 'imported_at': snapshot.get('imported_at'),
            'complete': snapshot.get('complete'), 'exact_match': query in ips,
            'open_port_count': len(snapshot.get('port_observations', []))}

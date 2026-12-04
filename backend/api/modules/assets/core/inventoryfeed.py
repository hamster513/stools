"""InventoryFeed contract and isolated Kerberos/ODBC process boundary."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

ROLES = ('PROD', 'DR', 'DEV', 'Test', 'UAT')
COLUMNS = ('HostName', 'Name', 'CIEbuild', 'OStype', 'Itemtype', 'PrimaryRole')
MAX_ROWS = 50000
MAX_BYTES = 16 * 1024 * 1024
DNS_NAME = re.compile(r'(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)+\Z')


class FeedError(Exception):
    """Only safe, local diagnostic messages cross the worker boundary."""


PREFIX_ERROR = ('Префиксы хостов: укажите от 1 до 128 значений. Допустимы латинские буквы, '
                'цифры и дефис, до 63 символов; первый символ — буква или цифра. Без % и _.')


def normalize_prefixes(values: list[str]) -> list[str]:
    prefixes = list(dict.fromkeys(value.strip() for value in values if value.strip()))
    if len(prefixes) > 128 or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,62}', p) for p in prefixes):
        raise ValueError(PREFIX_ERROR)
    return prefixes


class FeedIn(BaseModel):
    title: str = Field(default='', max_length=255)
    host: str
    port: int = Field(default=10400, ge=1, le=65535)
    database: str = Field(default='InventoryFeed', pattern=r'^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$')
    realm: str
    username: str = Field(max_length=255)
    password: str = Field(default='', max_length=1024, repr=False)
    kdc: str = ''
    verify_tls: bool = True
    enabled: bool = True
    host_prefixes: list[str] = Field(default_factory=list)

    @field_validator('host_prefixes')
    @classmethod
    def prefixes(cls, value: list[str]) -> list[str]:
        return normalize_prefixes(value)

    @field_validator('host', 'kdc', 'realm')
    @classmethod
    def dns_name(cls, value: str, info) -> str:
        value = value.strip().rstrip('.')
        if not value and info.field_name == 'kdc':
            return ''
        try:
            ipaddress.ip_address(value)
            is_address = True
        except ValueError:
            is_address = False
        if is_address or not DNS_NAME.fullmatch(value) or any(len(label) > 63 for label in value.split('.')):
            raise ValueError('Укажите полное DNS-имя, например sql.example.local')
        return value.upper() if info.field_name == 'realm' else value.lower()

    @field_validator('username')
    @classmethod
    def principal(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9.-]+', value):
            raise ValueError('Доменная учётка в формате user@example.local')
        user, realm = value.rsplit('@', 1)
        if not DNS_NAME.fullmatch(realm):
            raise ValueError('Укажите полный домен учётной записи')
        return f'{user}@{realm.upper()}'

    @field_validator('password')
    @classmethod
    def single_line(cls, value: str) -> str:
        if any(c in value for c in '\r\n\x00'):
            raise ValueError('Пароль не должен содержать перевод строки или NUL')
        return value


def query(limit: int, host_prefixes: list[str]) -> tuple[str, tuple[str, ...]]:
    # TOP is internal; every business filter is a bound parameter, never editable SQL.
    assert 1 <= limit <= MAX_ROWS + 1
    try:
        prefixes = normalize_prefixes(host_prefixes)
    except ValueError as exc:
        raise FeedError(PREFIX_ERROR) from exc
    if not prefixes:
        raise FeedError(PREFIX_ERROR)
    names = ' OR '.join(f'{field} LIKE ?' for field in ('HostName', 'Name') for _ in prefixes)
    sql = (f"SELECT TOP ({limit}) {', '.join(COLUMNS)} FROM dbo.vi_ServersForITSecFeed "
           f"WHERE PrimaryRole IN ({','.join('?' for _ in ROLES)}) AND CIEbuild <> ? "
           f"AND ({names}) ORDER BY HostName, Name, CIEbuild, OStype, Itemtype, PrimaryRole")
    return sql, (*ROLES, 'N/A', *(f'{p}%' for _ in range(2) for p in prefixes))


def connection_string(cfg: FeedIn) -> str:
    return (f'DRIVER={{ODBC Driver 18 for SQL Server}};SERVER=tcp:{cfg.host},{cfg.port};'
            f'DATABASE={cfg.database};Trusted_Connection=yes;Encrypt=yes;'
            f'TrustServerCertificate={"no" if cfg.verify_tls else "yes"};')


def fetch(cfg: FeedIn, mode: Literal['check', 'preview', 'import'],
          checkpoint: Callable[[], None] = lambda: None) -> dict:
    """No process-global Kerberos environment or connection pool in the API worker."""
    with tempfile.TemporaryDirectory(prefix='stools-inventoryfeed-') as directory:
        env = os.environ.copy()
        env.pop('KRB5_TRACE', None)
        env['KRB5_CONFIG'] = str(Path(directory) / 'krb5.conf')
        env['KRB5CCNAME'] = f'FILE:{directory}/ticket'
        data = json.dumps({'config': cfg.model_dump(), 'mode': mode}).encode()
        try:
            proc = subprocess.Popen([sys.executable, '-m', 'api.modules.assets.core.inventoryfeed_worker'], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        except OSError:
            raise FeedError('Не удалось запустить процесс InventoryFeed') from None
        deadline = time.monotonic() + 180
        try:
            while True:
                checkpoint()
                if time.monotonic() >= deadline:
                    raise FeedError('Превышено время подключения или чтения InventoryFeed (180 с)')
                try:
                    out, _ = proc.communicate(input=data, timeout=0.5)
                    break
                except subprocess.TimeoutExpired:
                    data = None
            if proc.returncode != 0 or len(out) > MAX_BYTES:
                raise FeedError('Процесс InventoryFeed завершился без полного результата')
            result = json.loads(out)
            if result.get('error'):
                raise FeedError(result['error'])
            return result
        except (ValueError, KeyError):
            raise FeedError('Неверный ответ процесса InventoryFeed') from None
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    proc.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.communicate()

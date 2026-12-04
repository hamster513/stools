"""One connection and one ticket cache per process; stdout is a bounded JSON result."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from api.modules.assets.core.inventoryfeed import (
    COLUMNS,
    MAX_BYTES,
    MAX_ROWS,
    FeedError,
    FeedIn,
    connection_string,
    query,
)


def kerberos_error(error: bytes) -> str:
    # Do not expose kinit output, usernames, KDC messages or secrets to logs/API.
    error = error.lower()
    if b'preauthentication failed' in error or b'password incorrect' in error:
        return 'Kerberos: неверный пароль доменной учётной записи'
    if b'client not found' in error:
        return 'Kerberos: учётная запись не найдена в домене'
    if b'clock skew' in error:
        return 'Kerberos: проверьте синхронизацию времени с контроллером домена'
    return 'Kerberos: билет не получен; проверьте realm, UPN, DNS и доступность KDC'


def collect(payload: dict) -> dict:
    cfg = FeedIn.model_validate(payload['config'])
    mode = payload['mode']
    limit = {'check': 1, 'preview': 50, 'import': MAX_ROWS}[mode]
    try:
        sql, params = query(limit+1, cfg.host_prefixes)
    except FeedError as exc:
        return {'error': str(exc)}
    realm = f'\n[realms]\n {cfg.realm} = {{\n  kdc = {cfg.kdc}\n }}\n' if cfg.kdc else ''
    Path(os.environ['KRB5_CONFIG']).write_text(
        f'[libdefaults]\n default_realm = {cfg.realm}\n dns_lookup_kdc = true\n rdns = false\n dns_canonicalize_hostname = false\n forwardable = false\n'+realm)
    try:
        auth = subprocess.run(['kinit', '-E', '-l', '10m', cfg.username], input=(cfg.password+'\n').encode(),
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=25, check=False)
    except FileNotFoundError:
        return {'error': 'В образе API отсутствует kinit (Kerberos)'}
    except subprocess.TimeoutExpired:
        return {'error': 'Kerberos: таймаут обращения к контроллеру домена'}
    if auth.returncode:
        return {'error': kerberos_error(auth.stderr)}
    try:
        import pyodbc
    except ImportError:
        return {'error': 'В образе API отсутствует pyodbc'}
    pyodbc.pooling = False
    if 'ODBC Driver 18 for SQL Server' not in pyodbc.drivers():
        return {'error': 'В образе API отсутствует Microsoft ODBC Driver 18'}
    try:
        conn = pyodbc.connect(connection_string(cfg), timeout=20, autocommit=False)
    except pyodbc.Error:
        return {'error': 'SQL: билет Kerberos получен, подключение не установлено. Проверьте FQDN, порт, SPN MSSQLSvc, TLS и права входа в БД'}
    try:
        conn.timeout = 45
        cursor = conn.cursor()
        cursor.execute(sql, params)
        rows, size = [], 0
        for raw in cursor:
            row = {key: '' if value is None else str(value).strip() for key, value in zip(COLUMNS, raw, strict=True)}
            if any(len(value) > 2048 for value in row.values()):
                return {'error': 'InventoryFeed: значение поля длиннее 2048 символов; импорт остановлен'}
            size += len(json.dumps(row).encode()) + 2
            if size > MAX_BYTES - 1024:
                return {'error': 'InventoryFeed: превышен размер выгрузки; импорт остановлен без изменений'}
            rows.append(row)
        if len(rows) > limit and mode == 'import':
            return {'error': f'InventoryFeed: более {MAX_ROWS} строк; импорт остановлен без изменений'}
        return {'rows': rows[:limit], 'truncated': len(rows) > limit, 'authentication': 'Kerberos'}
    except pyodbc.Error:
        return {'error': 'SQL: подключение установлено, SELECT не выполнен. Проверьте право SELECT на dbo.vi_ServersForITSecFeed, поля и таймаут запроса'}
    finally:
        conn.rollback()
        conn.close()


if __name__ == '__main__':
    try:
        result = collect(json.load(sys.stdin))
    except Exception:  # noqa: BLE001 — external-process boundary must not print credentials in a traceback
        result = {'error': 'InventoryFeed: внутренняя ошибка чтения; данные не импортированы'}
    print(json.dumps(result))

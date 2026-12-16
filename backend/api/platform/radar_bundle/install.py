"""Stage data in a private PostgreSQL schema and publish one pointer at commit."""

import datetime as dt
import gzip
import hashlib
import json
import os
import re
import shutil
import tempfile
import uuid
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.orm import Session

from .archive import NATIVE, PACKAGE_ID, REVISIONS, RHEL_REVISION, encoded
from .errors import BundleError

ACTIVE = "diagnostics.radar.active"
IMPORT_LOCK = 731419369
VIEWS = ("vm_sbom_risk_host", "vm_risk_host", "vm_risk_host_cve")
IDENTIFIER = re.compile("[a-z_][a-z0-9_]*")


def ident(name):
    if not IDENTIFIER.fullmatch(name):
        raise BundleError("Недопустимое имя в схеме таблиц.")
    return '"' + name + '"'


def revision(db):
    versions = list(db.scalars(text("SELECT version_num FROM public.alembic_version ORDER BY version_num LIMIT 3")))
    if len(versions) != 1 or versions[0] not in REVISIONS:
        raise BundleError("Версия схемы STools не поддерживается. Сверьте ревизию Alembic с инструкцией.")
    return versions[0]


def _pointer(db):
    raw = db.scalar(text("SELECT value_json FROM public.app_setting WHERE key=:key LIMIT 1"), {"key": ACTIVE})
    value = json.loads(raw) if raw else {"package_id": None, "previous": None}
    if (not isinstance(value, dict) or set(value) != {"package_id", "previous"}
            or any(v is not None and (not isinstance(v, str) or not PACKAGE_ID.fullmatch(v)) for v in value.values())):
        raise BundleError("Некорректный указатель активного среза на стенде.")
    return value


def _activate(db, package_id, previous):
    # Queue dispatch uses the same lock to claim a step. No connector may start
    # between the idle check and the transaction that publishes diagnostics.
    from api.platform.sync_queue.worker import DISPATCH_LOCK

    db.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": DISPATCH_LOCK})
    if db.scalar(text("SELECT 1 FROM public.platform_sync_step WHERE module='radar' "
                      "AND status IN ('starting','running') LIMIT 1")):
        raise BundleError("На стенде выполняется задача Радара. Повторите после её завершения.")
    db.execute(text("""
        INSERT INTO public.app_setting(key,value_json,updated_at,updated_by)
        VALUES (:key,:value,now(),'radar-bundle')
        ON CONFLICT (key) DO UPDATE SET value_json=EXCLUDED.value_json,updated_at=now(),updated_by=EXCLUDED.updated_by
    """), {"key": ACTIVE, "value": json.dumps({"package_id": package_id, "previous": previous})})


def _confirmation(db, data_dir, digest, current):
    identity = db.execute(text("SELECT current_database(), oid FROM pg_catalog.pg_database "
                               "WHERE datname=current_database() LIMIT 1")).one()
    system_id = db.scalar(text("SELECT CASE WHEN has_function_privilege('pg_catalog.pg_control_system()', 'EXECUTE') "
                               "THEN (pg_catalog.pg_control_system()).system_identifier END"))
    volume = os.stat(data_dir)
    return hashlib.sha256(encoded([digest, current, *identity, system_id, volume.st_dev, volume.st_ino])).hexdigest()[:24]


def _schema(package_id):
    if not isinstance(package_id, str) or not PACKAGE_ID.fullmatch(package_id):
        raise BundleError("Некорректная ссылка на поколение.")
    return "stools_radar_" + package_id


def _existing(db, schema):
    exists = db.scalar(text("SELECT to_regnamespace(:s) IS NOT NULL"), {"s": schema})
    if not exists:
        return None
    found = db.scalar(text("SELECT to_regclass(:name) IS NOT NULL"), {"name": schema + "._bundle_meta"})
    if not found:
        raise BundleError("Имя схемы уже занято. Существующая схема сохранена.")
    return db.scalar(text(f'SELECT digest FROM {ident(schema)}."_bundle_meta" LIMIT 1'))


def _scope(db, schema):
    db.execute(text(f"SET LOCAL search_path TO pg_catalog, {ident(schema)}, pg_temp"))


def _create_schema(db, schema):
    from .selection import SHADOW_TABLES, TABLES

    tables = sorted((set(TABLES) | set(SHADOW_TABLES)) - set(VIEWS))
    db.execute(text(f"CREATE SCHEMA {ident(schema)}"))
    db.execute(text(f"REVOKE ALL ON SCHEMA {ident(schema)} FROM PUBLIC"))
    local_tables = set(db.scalars(text("""
        SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname='public' AND tablename=ANY(:names)
    """), {"names": tables}))
    for name in tables:
        if name not in local_tables:
            raise BundleError("На стенде отсутствует таблица " + name + ". Обновите API и БД стенда.")
        # No public sequence defaults, FKs, triggers, permissions or RLS policies are inherited.
        db.execute(text(f"CREATE TABLE {ident(schema)}.{ident(name)} "
                        f"(LIKE public.{ident(name)} INCLUDING GENERATED INCLUDING CONSTRAINTS INCLUDING INDEXES)"))

    db.execute(text("SET LOCAL search_path TO pg_catalog, public, pg_temp"))
    definitions = {v: db.scalar(text("SELECT pg_get_viewdef(to_regclass(:v), false)"), {"v": "public." + v}) for v in VIEWS}
    _scope(db, schema)
    for name, definition in definitions.items():
        if definition is None:
            raise BundleError("На стенде отсутствует представление " + name + ".")
        db.execute(text(f"CREATE VIEW {ident(schema)}.{ident(name)} AS " + definition.replace("public.", ident(schema) + ".")))
    cross = db.scalar(text("""
        SELECT 1 FROM pg_catalog.pg_rewrite r
        JOIN pg_catalog.pg_class v ON v.oid=r.ev_class JOIN pg_catalog.pg_namespace n ON n.oid=v.relnamespace
        JOIN pg_catalog.pg_depend d ON d.classid='pg_rewrite'::regclass AND d.objid=r.oid
        JOIN pg_catalog.pg_class base ON d.refclassid='pg_class'::regclass AND base.oid=d.refobjid
        WHERE n.nspname=:s AND v.relkind='v' AND base.relnamespace<>v.relnamespace LIMIT 1
    """), {"s": schema})
    if cross:
        raise BundleError("Представление среза ссылается на данные другой схемы.")
    return {name: {c for c in columns} for name, columns in db.execute(text("""
        SELECT table_name,array_agg(column_name::text ORDER BY ordinal_position)
        FROM information_schema.columns WHERE table_schema=:s AND is_generated='NEVER' GROUP BY table_name
    """), {"s": schema})}


def _foreign_keys(db, schema, tables):
    rows = db.execute(text("""
        SELECT t.relname,p.relname,
               ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(num,pos)
                     JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=k.num ORDER BY pos),
               ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(num,pos)
                     JOIN pg_attribute a ON a.attrelid=p.oid AND a.attnum=k.num ORDER BY pos)
        FROM pg_constraint c JOIN pg_class t ON c.conrelid=t.oid JOIN pg_class p ON c.confrelid=p.oid
        WHERE c.contype='f' AND t.relnamespace='public'::regnamespace AND p.relnamespace='public'::regnamespace
          AND t.relname=ANY(:tables) AND p.relname=ANY(:tables)
    """), {"tables": list(tables)})
    for child, parent, fk, pk in rows:
        left = ", ".join(map(ident, fk))
        right = ", ".join(map(ident, pk))
        db.execute(text(f"ALTER TABLE {ident(schema)}.{ident(child)} ADD FOREIGN KEY ({left}) "
                        f"REFERENCES {ident(schema)}.{ident(parent)} ({right})"))


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _files_root(data_dir):
    root = Path(data_dir) / "radar-diagnostics"
    root.mkdir(mode=0o700, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise BundleError("Некорректный каталог файлов диагностических срезов.")
    return root


def _write_native(stage, module, snapshot_id, value):
    folder = stage / module
    folder.mkdir(mode=0o700, exist_ok=True)
    with (folder / f"{snapshot_id}.json.gz").open("xb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
            compressed.write(encoded(value))
            compressed.write(b"\n")
        raw.flush()
        os.fsync(raw.fileno())


def _check_files(folder, members):
    if folder.is_symlink() or not folder.is_dir():
        raise BundleError("Отсутствует каталог файлов опубликованного среза.")
    expected_files = set()
    for name, meta in members.items():
        native = NATIVE.fullmatch(name)
        if not native:
            raise BundleError("Неизвестная запись в списке файлов поколения.")
        module, number = native.groups()
        path = folder / module / (number + ".json.gz")
        if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
            raise BundleError("Отсутствует файловый снимок среза.")
        expected_files.add(path)
        size = 0
        digest = hashlib.sha256()
        with gzip.open(path, "rb") as f:
            while block := f.read(min(1024**2, meta["bytes"] - size + 1)):
                size += len(block)
                if size > meta["bytes"]:
                    raise BundleError("Файл поколения превышает проверенный размер.")
                digest.update(block)
        if size != meta["bytes"] or digest.hexdigest() != meta["sha256"]:
            raise BundleError("Не совпала контрольная сумма сохранённого файлового снимка.")
    actual = {p for p in folder.rglob("*") if p.is_file() or p.is_symlink()}
    if actual != expected_files:
        raise BundleError("Неожиданные файлы в каталоге поколения.")


def _load(db, schema, bundle, stage):
    from .selection import _search_text, topology

    columns = _create_schema(db, schema)
    statements = {}

    def insert(name, rows):
        if (name == "asset_os_lifecycle_release" and bundle.manifest["revision"] != RHEL_REVISION
                and "support_options" in columns[name]):
            for row in rows:
                row.setdefault("support_options", {})
        keys = tuple(sorted(rows[0]))
        if not keys or not set(keys) <= columns[name] or any(set(row) != set(keys) for row in rows):
            raise BundleError("Несовместимые столбцы таблицы " + name + ".")
        cache_key = (name, keys)
        if cache_key not in statements:
            names = ", ".join(map(ident, keys))
            relation = ident(schema) + "." + ident(name)
            statements[cache_key] = text(f"INSERT INTO {relation} ({names}) SELECT {names} "
                                         f"FROM jsonb_populate_recordset(NULL::{relation}, CAST(:batch AS jsonb))")
        db.execute(statements[cache_key], {"batch": encoded(rows).decode()})

    bundle.consume(insert, lambda module, snapshot_id, value: _write_native(stage, module, snapshot_id, value))
    for filename, entry in bundle.native_members.items():
        module, number = NATIVE.fullmatch(filename).groups()
        db.execute(text(f"UPDATE {ident(module + '_snapshot')} SET sha256=:digest WHERE id=:id"),
                   {"digest": entry["sha256"], "id": int(number)})
    _foreign_keys(db, schema, columns)
    latest = db.execute(text("SELECT s.id,d.document FROM radar_server s JOIN radar_snapshot d "
                             "ON d.id=s.latest_snapshot_id AND d.server_id=s.id ORDER BY s.id"),
                        execution_options={"yield_per": 100})
    for server_id, document in latest:
        db.execute(text("UPDATE radar_server SET search_text=:terms WHERE id=:id"),
                   {"terms": _search_text(document), "id": server_id})
    as_of = dt.date.fromisoformat(bundle.manifest["as_of"])
    db.info["radar_as_of"] = as_of
    actual = topology(db, stage, None)
    if actual != bundle.manifest["topology"]:
        raise BundleError("Топология после импорта отличается от источника. Переключение отменено.")
    db.execute(text(f'CREATE TABLE {ident(schema)}."_bundle_meta" (digest text PRIMARY KEY, as_of date NOT NULL, native_files jsonb NOT NULL)'))
    db.execute(text(f'INSERT INTO {ident(schema)}."_bundle_meta" VALUES (:digest,:as_of,CAST(:files AS jsonb))'),
               {"digest": bundle.digest, "as_of": as_of, "files": encoded(bundle.native_members).decode()})


def _target_revision(db, source_revision):
    target = revision(db)
    if target == RHEL_REVISION or target == "2fd6abd79f61" and source_revision != RHEL_REVISION:
        return
    raise BundleError("Обновите схему стенда до ревизии 90e7f203ac41 перед импортом.")


def preview(engine, data_dir, bundle):
    from .selection import RADAR

    # Exiting this session rolls back the temporary schema and all its rows.
    # The active pointer and the API's data volume are never written here.
    with Session(engine) as db:
        db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
        _target_revision(db, bundle.manifest["revision"])
        pointer = _pointer(db)
        current = pointer["package_id"]
        schema = ident(_schema(current)) if current else "public"
        current_rows = {table: db.scalar(text(f"SELECT count(*) FROM {schema}.{ident(table)}")) for table in RADAR}
        package_id = bundle.manifest["package_id"]
        existing = _existing(db, _schema(package_id))
        if existing is not None:
            if existing != bundle.digest:
                raise BundleError("Идентификатор поколения уже принадлежит другому пакету.")
            bundle.consume()
            _check_files(Path(data_dir) / "radar-diagnostics" / package_id, bundle.native_members)
        else:
            with tempfile.TemporaryDirectory(prefix="stools-radar-preview-") as stage:
                _load(db, _schema(uuid.uuid4().hex), bundle, Path(stage))
                _check_files(Path(stage), bundle.native_members)
        confirmation = _confirmation(db, data_dir, bundle.digest, current)
        db.rollback()
    return {"package_id": bundle.manifest["package_id"], "current": current, "apply": confirmation,
            "tables": {table: bundle.manifest["members"][name]["records"] for name, table in bundle.table_members.items()},
            "current_radar_rows": current_rows, "topology_verified": True,
            "native": sum(k.startswith("native/") for k in bundle.manifest["members"])}


def install(engine, data_dir, bundle, confirmation):
    package_id = bundle.manifest["package_id"]
    schema = _schema(package_id)
    with Session(engine) as db, db.begin():
        db.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": IMPORT_LOCK})
        _target_revision(db, bundle.manifest["revision"])
        current = _pointer(db)["package_id"]
        existing = _existing(db, schema)
        if existing is not None and existing != bundle.digest:
            raise BundleError("Идентификатор поколения уже принадлежит другому пакету.")
        if confirmation != _confirmation(db, data_dir, bundle.digest, current):
            # A retry with the original token is safe only when it has no side effects.
            previous = _pointer(db)["previous"]
            if current != package_id or confirmation != _confirmation(db, data_dir, bundle.digest, previous):
                raise BundleError("Архив или активный набор изменился. Повторите предпросмотр.")
        root = _files_root(data_dir)
        final = root / package_id
        if existing is not None:
            bundle.consume()
            _check_files(final, bundle.native_members)
        else:
            stage = Path(tempfile.mkdtemp(prefix=".incoming-", dir=root))
            try:
                _load(db, schema, bundle, stage)
                _check_files(stage, bundle.native_members)
                if final.exists() or final.is_symlink():
                    # Recover an atomic rename that survived a failed/unknown SQL commit.
                    _check_files(final, bundle.native_members)
                else:
                    for module in ("ad", "ksc"):
                        if (stage / module).is_dir():
                            _sync_dir(stage / module)
                    _sync_dir(stage)
                    stage.rename(final)
                    _sync_dir(root)
            finally:
                if stage.exists():
                    shutil.rmtree(stage)
        if current != package_id:
            _activate(db, package_id, current)
    return {"package_id": package_id, "status": "already_active" if current == package_id else "activated"}


def rollback(engine, data_dir, expected):
    with Session(engine) as db, db.begin():
        db.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": IMPORT_LOCK})
        pointer = _pointer(db)
        current, previous = pointer["package_id"], pointer["previous"]
        if current is None or current != expected:
            raise BundleError("Активный срез отличается от указанного для отката.")
        if previous:
            schema = _schema(previous)
            if not _existing(db, schema):
                raise BundleError("Предыдущее поколение недоступно.")
            members = db.scalar(text(f'SELECT native_files FROM {ident(schema)}."_bundle_meta" LIMIT 1'))
            _check_files(Path(data_dir) / "radar-diagnostics" / previous, members)
        _activate(db, previous, current)
    return {"package_id": previous, "status": "restored"}

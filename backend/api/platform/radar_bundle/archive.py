"""Data-only ZIP format. A row is accepted only after the keyless privacy check."""

import datetime as dt
import hashlib
import itertools
import json
import re
import stat
import struct
import uuid
import zipfile
from dataclasses import dataclass

from .errors import BundleError

FORMAT = "stools.radar-slice/1"
RHEL_REVISION = "90e7f203ac41"
REVISIONS = {"7e85036c9a42", "2fd6abd79f61", RHEL_REVISION}
PACKAGE_ID = re.compile("[a-f0-9]{32}")
DIGEST = re.compile("[a-f0-9]{64}")
NATIVE = re.compile(r"native/(ad|ksc)/([1-9][0-9]{0,18})\.json")
MAX_MEMBERS = 100_000
MAX_DIRECTORY = 24 * 1024**2
MAX_MANIFEST = 16 * 1024**2


@dataclass(frozen=True)
class Limits:
    total: int = 64 * 1024**3
    record: int = 256 * 1024**2


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise BundleError("В JSON повторяется ключ.")
        result[key] = value
    return result


def _invalid_number(_):
    raise BundleError("В JSON недопустимое число.")


def decoded(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_number)
    except (UnicodeError, ValueError, RecursionError):
        raise BundleError("Некорректная запись JSON в пакете.") from None


def _nonnegative(value):
    return type(value) is int and value >= 0


def _digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def _valid_topology(value):
    from .topology_kinds import ALLOWED_KINDS, REQUIRED_KINDS

    return isinstance(value, dict) and REQUIRED_KINDS <= value.keys() <= ALLOWED_KINDS and all(
        isinstance(item, dict) and set(item) == {"count", "sha256"}
        and _nonnegative(item["count"]) and _digest(item["sha256"])
        for item in value.values()
    )


def _info(name):
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o600) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def _snapshot_reference(table, row, expected):
    if table not in {"ad_snapshot", "ksc_snapshot"}:
        return
    number = row.get("id")
    if type(number) is not int or number <= 0:
        raise BundleError("Некорректный ID обязательного файлового снимка.")
    name = f"native/{table.split('_', 1)[0]}/{number}.json"
    if name in expected or len(expected) >= MAX_MEMBERS or not NATIVE.fullmatch(name):
        raise BundleError("Некорректная или повторная ссылка на файловый снимок.")
    expected.add(name)


def write_bundle(output, selection, revision, topology, limits, *, as_of, package_id=None):
    from .privacy import verify_native, verify_row
    from .selection import TABLES

    if revision not in REVISIONS or not _valid_topology(topology):
        raise BundleError("Неподдерживаемая ревизия БД или набор контрольных показателей.")
    package_id = package_id or uuid.uuid4().hex
    if not PACKAGE_ID.fullmatch(package_id):
        raise BundleError("Некорректный идентификатор пакета.")
    members = {}
    total = 0
    seen = set()
    expected_native = set()
    masker = getattr(selection, "masker", None)
    initial_omissions = getattr(masker, "omitted_fields", 0)
    with zipfile.ZipFile(output, "w", allowZip64=True) as archive:
        def entry(name, records):
            nonlocal total
            if name in members or len(members) >= MAX_MEMBERS - 1:
                raise BundleError("Повтор раздела или слишком много разделов в выгрузке.")
            digest = hashlib.sha256()
            count = size = 0
            with archive.open(_info(name), "w", force_zip64=True) as stream:
                for record in records:
                    line = encoded(record) + b"\n"
                    total += len(line)
                    if len(line) > limits.record or total > limits.total:
                        raise BundleError("Размер выгрузки превышает указанный предел.")
                    count += 1
                    size += len(line)
                    digest.update(line)
                    stream.write(line)
            members[name] = {"bytes": size, "records": count, "sha256": digest.hexdigest()}

        def checked_rows(table, group):
            for _, row in group:
                verify_row(table, row)
                _snapshot_reference(table, row, expected_native)
                yield row

        for table, group in itertools.groupby(selection.rows(), key=lambda item: item[0]):
            if table not in TABLES or table in seen:
                raise BundleError("Неподдерживаемая или повторная таблица в выгрузке.")
            seen.add(table)

            entry(f"rows/{table}.ndjson", checked_rows(table, group))
        for table in sorted(set(TABLES) - seen):
            entry(f"rows/{table}.ndjson", ())
        for module, snapshot_id, document in selection.native():
            name = f"native/{module}/{snapshot_id}.json"
            if name not in expected_native:
                raise BundleError("Файловый снимок отсутствует в выбранных записях AD/KSC.")
            expected_native.remove(name)
            verify_native(module, document)
            entry(name, (document,))
        if expected_native:
            raise BundleError("В выгрузке отсутствует обязательный файловый снимок AD/KSC.")
        manifest = {"format": FORMAT, "package_id": package_id, "revision": revision, "members": members,
                    "created_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "as_of": as_of.isoformat(), "topology": topology,
                    "omitted_fields": getattr(masker, "omitted_fields", 0) - initial_omissions}
        data = encoded(manifest)
        if len(data) > MAX_MANIFEST or total + len(data) > limits.total:
            raise BundleError("Манифест или пакет превышает указанный предел.")
        archive.writestr(_info("manifest.json"), data)
    return manifest


def _check_directory(stream, limits):
    # Check the ZIP directory before zipfile allocates a ZipInfo for every entry.
    size = stream.seek(0, 2)
    if size < 22 or size > limits.total + MAX_DIRECTORY + 16 * MAX_MEMBERS:
        raise BundleError("Размер файла вне допустимого диапазона.")
    stream.seek(-22, 2)
    sig, disk, start, on_disk, count, length, offset, comment = struct.unpack("<4s4H2IH", stream.read(22))
    if sig != b"PK\x05\x06" or disk or start or on_disk != count or comment:
        raise BundleError("Требуется одиночный ZIP пакета Радара без комментария.")
    if count == 65535 or length == 0xffffffff or offset == 0xffffffff:
        if size < 98:
            raise BundleError("Повреждён каталог ZIP64.")
        stream.seek(-42, 2)
        sig, disk, position, disks = struct.unpack("<4sIQI", stream.read(20))
        if sig != b"PK\x06\x07" or disk or disks != 1 or position > size - 98:
            raise BundleError("Повреждён каталог ZIP64.")
        stream.seek(position)
        header = struct.unpack("<4sQ2H2I4Q", stream.read(56))
        if header[0] != b"PK\x06\x06" or header[4:6] != (0, 0) or header[6] != header[7]:
            raise BundleError("Некорректная структура ZIP64.")
        count, length, offset = header[-3:]
    if not 1 <= count <= MAX_MEMBERS or not 0 < length <= MAX_DIRECTORY or offset + length > size - 22:
        raise BundleError("Превышен предел каталога ZIP или неверно смещение.")
    return count


class Bundle:
    def __init__(self, stream, limits=None):
        from .selection import TABLES

        self.limits = limits or Limits()
        count = _check_directory(stream, self.limits)
        self.zip = zipfile.ZipFile(stream)
        try:
            infos = self.zip.infolist()
            self.table_members = {f"rows/{name}.ndjson": name for name in TABLES}
            names = {info.filename for info in infos}
            if len(infos) != count or len(names) != count or not self.table_members.keys() <= names or "manifest.json" not in names:
                raise BundleError("В архиве отсутствует обязательный раздел или повторяется имя.")
            if min(info.header_offset for info in infos) != 0:
                raise BundleError("В архиве обнаружены данные перед первым разделом.")
            if sum(info.file_size for info in infos) > self.limits.total:
                raise BundleError("Объём распакованных данных превышает предел.")
            for info in infos:
                kind = stat.S_IFMT(info.external_attr >> 16)
                if (info.orig_filename != info.filename or info.flag_bits & 1 or info.is_dir() or info.comment
                        or kind not in (0, stat.S_IFREG) or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        or info.filename not in self.table_members and info.filename != "manifest.json" and not NATIVE.fullmatch(info.filename)):
                    raise BundleError("В ZIP найден неподдерживаемый тип или путь.")
            if self.zip.getinfo("manifest.json").file_size > MAX_MANIFEST:
                raise BundleError("Манифест слишком велик.")
            self.manifest = decoded(self.zip.read("manifest.json"))
            self._check_manifest(names - {"manifest.json"})
            self.native_members = {name: meta for name, meta in self.manifest["members"].items() if NATIVE.fullmatch(name)}
            self.digest = hashlib.sha256(encoded(self.manifest)).hexdigest()
        except BaseException:
            self.zip.close()
            raise

    def _check_manifest(self, names):
        m = self.manifest
        if not isinstance(m, dict) or set(m) != {"format", "package_id", "revision", "created_at", "as_of", "members", "topology", "omitted_fields"}:
            raise BundleError("Некорректные поля манифеста.")
        if (m["format"] != FORMAT or not isinstance(m["package_id"], str) or not PACKAGE_ID.fullmatch(m["package_id"])
                or not isinstance(m["revision"], str) or m["revision"] not in REVISIONS or not _valid_topology(m["topology"])
                or not _nonnegative(m["omitted_fields"]) or not isinstance(m["members"], dict) or set(m["members"]) != names):
            raise BundleError("Формат, версия или состав пакета не поддерживаются.")
        try:
            created = dt.datetime.fromisoformat(m["created_at"])
            day = dt.date.fromisoformat(m["as_of"])
            valid_dates = (created.utcoffset() == dt.timedelta(0) and created.isoformat(timespec="seconds") == m["created_at"]
                           and day.isoformat() == m["as_of"])
        except (TypeError, ValueError):
            valid_dates = False
        if not valid_dates:
            raise BundleError("Некорректная дата манифеста.")
        for name, meta in m["members"].items():
            if (not isinstance(meta, dict) or set(meta) != {"bytes", "records", "sha256"}
                    or not _nonnegative(meta["bytes"]) or self.zip.getinfo(name).file_size != meta["bytes"]
                    or not _nonnegative(meta["records"]) or not _digest(meta["sha256"])
                    or NATIVE.fullmatch(name) and meta["records"] != 1):
                raise BundleError("Некорректные контрольные показатели раздела.")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.zip.close()

    def consume(self, on_rows=None, on_native=None):
        from .privacy import verify_native, verify_row

        required_files = set()
        for name, meta in self.manifest["members"].items():
            table = self.table_members.get(name)
            native = NATIVE.fullmatch(name) if table is None else None
            digest = hashlib.sha256()
            length = count = batch_bytes = 0
            batch = []
            with self.zip.open(name) as stream:
                while line := stream.readline(self.limits.record + 1):
                    if len(line) > self.limits.record or not line.endswith(b"\n"):
                        raise BundleError("Строка данных повреждена или превышает предел.")
                    count += 1
                    length += len(line)
                    if count > meta["records"] or length > meta["bytes"]:
                        raise BundleError("Раздел превышает объявленный размер.")
                    digest.update(line)
                    value = decoded(line)
                    if not isinstance(value, dict):
                        raise BundleError("В разделе ожидается объект JSON.")
                    if native:
                        if encoded(value) + b"\n" != line:
                            raise BundleError("Файловый снимок имеет нестандартное представление JSON.")
                        module, snapshot_id = native.groups()
                        verify_native(module, value)
                        if on_native:
                            on_native(module, int(snapshot_id), value)
                    else:
                        verify_row(table, value)
                        _snapshot_reference(table, value, required_files)
                        if on_rows:
                            batch.append(value)
                            batch_bytes += len(line)
                            if len(batch) >= 500 or batch_bytes >= 4 * 1024**2:
                                on_rows(table, batch)
                                batch, batch_bytes = [], 0
            if (length, count, digest.hexdigest()) != (meta["bytes"], meta["records"], meta["sha256"]):
                raise BundleError("Не совпали контрольная сумма или счётчики раздела.")
            if batch:
                on_rows(table, batch)
        if required_files != self.native_members.keys():
            raise BundleError("Ссылки AD/KSC и набор файловых снимков в архиве расходятся.")

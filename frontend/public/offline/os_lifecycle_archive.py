"""Collect and validate the same public OS support calendar on the server and in the offline kit."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
import stat
import zipfile
import zlib
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from . import rhel_lifecycle as rhel
except ImportError:  # Standalone offline kit.
    import rhel_lifecycle as rhel

MANIFEST_NAME = "os-lifecycle.json"
KIND = "stools-os-lifecycle"
MAX_ARCHIVE_BYTES = 1024 * 1024
MAX_CATALOG_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_RELEASES = 512

# These are the meanings of v1's columns, which vary by product.
_PHASES = {
    "windows": ("Active Support", "Security Support", "Extended Security Updates"),
    "windows-server": ("Active Support", "Security Support", "Extended Security Updates"),
    "debian": ("Debian Security Support", "Debian LTS", "ELTS"),
    "ubuntu": ("Hardware & Maintenance", "Maintenance & Security Support", "Expanded Security Maintenance"),
    "rhel": ("Full Support", "Maintenance Support", "Extended Life Cycle Support"),
    "centos": ("Active Support", "Security Support", None),
    "centos-stream": ("Active Support", "Security Support", None),
}
SOURCES = {
    **{p: "https://endoflife.date/api/v1/products/" + p for p in _PHASES},
    "redos": "https://redos.red-soft.ru/base/update/version-and-term/",
    "astra": "https://astra.ru/info/certificates-licenses/",
}
UBUNTU_POLICY_DATA = "https://git.launchpad.net/ubuntu/+source/distro-info-data/plain/ubuntu.csv"
FETCH_URLS = frozenset((*SOURCES.values(), UBUNTU_POLICY_DATA, *rhel.FETCH_URLS))
_POLICIES = {
    "windows": "https://learn.microsoft.com/lifecycle/products/?terms=Windows",
    "windows-server": "https://learn.microsoft.com/windows/release-health/windows-server-release-info",
    "debian": "https://www.debian.org/releases/",
    "ubuntu": "https://ubuntu.com/about/release-cycle",
    "rhel": "https://access.redhat.com/support/policy/updates/errata",
    "centos": "https://www.centos.org/centos-linux/",
    "centos-stream": "https://www.centos.org/download/",
    "redos": SOURCES["redos"],
    "astra": SOURCES["astra"],
}
_CYCLES = {
    "windows": r"(?:[1-9][0-9]-(?:[0-9]{2}h[12]|[0-9]{4})(?:-(?:w|e|e-lts|iot-lts|iot))?|[5-9](?:\.[0-9])?(?:-sp[1-9])?)",
    "windows-server": r"(?:20[0-9]{2}(?:-r2)?(?:-sp[1-9])?|(?:[0-9]{2}h[12]|[0-9]{4})-(?:ac|sac))",
    "debian": r"[1-9][0-9]?(?:\.[0-9])?",
    "ubuntu": r"[1-9][0-9]?\.(?:04|06|10)",
    "rhel": r"[1-9][0-9]?(?:\.[0-9]{1,2})?",
    "centos": r"[1-9][0-9]?",
    "centos-stream": r"[1-9][0-9]?",
    "redos": r"[1-9][0-9]?(?:\.[0-9]{1,2})?",
    "astra": r"[1-9][0-9]?\.[0-9]{1,2}",
}


class _Invalid(ValueError):
    """Only locally defined messages from this exception can be saved as source diagnostics."""


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _Invalid("Повторяющийся ключ в JSON.")
    return result


def _json(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise _Invalid("Неверный формат JSON.") from exc
    if not isinstance(value, dict):
        raise _Invalid("Ожидался объект JSON.")
    return value


def _date(value: Any) -> str:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        try:
            dt.date.fromisoformat(value)
            return value
        except ValueError:
            pass
    raise _Invalid("Некорректная календарная дата.")


def _policy(product: str, cycle: str) -> str:
    if product == "windows-server" and re.fullmatch(r"20[0-9]{2}(?:-r2)?(?:-sp[1-9])?", cycle):
        version = cycle.split("-sp", 1)[0]
        if version not in {"2000", "2003"}:
            return "https://learn.microsoft.com/lifecycle/products/windows-server-" + version
    if product == "windows":
        if cycle.startswith("11-"):
            return "https://learn.microsoft.com/windows/release-health/windows11-release-information"
        if cycle.startswith("10-"):
            return "https://learn.microsoft.com/windows/release-health/release-information"
    return _POLICIES[product]


def _record(product: str, cycle: str, standard: str | None = None,
            extended: str | None = None, extension: str = "none", **extra: Any) -> dict[str, Any]:
    return {"product": product, "cycle": cycle, "source_url": _policy(product, cycle),
            "standard_until": standard, "extended_until": extended, "extension": extension,
            "state": "unknown", **extra}


def _ubuntu_dates(raw: bytes) -> dict[str, dict[str, Any]]:
    # Canonical's package carries the Legacy add-on end date absent from the endoflife.date API.
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8")))
    fields = ("version", "codename", "series", "created", "release", "eol", "eol-server", "eol-esm", "eol-legacy")
    if reader.fieldnames != list(fields):
        raise _Invalid("Изменилась схема календаря Ubuntu.")
    releases: dict[str, dict[str, Any]] = {}
    for row in reader:
        cycle = row["version"].removesuffix(" LTS")
        if not re.fullmatch(_CYCLES["ubuntu"], cycle) or cycle in releases or None in row:
            raise _Invalid("Неоднозначный выпуск в календаре Ubuntu.")
        if len(releases) >= MAX_RELEASES:
            raise _Invalid("Превышено число выпусков.")
        releases[cycle] = row
    return releases


def _api_records(product: str, raw: bytes, today: str,
                 ubuntu: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    doc = _json(raw)
    result = doc.get("result")
    if (not re.fullmatch(r"1\.[0-9]+\.[0-9]+", str(doc.get("schema_version")))
            or not isinstance(result, dict) or result.get("name") != product
            or result.get("category") != "os"
            or tuple(result["labels"][k] for k in ("eoas", "eol", "eoes")) != _PHASES[product]):
        raise _Invalid("Изменилась схема или назначение полей endoflife.date v1.")
    releases = result["releases"]
    if not isinstance(releases, list) or not 0 < len(releases) <= MAX_RELEASES:
        raise _Invalid("Нет корректного списка выпусков.")
    records = []
    for release in releases:
        if _date(release["releaseDate"]) > today:
            continue
        cycle = release["name"]
        if not isinstance(cycle, str) or not re.fullmatch(_CYCLES[product], cycle):
            raise _Invalid("Неизвестный формат идентификатора выпуска.")
        standard = release["eolFrom"]
        declared_eol = release["isEol"]
        if type(declared_eol) is not bool:
            raise _Invalid("Некорректный признак окончания поддержки.")
        extended = release["eoesFrom"] if _PHASES[product][2] else None
        declared_eoes = release["isEoes"] if _PHASES[product][2] else None
        if declared_eoes is not None and type(declared_eoes) is not bool:
            raise _Invalid("Некорректный признак расширенной поддержки.")
        if extended is not None and declared_eoes is None:
            raise _Invalid("Указана дата для недоступной программы расширенной поддержки.")
        has_extension = extended is not None or declared_eoes is False
        record = _record(product, cycle, standard, extended, "entitlement" if has_extension else "none")
        if standard is None and not has_extension:
            record["state"] = "eol" if declared_eol else "supported"
        if product.startswith("windows"):
            latest = release["latest"]
            build = re.fullmatch(r"[0-9]+\.[0-9]+\.([0-9]{4,6})(?:\.[0-9]+)?",
                                 str(latest.get("name")) if isinstance(latest, dict) else "")
            if build:
                record["build"] = build[1]
            if cycle == "10-22h2" and extended:
                record["source_note"] = "Указан предельный срок ESU для организаций. Потребительская программа имеет собственные условия."
        elif product == "debian" and standard and release["eoasFrom"] and release["eoasFrom"] < standard:
            record["limited_after"] = _date(release["eoasFrom"])
            record["source_note"] = "Публичная Debian LTS ограничена поддерживаемыми архитектурами и пакетами. ELTS требует отдельного покрытия."
        elif product == "ubuntu":
            row = ubuntu.get(cycle)
            if row is None or row["codename"] != release["codename"] or _date(row["release"]) > today:
                raise _Invalid("Выпуск Ubuntu не подтверждён календарём дистрибутива.")
            if row["eol-server"] and row["eol-server"] != row["eol"]:
                # The inventory key does not distinguish early Desktop and Server releases.
                records.append(_record(product, cycle, source_note="Сроки Ubuntu Desktop и Server для этого выпуска различаются."))
                continue
            record["standard_until"] = _date(row["eol"])
            esm, legacy = row["eol-esm"], row["eol-legacy"]
            if extended and not esm:
                raise _Invalid("Календари Ubuntu расходятся в наличии ESM.")
            record["extended_until"] = _date(legacy or esm) if legacy or esm else None
            record["extension"] = "entitlement" if esm or legacy else "none"
            if legacy:
                if not esm or _date(esm) >= _date(legacy):
                    raise _Invalid("Неверные границы программ Ubuntu Pro и Legacy.")
                record["source_note"] = f"Ubuntu Pro ESM действует по {esm}. Затем требуется отдельное дополнение Legacy."
        records.append(record)
    return records


class _VendorTables(HTMLParser):
    """Read table cells as rendered text. Footnote markers never become part of a date."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: list[list[list[str]]] = []
        self.titles: list[str] = []
        self.table: list[list[str]] | None = None
        self.row: list[str] | None = None
        self.cell: list[str] | None = None
        self.title: list[str] | None = None
        self.sup = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            if self.table is not None or len(self.tables) >= 64:
                raise _Invalid("Изменилась структура таблицы вендора.")
            self.table = []
        elif tag == "tr" and self.table is not None:
            if len(self.table) >= MAX_RELEASES:
                raise _Invalid("Превышено число строк в таблице вендора.")
            self.row = []
        elif tag in ("td", "th") and self.row is not None:
            self.cell = []
        elif tag == "sup":
            self.sup = True
        elif tag in ("p", "br", "div") and self.cell is not None:
            self.cell.append(" ")
        if tag == "div" and "materials__item-title" in (dict(attrs).get("class") or "").split():
            self.title = []

    def handle_data(self, data: str) -> None:
        if self.cell is not None and not self.sup:
            self.cell.append(data)
        if self.title is not None:
            self.title.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "sup":
            self.sup = False
        elif tag in ("td", "th") and self.row is not None and self.cell is not None:
            self.row.append(" ".join("".join(self.cell).split()))
            self.cell = None
        elif tag == "tr" and self.table is not None and self.row is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == "table" and self.table is not None:
            self.tables.append(self.table)
            self.table = None
        elif tag == "div" and self.title is not None:
            self.titles.append(" ".join("".join(self.title).split()))
            self.title = None


_RED_HEADERS = ["Версия", "Номер релиза", "Список изменений", "Ссылка на образ", "MD5",
                "Дата релиза", "Срок поддержки версии"]
_ASTRA_HEADERS = ["Вариант исполнения / децимальный номер", "Номер обновления",
                  "Сертификат соответствия ФСТЭК России", "Сертификат действителен до",
                  "Информация об окончании срока технической поддержки"]
_RU_DATE = r"([0-9]{2}\.[0-9]{2}\.[0-9]{4})"


def _ru_date(value: str) -> str:
    if not re.fullmatch(_RU_DATE, value):
        raise _Invalid("В таблице вендора отсутствует точная дата.")
    return _date("-".join(reversed(value.split("."))))


def _red_records(rows: list[list[str]]) -> list[dict[str, Any]]:
    records = []
    for row in rows:
        # Corrective releases share rowspan cells with the parent branch.
        if len(row) == 5 and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", row[0]):
            continue
        if len(row) != len(_RED_HEADERS) or not re.fullmatch(_CYCLES["redos"], row[0]):
            raise _Invalid("Неоднозначная строка в таблице поддержки РЕД ОС.")
        cycle, term = row[0], row[-1]
        if re.fullmatch(_RU_DATE, term):
            records.append(_record("redos", cycle, standard=_ru_date(term)))
            continue
        periods = re.fullmatch(r"Основная поддержка\s*[—–-]\s*до\s+" + _RU_DATE
                               + r"(?:\s+Ограниченная поддержка\s*[—–-]\s*до\s+" + _RU_DATE + r")?", term)
        if not periods:
            raise _Invalid("Не удалось различить сроки основной и ограниченной поддержки РЕД ОС.")
        extended = _ru_date(periods[2]) if periods[2] else None
        note = ("Исправления безопасности в ограниченной фазе охватывают пакеты установочного образа. "
                "Условия технического обслуживания зависят от сертификата." if extended else
                "Вендор опубликовал конец основной поддержки. Дата окончания ограниченной фазы пока неизвестна.")
        records.append(_record("redos", cycle, _ru_date(periods[1]), extended, "limited", source_note=note))
    return records


def _astra_records(rows: list[list[str]], titles: list[str]) -> list[dict[str, Any]]:
    if not rows or rows[0] != ["Операционная система специального назначения «Astra Linux Special Edition»"]:
        raise _Invalid("В таблице отсутствует подтверждение редакции Astra Linux Special Edition.")
    records = []
    for row in rows[1:]:
        if len(row) != len(_ASTRA_HEADERS):
            raise _Invalid("Изменилась таблица сроков поддержки Astra Linux.")
        if row[0] != "РУСБ.10015-01":
            continue
        release = re.fullmatch(r"Очередное обновление (1\.[0-9]{1,2})", row[1])
        if not release or row[2] != "2557":
            raise _Invalid("Неоднозначная версия или исполнение Astra Linux.")
        # Only the support column is relevant. The previous cell is the certificate expiry.
        records.append(_record("astra", release[1], extended=_ru_date(row[-1]), extension="entitlement",
                               source_note="Вендор указал предельный срок технической поддержки заводской партии РУСБ.10015-01. Объём обновлений зависит от этапа и права на поддержку."))
    if not records:
        raise _Invalid("В таблице Astra Linux нет сроков технической поддержки известных исполнений.")
    known = {r["cycle"] for r in records}
    for title in titles:
        item = re.fullmatch(r"Сертификат соответствия Astra Linux №2557 \(обновление ([0-9., ]+)\)", title)
        if not item:
            continue
        for cycle in item[1].split(", "):
            if not re.fullmatch(_CYCLES["astra"], cycle):
                raise _Invalid("Неверная версия в перечне исполнений Astra Linux.")
            if cycle not in known:
                known.add(cycle)
                records.append(_record("astra", cycle, source_note="Вендор указывает выпуск в сертификате №2557. Дата окончания поддержки этого выпуска в таблице отсутствует."))
    return records


def _vendor_records(product: str, raw: bytes) -> list[dict[str, Any]]:
    parser = _VendorTables()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    headings = _RED_HEADERS if product == "redos" else _ASTRA_HEADERS
    tables = [t for t in parser.tables if t and t[0] == headings]
    if len(tables) != 1:
        raise _Invalid("Не найдена единственная таблица с ожидаемыми заголовками вендора.")
    rows = tables[0][1:]
    return _red_records(rows) if product == "redos" else _astra_records(rows, parser.titles)


def _safe_text(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 400 and value.isprintable()


_REQUIRED = {"product", "cycle", "standard_until", "extended_until", "extension", "state", "source_url"}
_OPTIONAL = {"build", "source_note", "limited_after", "support_options"}


def _validate_source(source: dict[str, Any]) -> None:
    if not isinstance(source, dict) or set(source) != {"id", "source_url", "records", "error"}:
        raise _Invalid("Неверный формат источника.")
    product = source["id"]
    if not isinstance(product, str) or product not in SOURCES or source["source_url"] != SOURCES[product]:
        raise _Invalid("Незнакомый источник или адрес справочника.")
    records, error = source["records"], source["error"]
    if not isinstance(records, list) or len(records) > MAX_RELEASES:
        raise _Invalid("Неверный список выпусков.")
    if error is not None:
        if records or not _safe_text(error):
            raise _Invalid("Неверное описание ошибки источника.")
        return
    if not records:
        raise _Invalid("Источник не содержит ни одного выпуска.")
    seen = set()
    for r in records:
        if not isinstance(r, dict) or not _REQUIRED <= r.keys() <= _REQUIRED | _OPTIONAL:
            raise _Invalid("Неверные поля выпуска.")
        cycle = r["cycle"]
        if (r["product"] != product or not isinstance(cycle, str)
                or not re.fullmatch(_CYCLES[product], cycle) or cycle in seen):
            raise _Invalid("Неоднозначный или повторяющийся выпуск ОС.")
        seen.add(cycle)
        if r["source_url"] not in (_policy(product, cycle), _POLICIES[product]):
            raise _Invalid("Недопустимая ссылка на политику поддержки.")
        if r.get("build") is not None and (
            not product.startswith("windows") or not isinstance(r["build"], str)
            or not re.fullmatch(r"[0-9]{4,6}", r["build"])
        ):
            raise _Invalid("Неверная базовая сборка Windows.")
        if "source_note" in r and not _safe_text(r["source_note"]):
            raise _Invalid("Неверное пояснение к срокам поддержки.")
        options = r.get("support_options", {})
        if not isinstance(options, dict) or options and product != "rhel" or set(options) - rhel.PROGRAMS.keys():
            raise _Invalid("Неверные программы поддержки выпуска.")
        if options and r["extension"] != "entitlement":
            raise _Invalid("Программы поддержки требуют подтверждения подписки.")
        for name, option in options.items():
            if (not isinstance(option, dict) or set(option) != {"until", "source_url"}
                    or option["source_url"] not in (rhel.LEGACY_URL, rhel.POLICY_URL)):
                raise _Invalid("Неверные условия программы поддержки.")
            if option["until"] is not None:
                _date(option["until"])
            elif name != "ll":
                raise _Invalid("Отсутствует срок программы поддержки.")
        standard, extended, limited_after = r["standard_until"], r["extended_until"], r.get("limited_after")
        for value in (standard, extended, limited_after):
            if value is not None:
                _date(value)
        if (standard and extended and standard >= extended
                or limited_after and (not standard or limited_after >= standard)
                or r["extension"] not in ("none", "entitlement", "limited")
                or extended and r["extension"] == "none"
                or r["state"] not in ("eol", "supported", "unknown")
                or (standard or extended) and r["state"] != "unknown"):
            raise _Invalid("Несогласованные даты или фазы поддержки.")


def validate_catalog(catalog: dict[str, Any], *, require_records: bool = True) -> None:
    if (not isinstance(catalog, dict) or set(catalog) != {"schema_version", "generated_at", "sources"}
            or type(catalog["schema_version"]) is not int or catalog["schema_version"] != 1):
        raise _Invalid("Неизвестный формат справочника жизненного цикла ОС.")
    stamp = catalog["generated_at"]
    if (not isinstance(stamp, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", stamp)):
        raise _Invalid("Отсутствует время формирования справочника в UTC.")
    try:
        generated = dt.datetime.fromisoformat(stamp)
    except ValueError as exc:
        raise _Invalid("Некорректное время формирования справочника.") from exc
    if generated > dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5):
        raise _Invalid("Время формирования справочника находится в будущем.")
    sources = catalog["sources"]
    if not isinstance(sources, list) or not 0 < len(sources) <= len(SOURCES):
        raise _Invalid("Неверное количество источников.")
    seen = set()
    for source in sources:
        _validate_source(source)
        if source["id"] in seen:
            raise _Invalid("Повторяющийся источник.")
        seen.add(source["id"])
    if require_records and not any(s["records"] for s in sources):
        raise _Invalid("Ни один источник не предоставил календарь выпусков.")


def collect(fetch: Callable[[str], bytes]) -> dict[str, Any]:
    """Fetch fixed public URLs only. An unavailable source has diagnostics and no replacement records."""
    stamp = dt.datetime.now(dt.UTC)

    def download(url: str) -> bytes:
        try:
            raw = fetch(url)
        except Exception as exc:
            # HTTP client exceptions may contain credentials, response bodies or proxy configuration.
            status = getattr(exc, "code", None)
            reason = f" (HTTP {status})" if type(status) is int and 100 <= status <= 599 else ""
            raise _Invalid(f"Не удалось получить данные с {urlsplit(url).hostname}{reason}.") from exc
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_SOURCE_BYTES:
            raise _Invalid("Пустой ответ или превышен допустимый размер источника.")
        return raw

    sources = []
    for product, url in SOURCES.items():
        source: dict[str, Any] = {"id": product, "source_url": url, "records": [], "error": None}
        try:
            raw = download(url)
            if product in _PHASES:
                ubuntu = _ubuntu_dates(download(UBUNTU_POLICY_DATA)) if product == "ubuntu" else {}
                source["records"] = _api_records(product, raw, stamp.date().isoformat(), ubuntu)
            else:
                source["records"] = _vendor_records(product, raw)
            if product == "rhel":
                try:
                    source["records"] = rhel.enrich_rhel(source["records"], download(rhel.RELEASES_URL),
                        download(rhel.LEGACY_URL), stamp.date(), policy_raw=download(rhel.POLICY_URL))
                except rhel.InvalidRhel as exc:
                    raise _Invalid(str(exc)) from exc
            _validate_source(source)
        except (ValueError, KeyError, TypeError, csv.Error, IndexError) as exc:
            source["records"] = []
            source["error"] = str(exc) if isinstance(exc, _Invalid) else "Изменилась структура данных источника."
        sources.append(source)
    return {"schema_version": 1, "generated_at": stamp.isoformat(), "sources": sources}


def encode_archive(catalog: dict[str, Any]) -> bytes:
    validate_catalog(catalog)
    payload = json.dumps({"kind": KIND, **catalog}, ensure_ascii=False, separators=(",", ":")).encode()
    if len(payload) > MAX_CATALOG_BYTES:
        raise _Invalid("Превышен допустимый размер каталога.")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(MANIFEST_NAME, payload)
    if output.tell() > MAX_ARCHIVE_BYTES:
        raise _Invalid("Превышен допустимый размер архива.")
    return output.getvalue()


def read_archive(data: bytes | Path) -> dict[str, Any]:
    if isinstance(data, Path):
        with data.open("rb") as stream:
            data = stream.read(MAX_ARCHIVE_BYTES + 1)
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_ARCHIVE_BYTES:
        raise _Invalid("Неверный размер архива жизненного цикла ОС.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            files = archive.infolist()
            if len(files) != 1:
                raise _Invalid("Архив должен содержать один каталог жизненного цикла ОС.")
            info = files[0]
            if (info.orig_filename != MANIFEST_NAME or info.file_size > MAX_CATALOG_BYTES
                    or info.flag_bits & 1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)):
                raise _Invalid("Недопустимая запись в архиве жизненного цикла ОС.")
            with archive.open(info) as stream:
                raw = stream.read(MAX_CATALOG_BYTES + 1)
            if len(raw) != info.file_size:
                raise _Invalid("Размер каталога не совпадает с заявленным.")
    except (zipfile.BadZipFile, NotImplementedError, EOFError, zlib.error, RuntimeError) as exc:
        raise _Invalid("Повреждён ZIP-архив жизненного цикла ОС.") from exc
    catalog = _json(raw)
    if catalog.pop("kind", None) != KIND:
        raise _Invalid("Неизвестный тип архива жизненного цикла ОС.")
    validate_catalog(catalog)
    return catalog

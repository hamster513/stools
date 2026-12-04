"""Bounded, offline inventory workbook parsing. Never evaluates formulas."""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field
from xml.parsers.expat import ParserCreate

from openpyxl import load_workbook

from api.modules.assets.core.matching import normalize_ip

MAX_BYTES = 10 * 1024 * 1024
MAX_EXPANDED = 80 * 1024 * 1024
MAX_ROWS = 20_000
MAX_COLUMNS = 128
FIELDS = ('Host name', 'Name', 'CIE build', 'Infrastructure group', 'Status', 'Primary role',
          'Description', 'Owner group', 'Primary owner', 'Secondary owner', 'Criticality',
          'Zone', 'Location', 'ESX cluster name', 'OS type', 'HW Type', 'IPs')
REQUIRED = {'Host name', 'Status'}


class InventoryError(ValueError):
    pass


def normalized(value: str) -> str:
    return ' '.join(unicodedata.normalize('NFKC', value).casefold().split())


def hostname(value: str) -> str:
    value = value.strip().rstrip('.').lower()
    return value if len(value) <= 253 and re.fullmatch(r'[a-z0-9_][a-z0-9_.-]*', value) and not normalize_ip(value) else ''


def criticality(value: str) -> str:
    return {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low'}.get(normalized(value), '')


@dataclass
class Row:
    number: int
    values: dict
    error: str = ''
    duplicate: bool = False

    def text(self, key: str) -> str:
        value = self.values.get(key)
        return str(value).strip() if value is not None else ''

    @property
    def host(self) -> str:
        return hostname(self.text('Host name'))


@dataclass
class Workbook:
    digest: str
    sheet: str
    rows: list[Row] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def parse(data: bytes) -> Workbook:
    if not data or len(data) > MAX_BYTES:
        raise InventoryError('Размер XLSX должен быть от 1 байта до 10 МБ')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 1000 or sum(e.file_size for e in entries) > MAX_EXPANDED:
                raise InventoryError('XLSX превышает лимит распакованного размера (80 МБ) или числа частей')
            if any(e.flag_bits & 1 for e in entries) or any('vbaproject' in e.filename.lower() for e in entries):
                raise InventoryError('Зашифрованные файлы и макросы не поддерживаются')
            # openpyxl's optional defusedxml is not installed in every deployment.
            # Expat handles XML encodings; reject DTDs/entities before any library parsing.
            def reject_xml(*_args):
                raise InventoryError('DTD и объявления XML-сущностей в XLSX запрещены')
            for entry in entries:
                if entry.filename.lower().endswith(('.xml', '.rels')):
                    parser = ParserCreate()
                    parser.StartDoctypeDeclHandler = reject_xml
                    parser.EntityDeclHandler = reject_xml
                    parser.ExternalEntityRefHandler = reject_xml
                    with archive.open(entry) as stream:
                        while chunk := stream.read(64 * 1024):
                            parser.Parse(chunk, False)
                        parser.Parse(b'', True)
        book = load_workbook(io.BytesIO(data), read_only=True, data_only=False, keep_links=False)
        try:
            candidates = []
            for sheet in book.worksheets:
                header = next(sheet.iter_rows(min_row=1, max_row=1, max_col=MAX_COLUMNS + 1), ())
                if any(c.data_type in ('f', 'e') or len(str(c.value or '')) > 255 for c in header):
                    raise InventoryError('Заголовки: только текст до 255 символов без формул и ошибок Excel')
                titles = [str(c.value or '').strip() for c in header]
                known = {normalized(k): k for k in FIELDS}
                titles = [known.get(normalized(k), k) for k in titles]
                if REQUIRED <= set(titles):
                    candidates.append((sheet, titles))
            if len(candidates) != 1:
                raise InventoryError('Нужен ровно один лист с заголовками Host name и Status в первой строке')
            sheet, titles = candidates[0]
            if (sheet.max_column or 0) > MAX_COLUMNS or (sheet.max_row or 0) > MAX_ROWS + 1:
                raise InventoryError('Лимит XLSX: 20 000 строк и 128 столбцов')
            width = max(i + 1 for i, title in enumerate(titles) if title)
            if width > MAX_COLUMNS:
                raise InventoryError('В XLSX больше 128 столбцов')
            titles = titles[:width]
            used = [t for t in titles if t]
            if len({normalized(t) for t in used}) != len(used):
                raise InventoryError('Повторяющиеся заголовки столбцов')
            result = Workbook(hashlib.sha256(data).hexdigest(), sheet.title)
            missing = [k for k in FIELDS if k not in titles and k not in REQUIRED]
            if missing:
                result.warnings.append('Отсутствуют необязательные столбцы: ' + ', '.join(missing))
            if len(book.worksheets) > 1:
                result.warnings.append('Используется лист ' + sheet.title + '; остальные листы не импортируются')
            seen = {}
            sheet.reset_dimensions()
            for number, cells in enumerate(sheet.iter_rows(min_row=2, max_col=width), 2):
                if number > MAX_ROWS + 1:
                    raise InventoryError('В XLSX больше 20 000 строк')
                if all(c.value is None for c in cells):
                    continue
                values, error = {}, ''
                for title, cell in zip(titles, cells):
                    if not title:
                        continue
                    value = cell.value
                    if cell.data_type in ('f', 'e'):
                        error = 'Формула или ошибка Excel; замените её значением'
                    if isinstance(value, (dt.datetime, dt.date, dt.time)):
                        value = value.isoformat()
                    if isinstance(value, str):
                        value = value.strip()
                        if len(value) > 4096:
                            error = 'Значение ячейки длиннее 4096 символов'
                        value = value[:4096]
                    values[title] = value
                row = Row(number, values, error)
                if not row.host:
                    row.error = 'Некорректный или пустой Host name'
                for key in ('OS type',):
                    if len(row.text(key)) > 255:
                        row.error = key + ' длиннее 255 символов'
                if row.text('IPs') and any(not normalize_ip(ip) for ip in re.split(r'[;,\s]+', row.text('IPs')) if ip):
                    row.error = 'Некорректный адрес в IPs'
                if row.host in seen:
                    previous = seen[row.host]
                    if row.values == previous.values:
                        row.duplicate = True
                    else:
                        row.error = previous.error = 'Противоречащие строки одного Host name'
                else:
                    seen[row.host] = row
                result.rows.append(row)
            if not result.rows:
                raise InventoryError('В XLSX нет строк с данными')
            return result
        finally:
            book.close()
    except InventoryError:
        raise
    except Exception:  # noqa: BLE001 — untrusted workbook errors must not leak XML contents
        raise InventoryError('Не удалось прочитать XLSX: файл повреждён или имеет неподдерживаемый формат') from None


def os_comparison(inventory: str, current: str) -> dict:
    def key(value):
        value = normalized(value)
        value = re.sub(r'\b(microsoft|edition)\b', '', value)
        value = re.sub(r'\bwin(?:dows)?\s+(?:srv|server)\b', 'windows server', value)
        return ' '.join(value.split())
    left, right = key(inventory), key(current)
    # Broad labels ("Windows", "Linux") cannot confirm a version discrepancy.
    broad = {'windows', 'linux', 'unix'}
    status = 'unknown' if not left or not right or left in broad or right in broad else 'matches' if left == right else 'different'
    if left and left == right:
        status = 'matches'
    return {'inventory': inventory, 'current': current, 'status': status}

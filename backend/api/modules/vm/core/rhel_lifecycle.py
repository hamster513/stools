"""Red Hat minor-release calendars; shared verbatim with the offline collector."""
from __future__ import annotations

import calendar
import datetime as dt
import re
from html.parser import HTMLParser
from typing import Any

RELEASES_URL = 'https://access.redhat.com/articles/3078'
LEGACY_URL = 'https://access.redhat.com/support/policy/updates/errata_legacy'
POLICY_URL = 'https://access.redhat.com/support/policy/updates/errata'
FETCH_URLS = (RELEASES_URL, LEGACY_URL, POLICY_URL)
PROGRAMS = {'eus': 'EUS', 'enhanced_eus': 'Enhanced EUS', 'e4s': 'E4S / SAP',
            'els': 'ELS', 'elcp': 'ELCP', 'll': 'Long-Life (LL)'}


class InvalidRhel(ValueError):
    """Only fixed, safe diagnostics from the vendor parser."""


class Tables(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tables: list[tuple[str, list[list[str]]]] = []
        self.heading = ''
        self.title: list[str] | None = None
        self.table: list[list[str]] | None = None
        self.row: list[str] | None = None
        self.cell: list[str] | None = None
        self.words: list[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in ('h2', 'h3', 'h4'):
            self.title = []
        elif tag == 'table':
            if self.table is not None or len(self.tables) > 64:
                raise InvalidRhel('Изменилась структура таблиц Red Hat.')
            self.table = []
        elif tag == 'tr' and self.table is not None:
            self.row = []
        elif tag in ('th', 'td') and self.row is not None:
            self.cell = []

    def handle_data(self, data: str) -> None:
        self.words.append(data)
        if self.title is not None:
            self.title.append(data)
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in ('h2', 'h3', 'h4') and self.title is not None:
            self.heading = ' '.join(''.join(self.title).split())
            self.title = None
        elif tag in ('th', 'td') and self.row is not None and self.cell is not None:
            self.row.append(' '.join(''.join(self.cell).split()))
            self.cell = None
        elif tag == 'tr' and self.table is not None and self.row is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == 'table' and self.table is not None:
            self.tables.append((self.heading, self.table))
            self.table = None


def _tables(raw: bytes) -> Tables:
    p = Tables()
    p.feed(raw.decode('utf-8'))
    return p


def _cycle(text: str) -> str | None:
    m = re.fullmatch(r'RHEL ([5-9]|[1-9][0-9])(?:\.([0-9]{1,2}))?', text)
    return f'{m[1]}.{m[2] or "0"}' if m else None


def _release_dates(raw: bytes, today: dt.date) -> dict[str, dt.date]:
    dates: dict[str, dt.date] = {}
    for _, rows in _tables(raw).tables:
        if not rows or rows[0][:2] != ['Release', 'General Availability Date']:
            continue
        for row in rows[1:]:
            cycle = _cycle(row[0]) if len(row) >= 2 else None
            if not cycle:
                continue
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", row[1]):
                raise InvalidRhel("Некорректная дата выпуска RHEL.")
            date = dt.date.fromisoformat(row[1])
            if cycle in dates and dates[cycle] != date:
                raise InvalidRhel('Противоречивые даты выпуска RHEL.')
            if date <= today:
                dates[cycle] = date
    if not dates:
        raise InvalidRhel('В справочнике Red Hat не найдены даты промежуточных выпусков.')
    return dates


def _options(raw: bytes) -> dict[str, dict[str, Any]]:
    options: dict[str, dict[str, Any]] = {}
    found: set[str] = set()
    for heading, rows in _tables(raw).tables:
        program = next((key for fragment, key in [('Enhanced EUS Streams', 'enhanced_eus'),
                         ('E4S Streams', 'e4s'), ('EUS Streams', 'eus')] if fragment in heading), None)
        if not program:
            continue
        if not rows or rows[0] != ['Release', 'End Date', 'Status'] or program in found:
            raise InvalidRhel('Изменилась таблица сроков EUS / E4S Red Hat.')
        found.add(program)
        for row in rows[1:]:
            if len(row) == 3 and row[1] == 'Planned' and re.fullmatch(r'Planned(?: \(last E4S stream\))?', row[2]):
                continue
            if len(row) != 3 or not (cycle := _cycle(row[0])):
                raise InvalidRhel('Неизвестная строка программы поддержки RHEL.')
            # Locale-independent month names, never parse an errata/release date as EUS.
            match = re.fullmatch(r'([A-Z][a-z]+) ([0-9]{1,2}), ([0-9]{4})', row[1])
            months = list(calendar.month_name)
            if not match or match[1] not in months or not re.fullmatch(r'(?:Active|Retired)(?: \(last RHEL [0-9]+ E4S stream\))?', row[2]):
                raise InvalidRhel('Неизвестная дата или статус программы RHEL.')
            until = dt.date(int(match[3]), months.index(match[1]), int(match[2])).isoformat()
            if program in options.setdefault(cycle, {}):
                raise InvalidRhel('Повторяющаяся программа поддержки RHEL.')
            options[cycle][program] = {'until': until, 'source_url': LEGACY_URL}
    if found != {'eus', 'enhanced_eus', 'e4s'}:
        raise InvalidRhel('Не найдены все таблицы EUS, Enhanced EUS и E4S Red Hat.')
    return options


def enrich_rhel(majors: list[dict[str, Any]], dates_raw: bytes, legacy_raw: bytes,
                today: dt.date, *, policy_raw: bytes | None = None) -> list[dict[str, Any]]:
    dates = _release_dates(dates_raw, today)
    options = _options(legacy_raw)
    elcp = False
    if policy_raw is not None:
        policy = ' '.join(' '.join(_tables(policy_raw).words).split())
        elcp = all(s in policy for s in ('6 years of support from general availability',
            '9 years of support', 'beginning with RHEL 9.2', 'renewable annual'))
        if not elcp:
            raise InvalidRhel('Изменились условия ELCP Red Hat; требуется проверка календаря.')
    records = list(majors)
    for major in majors:
        releases = sorted(((c, d) for c, d in dates.items() if c.split('.')[0] == major['cycle']), key=lambda v: int(v[0].split('.')[1]))
        if int(major['cycle']) >= 5 and not releases:
            raise InvalidRhel('Основная ветка RHEL отсутствует в календаре промежуточных выпусков.')
        for index, (cycle, ga) in enumerate(releases):
            number, minor = map(int, cycle.split('.'))
            # Final point releases remain maintained through the major maintenance phase.
            final = minor == {5: 11, 6: 10, 7: 9}.get(number, 10)
            next_known = index + 1 < len(releases) and int(releases[index + 1][0].split('.')[1]) == minor + 1
            standard = major['standard_until'] if final else (
                (releases[index + 1][1] - dt.timedelta(days=1)).isoformat() if next_known else None)
            plans = dict(options.get(cycle, {}))
            if final and number <= 7 and major.get('extended_until'):
                plans['els'] = {'until': major['extended_until'], 'source_url': POLICY_URL}
            if elcp and (cycle == '8.10' or number >= 9 and minor in (2, 4, 6, 8, 10)):
                until = '2033-05-31' if cycle == '8.10' else (ga.replace(year=ga.year + (9 if final else 6)) - dt.timedelta(days=1)).isoformat()
                plans['elcp'] = {'until': until, 'source_url': POLICY_URL}
                plans['ll'] = {'until': None, 'source_url': POLICY_URL}
            extended = max((p['until'] for p in plans.values() if p['until']), default=None)
            # LL has no unconditional end date; its paid period must be entered by the analyst.
            if 'll' in plans:
                extended = None
            incomplete = not final and not next_known and index + 1 < len(releases)
            note = ('В календаре отсутствует следующий промежуточный выпуск; точный срок обычной поддержки неизвестен.' if incomplete else
                    'Финальный промежуточный выпуск: обычная поддержка по календарю основной ветки.' if final else
                    'Обычные обновления этого выпуска закончились с выходом следующего промежуточного выпуска.' if standard else
                    'Текущий промежуточный выпуск по последнему календарю Red Hat; дата следующего выпуска ещё не опубликована.')
            if 'elcp' in plans:
                note += ' Срок ELCP рассчитан от даты выпуска по политике Red Hat; срок Long-Life подтверждается договором.'
            records.append({'product': 'rhel', 'cycle': cycle, 'standard_until': standard, 'extended_until': extended,
                'extension': 'entitlement' if plans else 'none', 'state': 'unknown' if standard or incomplete else 'supported',
                'source_url': POLICY_URL, 'source_note': note, 'support_options': plans})
    return records

"""Verified MP SIEM event aggregates. One collect() call covers one fixed EPS window."""

import json
from collections.abc import Callable
from time import sleep
from typing import Any

import httpx

from api.limits import MAX_API_RESPONSE, ResponseTooLarge, read_limited
from api.modules.siem.hunting.events_client import (
    ConnectionLike,
    EventsAuthError,
    EventsClient,
    make_client,
)

__all__ = ["Collector", "CollectorError", "build_filter", "make_client", "statements"]

FIELDS = {
    "uuid": "event_src.asset",
    "ip": "event_src.ip",
    "host": "event_src.host",
    "vendor": "event_src.vendor",
    "product": "event_src.title",
    "subsystem": "event_src.subsys",
    "generator": "generator.type",
}
GROUP_LIMIT = 10_000
MAX_DEPTH = 3
MAX_REQUESTS = 32  # per fixed window, including verification and retries
_RETRY = {"timeout", "temporary", "transport", "mismatch"}
_SPLIT = {"timeout", "limit", "mismatch"}

type Key = tuple[str, ...]
type Stats = tuple[int, int, int]  # count, first_ms, last_ms
type Table = dict[Key, Stats]


class CollectorError(RuntimeError):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def build_filter(targets: list[dict[str, Any]], all_sources: bool) -> str:
    """Return a PDQL predicate. Only an explicit all-sources selection omits it."""
    if all_sources is True:
        return ""
    buckets: dict[str, set[str]] = {"uuid": set(), "host": set(), "ip": set()}
    for target in targets:
        uuid = str(target.get("uuid") or "").strip()
        if uuid:
            buckets["uuid"].add(uuid)
        hosts = {str(target.get(k) or "").strip() for k in ("fqdn", "name")} - {""}
        ip = str(target.get("ip") or "").strip()
        addresses = set(target.get("ips", [])) - {""}
        if len(addresses) > 32:
            raise CollectorError(
                "scope", "У актива пилота более 32 адресов. Уточните адреса в Assets."
            )
        buckets["ip"].update(addresses)
        if not (uuid or hosts or ip or addresses):
            raise CollectorError("scope", "У актива пилотной группы нет признаков источника.")
        buckets["host"].update(hosts)
        if ip:
            buckets["ip"].add(ip)
    clauses = [
        f"in_list({json.dumps(sorted(items), ensure_ascii=False)}, {FIELDS[key]})"
        for key, items in buckets.items()
        if items
    ]
    if not clauses:
        raise CollectorError("scope", "Не выбраны активы пилотной группы.")
    return " or ".join(clauses)


def statements(scope_filter: str, *, by_time: bool = False) -> tuple[str, str]:
    prefix = f"filter({scope_filter}) | " if scope_filter else ""
    fields = ", ".join(FIELDS.values())
    keys = fields + (", time" if by_time else "")
    count = "COUNT(*) as CNT"
    return (
        (
            f"{prefix}select({fields}, time) | group(key: [{keys}], "
            f"agg: {count}, MIN(time) as FIRST, MAX(time) as LAST) | limit({GROUP_LIMIT})"
        ),
        f"{prefix}select(time) | group(agg: {count})",
    )


def _invalid() -> CollectorError:
    return CollectorError("shape", "Некорректный ответ агрегации SIEM.")


def _values(row: dict[str, Any], size: int) -> list[int]:
    values = row.get("values")
    if not isinstance(values, list) or len(values) != size:
        raise _invalid()
    for v in values:
        if type(v) not in (int, float) or not 0 <= v < 2**53 or int(v) != v:
            raise _invalid()
    return [int(v) for v in values]


def _merge(table: Table, key: Key, stats: Stats) -> None:
    if key in table:
        n, first, last = table[key]
        stats = n + stats[0], min(first, stats[1]), max(last, stats[2])
    table[key] = stats


def _http_error(status: int) -> CollectorError:
    if status == 401:
        return CollectorError("auth", "SIEM отклонила API-токен.")
    if status == 403:
        return CollectorError("forbidden", "Недостаточно прав на агрегацию SIEM.")
    if status in {404, 405, 501}:
        return CollectorError("unsupported", "Метод агрегации SIEM недоступен.")
    if status in {408, 504}:
        return CollectorError("timeout", "Превышен тайм-аут агрегации SIEM.")
    kind = "temporary" if status == 429 or status >= 500 else "http"
    return CollectorError(kind, f"Ошибка агрегации SIEM (HTTP {status}).")


class Collector(EventsClient):
    def __init__(self, conn: ConnectionLike, http: httpx.Client, check_cancel: Callable[[], None]):
        super().__init__(conn, http)
        self.check_cancel = check_cancel
        self.requests = 0
        self._budget = 0

    def _read(self, start: int, end: int, query: str, limit: int) -> list[dict[str, Any]]:
        self.check_cancel()
        if self._budget <= 0:
            raise CollectorError("budget", "Исчерпан лимит запросов на окно.")
        try:
            token = self._token()
            self._budget -= 1
            self.requests += 1
            with self.http.stream(
                "POST",
                self.url + "/aggregation",
                headers={"Authorization": f"Bearer {token}"},
                params={"groupId": "-1", "limit": limit},
                json={"filter": query, "timeFrom": start, "timeTo": end},
                follow_redirects=False,
            ) as response:
                if response.status_code != 200:
                    raise _http_error(response.status_code)
                data = json.loads(read_limited(response, MAX_API_RESPONSE))
        except EventsAuthError:
            raise CollectorError("auth", "Не задан API-токен SIEM.") from None
        except httpx.TimeoutException:
            raise _http_error(408) from None
        except httpx.HTTPError:
            raise CollectorError("transport", "Не удалось получить ответ SIEM.") from None
        except ResponseTooLarge:
            raise CollectorError("limit", "Ответ агрегации SIEM слишком велик.") from None
        except (ValueError, RecursionError, httpx.InvalidURL):
            raise _invalid() from None

        if not isinstance(data, dict) or data.get("errors") or data.get("error"):
            raise _invalid()
        rows = data.get("rows")
        more = data.get("hasMoreResults")
        if type(more) is not bool or not isinstance(rows, list):
            raise _invalid()
        if more or len(rows) >= limit:
            raise CollectorError("limit", "Достигнут лимит групп SIEM.")
        if any(not isinstance(row, dict) for row in rows):
            raise _invalid()
        return rows

    def _verified(
        self, start: int, end: int, scope: str, *, by_time: bool = False
    ) -> list[tuple[Key, Stats]]:
        group, control = statements(scope, by_time=by_time)
        result: list[tuple[Key, Stats]] = []
        total = 0
        for row in self._read(start, end, group, GROUP_LIMIT):
            dims = row.get("groups")
            if not isinstance(dims, list) or len(dims) != len(FIELDS) + by_time:
                raise _invalid()
            dims = dims[: len(FIELDS)]
            if any(v is not None and not isinstance(v, str) for v in dims):
                raise _invalid()
            key = tuple((v or "").strip().casefold() for v in dims)
            n, first, last = _values(row, 3)
            if not n or not start * 1000 <= first <= last <= end * 1000:
                raise _invalid()
            if (n == 1 or by_time) and first != last:
                raise _invalid()
            result.append((key, (n, first, last)))
            total += n
        counts = self._read(start, end, control, 2)
        expected = _values(counts[0], 1)[0] if counts else 0
        if total != expected:
            raise CollectorError("mismatch", "Сумма групп не совпала с COUNT(*) в SIEM.")
        return result

    def _window(self, start: int, end: int, scope: str) -> Table:
        # The API takes integer seconds, both endpoints inclusive. MIN/MAX are in ms.
        full: Table = {}
        for key, stats in self._verified(start, end, scope):
            _merge(full, key, stats)
        stop = end * 1000
        if not any(first < stop == last for _, first, last in full.values()):
            return {k: v for k, v in full.items() if v[1] < stop}

        # Subtracting the count at 'end' cannot recover the preceding MAX(time).
        # Reconstruct the inclusive head and group only the last second by timestamp.
        # Check the recombined inclusive result against the original before returning.
        part: Table = {}
        cut = end - 1
        if start < cut:
            for key, stats in self._verified(start, cut, scope):
                _merge(part, key, stats)
        edge: Table = {}
        for key, stats in self._verified(cut, end, scope, by_time=True):
            if start < cut and stats[1] == cut * 1000:
                continue  # included in head
            _merge(edge if stats[1] == stop else part, key, stats)
        check = part.copy()
        for key, stats in edge.items():
            _merge(check, key, stats)
        if check != full:
            raise CollectorError("mismatch", "События на стыке окон изменились при проверке.")
        return part

    def _collect(self, start: int, end: int, scope: str, depth: int) -> Table:
        for attempt in range(2):
            try:
                return self._window(start, end, scope)
            except CollectorError as exc:
                if not attempt and exc.kind in _RETRY:
                    self.check_cancel()
                    sleep(0.5)
                    continue
                if exc.kind not in _SPLIT or depth >= MAX_DEPTH or end - start <= 1:
                    raise
                break
        mid = (start + end) // 2
        table = self._collect(start, mid, scope, depth + 1)
        for key, stats in self._collect(mid, end, scope, depth + 1).items():
            _merge(table, key, stats)
        return table

    def collect(self, start: int, end: int, scope_filter: str) -> list[dict[str, Any]]:
        """Collect [start, end) in epoch seconds, or fail the entire window."""
        if type(start) is not int or type(end) is not int or not 0 <= start < end:
            raise CollectorError("interval", "Некорректные границы окна SIEM.")
        self._budget = MAX_REQUESTS
        table = self._collect(start, end, scope_filter, 0)
        self.check_cancel()
        return [
            {**dict(zip(FIELDS, key, strict=True)), "count": n, "first_ms": first, "last_ms": last}
            for key, (n, first, last) in table.items()
        ]

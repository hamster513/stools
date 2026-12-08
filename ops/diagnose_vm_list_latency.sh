#!/bin/sh
# Один отчёт с Docker-хоста. Имена контейнеров можно задать через STOOLS_API_CONTAINER и STOOLS_WEB_CONTAINER.
set -uC
umask 077

usage() {
    printf '%s\n' 'sh diagnose_vm_list_latency.sh [--seconds 0..900]' \
        'Откройте медленный список VM один раз во время наблюдения (по умолчанию 60 с).' \
        'Для десятиминутного перехода используйте --seconds 660. Для разового снимка — --seconds 0.' \
        'Отчёт *.txt появится в текущем каталоге. База открывается только для чтения.'
}
seconds=60
case "$#:${1-}" in
    0:) ;;
    1:--help|1:-h) usage; exit 0 ;;
    2:--seconds) seconds=$2 ;;
    *) usage >&2; exit 2 ;;
esac
case "$seconds" in ''|*[!0-9]*|0?*|????*) usage >&2; exit 2 ;; esac
[ "$seconds" -le 900 ] || { usage >&2; exit 2; }

api=${STOOLS_API_CONTAINER:-stools-api-1}
web=${STOOLS_WEB_CONTAINER:-stools-web-1}
report="vm-list-latency-$(date -u +%Y%m%dT%H%M%SZ)-$$.txt"
exec 3>"$report" || exit 1
printf 'Отчёт: %s\nОткройте сейчас один раз проблемный список VM. Наблюдение: %s с.\n' "$report" "$seconds"
printf 'STools VM list latency v1 | UTC %s\n' "$(date -u +%FT%TZ)" >&3

# Ограничиваем и ожидание Docker daemon. timeout входит в GNU coreutils на Linux.
for cmd in docker timeout awk; do
    command -v "$cmd" >/dev/null 2>&1 || { printf 'Требуется команда %s\n' "$cmd" >&3; exit 1; }
done
image_version() {
    role=$1
    if metadata=$(timeout 8s docker inspect --type container -f \
        '{{.Image}}|{{.Config.Image}}|{{index .Config.Labels "org.opencontainers.image.revision"}}' "$2" 2>/dev/null); then
        # Отчёт не включает адрес реестра, произвольные метки образов или остальные labels.
        printf '%s\n' "$metadata" | awk -F'|' -v role="$role" '{
            id=$1; sub(/^sha256:/, "", id)
            if (id !~ /^[0-9a-f]+$/ || length(id)!=64) id="unknown"
            rev=$3; if (rev !~ /^[0-9a-f]+$/ || length(rev)<7 || length(rev)>64) rev="unknown"
            tag=$2; sub(/^.*\//, "", tag)
            if (tag !~ /:/ || tag ~ /@/) tag="custom"; else sub(/^.*:/, "", tag)
            if (tag !~ /^([0-9a-f]+(-(amd64|arm64))?|latest|v?[0-9]+\.[0-9]+\.[0-9]+)$/ || length(tag)>64) tag="custom"
            printf "%s image_id=%s revision=%s tag=%s\n", role, id, rev, tag
        }' >&3
    else
        printf '%s image: unavailable\n' "$role" >&3
    fi
}
image_version api "$api"
image_version web "$web"

result=0
if ! timeout "$((seconds + 90))s" docker exec -i \
    -e PGCONNECT_TIMEOUT=4 -e PYTHONDONTWRITEBYTECODE=1 \
    -e 'PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=5000 -c lock_timeout=700' \
    "$api" python -u - "$seconds" >&3 2>/dev/null <<'PYTHON'
import datetime as dt
import json
import re
import sys
import time
from contextlib import contextmanager

from sqlalchemy import text
from api.db.base import get_sessionmaker


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def ident(value):
    return value if re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]{0,62}", str(value)) else "-"


@contextmanager
def snapshot():
    with get_sessionmaker()() as db:
        db.execute(text("SET TRANSACTION READ ONLY"))
        db.execute(text("SET LOCAL statement_timeout = '5s'"))
        db.execute(text("SET LOCAL lock_timeout = '700ms'"))
        yield db


def unavailable(section, exc):
    code = getattr(getattr(exc, "orig", None), "sqlstate", "") or ""
    print(section, "unavailable:", ident(type(exc).__name__),
          code if re.fullmatch(r"[0-9A-Z]{5}", code) else "")


tables = ("vm_host_cve", "vm_cve", "vm_host", "vm_finding_state_ref", "platform_finding_state",
          "vm_sbom_confirmed_cve", "asset_observation", "vm_image", "vm_image_cve",
          "vm_ksc_cve", "vm_docker_snapshot", "vm_trend_card", "vm_trend_publication", "vm_trend_evidence")
try:
    from api.settings import get_settings
    print("request_timing_enabled:", getattr(get_settings(), "request_timing_enabled", "unknown"))
except Exception as exc:
    unavailable("request_timing", exc)

try:
    with snapshot() as db:
        print("postgres_version_num:", db.scalar(text("SHOW server_version_num")))
        heads = db.scalars(text("SELECT version_num FROM alembic_version ORDER BY version_num LIMIT 5"))
        print("alembic:", ",".join(h for h in heads if re.fullmatch(r"[0-9a-f]{6,40}", h)))
except Exception as exc:
    unavailable("versions", exc)

try:
    with snapshot() as db:
        print("\nTables: name | estimated live | estimated dead | modified since analyze | latest analyze UTC | heap+indexes MiB")
        for row in db.execute(text("""
            SELECT relname, n_live_tup, n_dead_tup, n_mod_since_analyze,
                   greatest(last_analyze,last_autoanalyze) AT TIME ZONE 'UTC',
                   pg_total_relation_size(relid)/1048576
            FROM pg_stat_user_tables WHERE schemaname=current_schema() AND relname=ANY(:tables)
            ORDER BY relname LIMIT 16"""), {"tables": list(tables)}):
            print(*row, sep=" | ")
except Exception as exc:
    unavailable("table stats", exc)

try:
    with snapshot() as db:
        print("\nIndexes: table | name | method | keys in order | unique | valid | ready | partial | MiB")
        for row in db.execute(text("""
            SELECT t.relname, i.relname, a.amname,
              ARRAY(SELECT (CASE WHEN k.pos>x.indnkeyatts THEN 'include ' ELSE '' END) ||
                           coalesce(c.attname::text, '<expression>') ||
                           (CASE WHEN pg_index_column_has_property(i.oid,k.pos::int,'desc') THEN ' DESC' ELSE '' END)
                    FROM unnest(x.indkey) WITH ORDINALITY AS k(num,pos)
                    LEFT JOIN pg_attribute c ON c.attrelid=t.oid AND c.attnum=k.num ORDER BY k.pos),
              x.indisunique, x.indisvalid, x.indisready, x.indpred IS NOT NULL, pg_relation_size(i.oid)/1048576
            FROM pg_index x JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_class t ON t.oid=x.indrelid
            JOIN pg_am a ON a.oid=i.relam JOIN pg_namespace n ON n.oid=t.relnamespace
            WHERE n.nspname=current_schema() AND t.relname=ANY(:tables)
            ORDER BY t.relname,i.relname LIMIT 64"""), {"tables": list(tables)}):
            table, name, method, keys, *flags = row
            keys = [k if re.fullmatch(r"(include )?([a-z_][a-z_0-9]*|<expression>)( DESC)?", k) else "?" for k in keys]
            print(ident(table), ident(name), ident(method), ", ".join(keys), *flags, sep=" | ")
except Exception as exc:
    unavailable("indexes", exc)


class FirstSelect(Exception):
    pass


class GetStatement:
    def __init__(self, bind):
        self.bind = bind

    def execute(self, statement):
        raise FirstSelect(statement)


def plan(level, section):
    from api.modules.vm.routers.vulns import router
    from api.modules.vm.services import query
    from api.modules.vm.services.settings import load_settings
    limit = 201 if any(r.path.endswith("/vulns/rows") for r in router.routes) else 200
    with snapshot() as db:
        f = query.VulnFilters(status=query.status_filter(None, None, False, False, login=""),
                             levels=load_settings(db).weights.levels,
                             level=frozenset({level}) if level else None)
        capture_db = GetStatement(db.get_bind())
        cached = None
        if section != "rows" and f.data_empty():
            from api.db.models import AppSetting
            from api.modules.vm.services.stats import STATS_KEY
            entry = db.get(AppSetting, STATS_KEY)
            stats = json.loads(entry.value_json) if entry and entry.value_json else {}
            cached = stats.get("facets")
            if not stats:
                print("Stored vm.stats is empty; a list request may rebuild statistics.")
        # Перехватываем SELECT штатной функции до исполнения. Диагностика не пересчитывает пустой кэш.
        try:
            if section == "rows":
                query.page_items(capture_db, f, "risk_desc", limit, 0)
            elif section == "filter counts":
                query.data_facets(capture_db, f, cached)
            else:
                total_all = sum(cached["risk"].values()) if cached and "risk" in cached else None
                query.status_facets(capture_db, f, total_all)
        except FirstSelect as capture:
            stmt = capture.args[0]
        else:
            print(section, level or "all risks", "completed from cache without SELECT")
            return
        if not stmt.is_select:
            raise ValueError("expected select")
        compiled = stmt.compile(db.get_bind(), compile_kwargs={"literal_binds": True})
        tree = db.connection().exec_driver_sql("EXPLAIN (FORMAT JSON) " + str(compiled)).scalar_one()[0]["Plan"]
    print("\nEstimated plan (no execution):", section, "open,", level or "all risks",
          "LIMIT " + str(limit) if section == "rows" else "")

    def walk(node, depth=0):
        yield depth, node
        for child in node.get("Plans", []):
            yield from walk(child, depth + 1)

    for depth, node in walk(tree):
        if depth > 3 and node.get("Relation Name") != "vm_host_cve" and "vm_host_cve" not in node.get("Index Name", ""):
            continue
        print("  " * min(depth, 7), node["Node Type"], "rows_est", node["Plan Rows"],
              "table", ident(node.get("Relation Name", "")), "index", ident(node.get("Index Name", "")),
              "sort_keys", len(node.get("Sort Key", [])), "presorted", len(node.get("Presorted Key", [])))


for level in (None, "high"):
    for section in ("rows", "filter counts", "status counts"):
        try:
            plan(level, section)
        except Exception as exc:
            unavailable(section + " plan " + (level or "all"), exc)

print("\nActivity UTC: category | wait type | wait event | active sessions | longest seconds | max blockers")
activity = text("""
    WITH active AS (
      SELECT pid, query, wait_event_type, wait_event, query_start FROM pg_stat_activity
      WHERE datname=current_database() AND backend_type='client backend' AND pid<>pg_backend_pid()
        AND state='active' ORDER BY query_start LIMIT 64
    )
    SELECT CASE WHEN ltrim(query) ~* '^(insert|update|delete|copy|truncate|alter|create)' THEN 'writer'
                WHEN ltrim(query) ~* '^select[[:space:]]+vm_(risk_)?host_cve[.]host_id,' THEN 'VM list rows'
                WHEN query ~* 'vm_(risk_host|host_cve|image|cve|ksc_cve|docker_|trend_)' AND query ~* '(count[(]|grouping)' THEN 'VM counts/aggregation'
                WHEN query ~* 'vm_(risk_host|host_cve|image|cve|ksc_cve|docker_|trend_)' THEN 'VM query'
                ELSE 'other' END, wait_event_type, wait_event, count(*),
           max(extract(epoch FROM clock_timestamp()-query_start))::int,
           max(CASE WHEN wait_event_type='Lock' THEN cardinality(pg_blocking_pids(pid)) ELSE 0 END)
    FROM active GROUP BY 1,2,3 ORDER BY 1,4 DESC LIMIT 12""")
until = time.monotonic() + int(sys.argv[1])
while True:
    try:
        with snapshot() as db:
            rows = db.execute(activity).all()
            print(utc())
            for category, kind, event, active, age, blockers in rows:
                print(category, ident(kind or "no_reported_wait"), ident(event or "-"), active, age, blockers, sep=" | ")
            if not rows:
                print("no visible active client queries")
    except Exception as exc:
        unavailable("activity", exc)
        break
    remaining = until - time.monotonic()
    if remaining <= 0:
        break
    time.sleep(min(10, remaining))
PYTHON
then
    printf 'API/DB probe unavailable or exceeded its time budget.\n' >&3
    result=1
fi

printf '\nHTTP request_timing: UTC | route | status | app_ms | sql_ms | queries | bytes | request_id\n' >&3
# Не выводим исходные логи, URL запроса и его параметры. Только поля известного формата.
timeout 10s docker logs --timestamps --since 20m --tail 800 "$api" 2>&1 | awk '
    /request_timing id=/ {
        stamp=$1; if (stamp !~ /^[0-9T:Z.+-]+$/) stamp="-"
        for (i=1;i<=NF;i++) if ($i ~ /(^|[^[:alnum:]_])request_timing$/) break
        if (i+8>NF) next
        id=$(i+1); sub(/^id=/,"",id)
        if (length(id)!=32 || id !~ /^[0-9a-f]+$/ || $(i+2)!="method=GET") next
        route=$(i+3); sub(/^route=/,"",route)
        if (route !~ /^\/api\/vm\/(overview|vulns|cve|ksc-vulns|trends|images|images\/by-host|images\/\{image_id\}\/vulns)(\/(rows|facets|count))?$/) next
        if ($(i+4)!~/^status=[0-9][0-9][0-9]$/ || $(i+5)!~/^duration_ms=[0-9]+(\.[0-9]+)?$/ ||
            $(i+6)!~/^sql_ms=[0-9]+(\.[0-9]+)?$/ || $(i+7)!~/^sql_count=[0-9]+$/ ||
            $(i+8)!~/^response_bytes=([0-9]+|None)$/) next
        line=stamp " | " route
        for (j=4;j<=8;j++) { v=$(i+j); sub(/^[a-z_]+=/,"",v); line=line " | " v }
        rows[n++%32]=line " | " id
    }
    END {
        if (!n) print "No matching completed requests in the recent log window."
        for (i=(n>32?n-32:0);i<n;i++) print rows[i%32]
    }' >&3
printf '\nEnd UTC %s\n' "$(date -u +%FT%TZ)" >&3
printf 'Готово: %s\n' "$report"
exit "$result"

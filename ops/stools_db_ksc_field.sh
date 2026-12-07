#!/bin/sh
# Resolve a KSC diagnostic field position without returning its contents.
set -eu

usage() {
    cat <<'USAGE'
sh stools_db_ksc_field.sh [--field ID POSITION] [--binary-fields] [--full] [--postgres-image IMAGE] DUMP
  DUMP             Файл pg_dump -Fc или каталог с database.dump.
  По умолчанию     Восстановить только public.ksc_software.
  --field ID POSITION  Имя и длина поля raw_json по ID строки и позиции с единицы.
  --binary-fields  Перечислить двоичные поля верхнего уровня, число вхождений
                   и минимальную/максимальную длину Base64. Можно совместить с --field.
  --full           Восстановить всю БД перед тем же запросом.
  --postgres-image Локальный образ PostgreSQL (по умолчанию postgres:16-alpine).
Для повторной проверки сохраните ID и позицию поля через пробел в первой строке
файла stools_db_ksc_field.local рядом со скриптом. Без флагов будет проверяться
это поле. Если файла нет, выводится сводка. Явные флаги выбирают режим запуска.
В stdout выводится JSON. Содержимое значений в отчёт не входит.
USAGE
}

fail() { printf 'Ошибка: %s\n' "$1" >&2; exit 1; }
positive_integer() {
    case "$1" in ''|*[!0-9]*) return 1 ;; *[1-9]*) return 0 ;; *) return 1 ;; esac
}
mode=table
image=postgres:16-alpine
row_id=
field_pos=
want_field=false
binary_fields=false
dump=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --full) mode=full ;;
        --field)
            [ "$#" -ge 3 ] || fail 'Для --field укажите ID строки и позицию поля.'
            positive_integer "$2" && positive_integer "$3" || fail 'ID и позиция должны быть положительными целыми числами.'
            row_id=$2
            field_pos=$3
            want_field=true
            shift 2 ;;
        --binary-fields) binary_fields=true ;;
        --postgres-image)
            [ "$#" -ge 2 ] || fail 'Для --postgres-image укажите имя образа.'
            shift
            image=$1 ;;
        -h|--help) usage; exit 0 ;;
        -*) usage >&2; exit 2 ;;
        *)
            [ -z "$dump" ] || fail 'Укажите один исходный дамп.'
            dump=$1 ;;
    esac
    shift
done
if [ "$want_field" = false ] && [ "$binary_fields" = false ]; then
    defaults="$(dirname "$0")/stools_db_ksc_field.local"
    if [ -f "$defaults" ]; then
        read -r row_id field_pos < "$defaults" || :
        positive_integer "$row_id" && positive_integer "$field_pos" ||
            fail 'В stools_db_ksc_field.local укажите два положительных числа через пробел: ID и позицию поля.'
        want_field=true
    else
        binary_fields=true
    fi
fi
[ -n "$dump" ] || { usage >&2; exit 2; }
[ ! -d "$dump" ] || dump="$dump/database.dump"
[ -f "$dump" ] && [ -r "$dump" ] || fail 'Исходный дамп недоступен для чтения.'
[ "$(dd bs=5 count=1 < "$dump" 2>/dev/null)" = PGDMP ] || fail 'Ожидается custom-дамп pg_dump -Fc.'
case "$image" in ''|-*) fail 'Некорректное имя образа PostgreSQL.' ;; esac

# stdin carries only the archive. The server uses a Unix socket and an anonymous volume.
probe=$(cat <<'CONTAINER'
set -eu
umask 077
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
row_id=$2
field_pos=$3
want_field=$4
binary_fields=$5
if ! initdb -D "$PGDATA" --username=postgres --encoding=UTF8 --locale=C --auth=trust >/dev/null 2>/tmp/initdb.err; then
    tail -10 /tmp/initdb.err >&2
    exit 1
fi
pg_ctl -D "$PGDATA" -l /dev/null -o "-k /tmp -c listen_addresses=''" -w -t 60 start >/dev/null

if [ "$1" = full ]; then
    printf '%s\n' 'Восстановление всей БД во временном PostgreSQL…' >&2
    set --
else
    printf '%s\n' 'Восстановление public.ksc_software во временном PostgreSQL…' >&2
    set -- --schema=public --table=ksc_software --strict-names
fi

# Waiting on a child lets the signal traps interrupt a large restore.
exec 3<&0
pg_restore --dbname=postgres --exit-on-error --single-transaction --no-owner \
    --no-privileges --no-tablespaces "$@" <&3 3<&- >/dev/null 2>/tmp/restore.err &
restore_pid=$!
exec 3<&-
if wait "$restore_pid"; then
    :
else
    rc=$?
    if grep -Fq 'No space left on device' /tmp/restore.err; then
        printf '%s\n' 'Ошибка pg_restore: закончилось место на диске Docker.' >&2
    elif grep -Fq 'unsupported version' /tmp/restore.err; then
        printf '%s\n' 'Ошибка pg_restore: версия архива не поддерживается. Укажите совместимый --postgres-image.' >&2
    elif grep -Eq 'table "ksc_software" not found|no matching tables|did not find any table' /tmp/restore.err; then
        printf '%s\n' 'Ошибка pg_restore: в дампе не найдена public.ksc_software.' >&2
    else
        printf 'Ошибка восстановления pg_restore (код %s).\n' "$rc" >&2
    fi
    exit "$rc"
fi

sql() {
    PGOPTIONS='-c default_transaction_read_only=on -c search_path=pg_catalog' \
        psql -XqAt --dbname=postgres -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate "$@"
}

report() {
    missing=0
    target=null
    if [ "$want_field" = true ]; then
        target=$(sql -v row_id="$row_id" -v field_pos="$field_pos" <<'SQL'
SELECT json_build_object('ksc_field', f.key, 'encoded_chars', length(f.val ->> 'value'))
FROM public.ksc_software AS s
CROSS JOIN LATERAL json_each((CASE WHEN left(ltrim(s.raw_json, E' \t\n\r'), 1) = '{'
                                   THEN s.raw_json ELSE '{}' END)::json) WITH ORDINALITY AS f(key, val, pos)
WHERE s.id = :'row_id'::bigint AND f.pos = :'field_pos'::bigint
LIMIT 1;
SQL
)
        if [ -z "$target" ]; then
            printf 'В дампе не найдена запись id=%s или поле raw_json на позиции %s.\n' "$row_id" "$field_pos" >&2
            missing=1
            target=null
        fi
    fi
    if [ "$binary_fields" = true ]; then
        printf '%s\n' 'Подсчёт двоичных полей верхнего уровня public.ksc_software.raw_json…' >&2
        fields=$(sql <<'SQL'
SELECT coalesce(json_agg(fields ORDER BY ksc_field), '[]'::json)
FROM (
    SELECT f.key AS ksc_field, count(*) AS occurrences,
           min(length(f.val ->> 'value')) AS min_encoded_chars,
           max(length(f.val ->> 'value')) AS max_encoded_chars
    FROM public.ksc_software AS s
    CROSS JOIN LATERAL json_each((CASE WHEN left(ltrim(s.raw_json, E' \t\n\r'), 1) = '{'
                                       THEN s.raw_json ELSE '{}' END)::json) AS f(key, val)
    WHERE f.val ->> 'type' = 'binary'
    GROUP BY f.key
) AS fields;
SQL
)
        if [ "$want_field" = true ]; then
            printf '{"target":%s,"binary_fields":%s}\n' "$target" "$fields"
        else
            printf '{"binary_fields":%s}\n' "$fields"
        fi
    elif [ "$missing" = 0 ]; then
        printf '%s\n' "$target"
    fi
    return "$missing"
}
# The parent can receive a signal while PostgreSQL scans a large inventory.
report &
wait "$!"
CONTAINER
)

exec docker run --rm --init --interactive --pull=never --network=none --log-driver=none \
    --label stools.ksc-field-query=1 --user=postgres --cap-drop=ALL --security-opt=no-new-privileges \
    --mount type=volume,dst=/var/lib/postgresql/data \
    -e PGDATA=/var/lib/postgresql/data/work -e PGHOST=/tmp -e PGUSER=postgres \
    -e PGCLIENTENCODING=UTF8 -e LC_ALL=C --entrypoint /bin/sh \
    "$image" -c "$probe" stools-ksc-field "$mode" "$row_id" "$field_pos" "$want_field" "$binary_fields" < "$dump"

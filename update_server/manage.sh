#!/bin/sh
# Linux operator commands. No credentials in arguments, environment or generated config.
set -eu
umask 077
cd "$(dirname "$0")"
UPDATES_UID=$(id -u)
UPDATES_GID=$(id -g)
if [ "$UPDATES_UID" = 0 ]; then
  echo 'Запустите от непривилегированной учётной записи с доступом к Docker.' >&2
  exit 1
fi
: "${UPDATES_STATE:=$HOME/.local/share/stools-updates}"
: "${UPDATES_TAG:=mirror-amd64}"
export UPDATES_STATE UPDATES_UID UPDATES_GID UPDATES_TAG
case "$UPDATES_STATE" in
  /*) ;;
  *) echo 'Требуется абсолютный путь UPDATES_STATE.' >&2; exit 1 ;;
esac
compose() {
  docker compose --env-file /dev/null -p stools-updates -f compose.yml "$@"
}
guard_state() {
  test -d "$UPDATES_STATE" && test ! -L "$UPDATES_STATE" &&
    test "$(stat -c '%u:%a' "$UPDATES_STATE")" = "$UPDATES_UID:700" ||
    { echo 'Проверьте владельца и права 0700 каталога состояния.' >&2; exit 1; }
}
require_stopped() {
  running=$(compose ps --status running -q admin delivery)
  test -z "$running" ||
    { echo 'Сначала остановите админку и выдачу.' >&2; exit 1; }
}
case "${1:-}" in
  check)
    compose config --quiet
    for role in admin delivery collector publisher; do
      docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "stools-update-$role:$UPDATES_TAG"
    done ;;
  init)
    test "$#" -eq 2 && test -t 0 && test -t 1 ||
      { echo 'В терминале укажите init и DNS-имя или IP сервера.' >&2; exit 1; }
    mkdir -p "$UPDATES_STATE"
    guard_state
    require_stopped
    for dir in admin keys usage packages collector exchange scratch run; do
      mkdir -p "$UPDATES_STATE/$dir"
    done
    if [ ! -f "$UPDATES_STATE/signing/ed25519.pem" ]; then
      docker run --rm --pull never --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges:true --user "$UPDATES_UID:$UPDATES_GID" \
        --mount "type=bind,src=$UPDATES_STATE,dst=/state" --entrypoint python \
        "stools-update-publisher:$UPDATES_TAG" -m update_server.provision "$2"
    fi
    for file in admin-tls/server.key delivery-tls/server.key public/admin-ca.pem public/delivery-ca.pem public/signing.pem; do
      test -s "$UPDATES_STATE/$file" || { echo 'Неполный комплект доверия.' >&2; exit 1; }
    done
    compose run --rm --no-deps --pull never admin init ;;
  closed|listen)
    guard_state
    test -s "$UPDATES_STATE/admin/admin.sqlite3" && test -s "$UPDATES_STATE/keys/keys.sqlite3.epoch" ||
      { echo 'Требуется инициализация либо восстановление.' >&2; exit 1; }
    if [ "$1" = listen ]; then
      : "${UPDATES_BIND:?set client-facing address after approving ingress}"
      compose -f listen.yml up -d --no-build --pull never
    else
      compose up -d --no-build --pull never
    fi ;;
  show-path|change-path|reset-admin)
    guard_state
    compose run --rm --no-deps --pull never admin "$1" ;;
  revoke-all)
    guard_state
    require_stopped
    compose run --rm --no-deps --pull never admin revoke-all ;;
  status) compose ps ;;
  stop) compose stop ;;
  *) echo 'check | init HOST | closed | listen | status | stop | show-path | change-path | reset-admin | revoke-all' >&2; exit 2 ;;
esac

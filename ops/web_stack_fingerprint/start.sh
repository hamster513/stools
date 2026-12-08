#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
bundle_dir="$PWD"
if [[ -f scanner/collect_bundle.py ]]; then cd scanner; fi
umask 077
if [[ "${1:-}" == "--dry-run" ]]; then
  exec python3 collect_bundle.py --dry-run
fi
if [[ "$(uname -s)" != Linux ]] || ! command -v apt-get >/dev/null; then
  printf '%s\n' 'Run this kit on Kali Linux.' >&2
  exit 1
fi
printf '%s\n' '[1/4] Проверка системных зависимостей…'
packages=()
for pair in 'python3:python3' 'unshare:util-linux' 'ip:iproute2' 'httpx-toolkit:httpx-toolkit' 'whatweb:whatweb' 'node:nodejs'; do
  command -v "${pair%%:*}" >/dev/null || packages+=("${pair#*:}")
done
if ! dpkg-query -W -f='${Status}' libatomic1 2>/dev/null | grep -q 'install ok installed'; then packages+=(libatomic1); fi
if ! python3 -c 'import venv, ensurepip' 2>/dev/null; then packages+=(python3-venv); fi
if ((${#packages[@]})); then
  admin=()
  if ((EUID != 0)); then admin=(sudo); fi
  printf '%s\n' 'Installing missing Kali packages (internet/sudo required)...'
  "${admin[@]}" apt-get update
  "${admin[@]}" apt-get install -y -- "${packages[@]}"
fi
printf '%s\n' '[2/4] Подготовка окружения Python…'
python3 -m venv .venv
if ! .venv/bin/python -c 'import cryptography, yaml; from importlib.metadata import version; assert version("playwright") == "1.65.1"' 2>/dev/null; then
  .venv/bin/python -m pip install -r requirements-start.txt
fi
export PLAYWRIGHT_BROWSERS_PATH="$PWD/.browsers"
if ! .venv/bin/python -c 'from pathlib import Path; from playwright.sync_api import sync_playwright; p=sync_playwright().start(); assert Path(p.chromium.executable_path).is_file(); p.stop()' 2>/dev/null; then
  printf '%s\n' 'Установка Chromium, совместимого с Playwright 1.65.1…'
  .venv/bin/python -m playwright install --with-deps chromium
fi
printf '%s\n' '[3/4] Проверка готовности сканера…'
# Missing namespace support must be visible before a long scan begins.
if ! .venv/bin/python scanner.py --check --config config.safe.yaml; then
  printf '%s\n' 'Preflight failed. Check httpx-toolkit, WhatWeb and unshare -Urn support on Kali.' >&2
  exit 1
fi
printf '%s\n' '[4/4] Сбор данных. Прогресс и результаты появятся ниже.'
exec .venv/bin/python -u collect_bundle.py --output-dir "$bundle_dir"

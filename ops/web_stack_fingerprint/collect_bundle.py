#!/usr/bin/env python3
"""Run the issued scope in bounded batches and package complete/partial reports."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parent


HEARTBEAT_SECONDS = 10


def wait_with_progress(child, jsonl_path, targets, done, total, started):
    position = 0
    reported = set()
    last_notice = time.monotonic()

    def show(message):
        elapsed = int(time.monotonic() - started)
        print(f'[{done}/{total} · {done / total:.0%} · {elapsed // 60:02}:{elapsed % 60:02}] {message}', flush=True)

    def current():
        return next((target for index, target in enumerate(targets) if index not in reported), None)

    show('Проверяется: ' + targets[0])
    while True:
        try:
            code = child.wait(timeout=min(1, HEARTBEAT_SECONDS))
        except subprocess.TimeoutExpired:
            code = None
        previous_count = len(reported)
        try:
            with jsonl_path.open(encoding='utf-8') as stream:
                stream.seek(position)
                while True:
                    line = stream.readline()
                    if not line.endswith('\n'):
                        break  # The writer may still be completing this record.
                    position = stream.tell()
                    try:
                        site = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(site, dict):
                        continue
                    index = site.get('input_index')
                    if type(index) is not int or not 0 <= index < len(targets) or index in reported or site.get('target') != targets[index]:
                        continue
                    reported.add(index)
                    done += 1
                    status = {'completed': 'готово', 'partial': 'частичный результат', 'skipped': 'пропущен', 'failed': 'ошибка', 'aborted': 'прерван'}.get(site.get('scan_status'), 'обработан')
                    http = (site.get('http') or {}).get('status_code') or '—'
                    redirects = (site.get('http') or {}).get('redirects') or []
                    destination = redirects[-1].get('to_url') if redirects and isinstance(redirects[-1], dict) else None
                    if isinstance(destination, str):
                        destination = ''.join(char for char in destination if ord(char) >= 32 and ord(char) != 127)
                        status = 'перенаправление на ' + destination
                    show(f'{targets[index]} — {status}; HTTP {http}')
        except FileNotFoundError:
            pass
        if code is not None:
            return code, done
        changed = len(reported) != previous_count
        if changed or time.monotonic() - last_notice >= HEARTBEAT_SECONDS:
            target = current()
            show(('Проверяется: ' + target) if target else 'Сохранение отчёта партии…')
            last_notice = time.monotonic()


def collect(root=ROOT, dry_run=False, output_dir=None):
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('schema') != 'stools.external-domains.collection/v1':
        raise ValueError('Unsupported collection manifest')
    targets = manifest['targets']
    urls = (root / 'urls.txt').read_text(encoding='utf-8').splitlines()
    if urls != targets or not 1 <= len(targets) <= 20000 or len(set(targets)) != len(targets):
        raise ValueError('urls.txt differs from the issued scope')
    for name, digest in manifest['scanner_sha256'].items():
        file = root / name
        if name == 'start.sh' and not file.is_file():
            file = root.parent / name
        if Path(name).name != name or hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError('Collection file changed: ' + name)
    if dry_run:
        print(json.dumps({'domains': len(manifest['domains']), 'targets': len(targets), 'batches': (len(targets) + 99) // 100}))
        return 0
    started = time.monotonic()
    done = 0
    print(f'Начинаем сбор: {len(manifest["domains"])} доменов, {len(targets)} адресов HTTP/HTTPS.', flush=True)
    print('Ctrl+C остановит сбор и сохранит уже полученные результаты.', flush=True)
    run_id = str(uuid.uuid4())
    work = root / 'runs' / run_id
    (work / 'reports').mkdir(parents=True)
    stopped = False
    child = None
    def stop(signum, _frame):
        nonlocal stopped
        stopped = True
        if child is not None and child.poll() is None:
            child.send_signal(signum)
    old = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    completed = []
    failed = False
    try:
        for number, first in enumerate(range(0, len(targets), 100), 1):
            if stopped:
                break
            input_file = work / f'urls-{number:04}.txt'
            input_file.write_text('\n'.join(targets[first:first + 100]) + '\n', encoding='utf-8')
            report = work / 'reports' / f'{number:04}.json'
            print(f'Партия {number}/{(len(targets) + 99) // 100}: {min(100, len(targets)-first)} адресов', flush=True)
            child = subprocess.Popen([sys.executable, str(root / 'scanner.py'), '--input', str(input_file),
                '--config', str(root / 'config.safe.yaml'), '--scope-input', str(root / 'urls.txt'), '--output', str(report),
                '--jsonl', str(report.with_suffix('.jsonl')), '--confirm-authorized'], cwd=root)
            code, done = wait_with_progress(child, report.with_suffix('.jsonl'), targets[first:first + 100], done, len(targets), started)
            if report.is_file():
                completed.append(report.relative_to(work).as_posix())
            if code != 0:
                failed = True
            if stopped or code in (130, 143, -signal.SIGINT, -signal.SIGTERM):
                stopped = True
                break
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)
    if not completed:
        raise RuntimeError('No reports produced. Check dependencies and scanner errors above.')
    result = {'schema': 'stools.external-domains.results/v1', 'bundle_id': manifest['bundle_id'],
              'run_id': run_id, 'created_at': datetime.now(timezone.utc).isoformat(),
              'interrupted': stopped, 'scanner_errors': failed, 'scanner_sha256': manifest['scanner_sha256'], 'reports': completed}
    print(f'Обработано {done}/{len(targets)} адресов. Упаковываем отчёты…', flush=True)
    destination = (output_dir or root) / f'external-domains-results-{run_id}.zip'
    with zipfile.ZipFile(destination, 'x', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('manifest.json', json.dumps(result, indent=2))
        for name in completed:
            archive.write(work / name, name)
    print('Архив готов. Загрузите его в Настройки → Assets → External domains:\n' + str(destination), flush=True)
    if stopped or failed:
        print('Сбор завершён не полностью. В архиве сохранены доступные результаты и ошибки.', flush=True)
    return 130 if stopped else 1 if failed else 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--output-dir', type=Path, help='directory for the final report archive')
    args = parser.parse_args()
    try:
        sys.exit(collect(dry_run=args.dry_run, output_dir=args.output_dir))
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)

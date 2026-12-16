#!/usr/bin/env python3
"""Export and install an anonymized STools Radar slice. Host Python 3.7+, no pip."""

import argparse
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path

# This program comes only from the operator's checkout (or the self-contained
# tool). The separately framed DATA archive is never imported as Python.
BOOTSTRAP = """
import importlib, io, json, logging, os, pathlib, re, struct, sys, tempfile, zipfile
logging.disable(logging.CRITICAL)
os.umask(0o077)
try:
    import api.platform
    try:
        installed = getattr(importlib.import_module('api.platform.radar_bundle'), 'RUNTIME_PROTOCOL', None) == 1
        sys.modules.pop('api.platform.radar_bundle', None)
    except ModuleNotFoundError:
        installed = False
    size, = struct.unpack('!I', sys.stdin.buffer.read(4))
    if not 0 < size <= 4194304:
        raise ValueError()
    code = sys.stdin.buffer.read(size)
    with tempfile.TemporaryDirectory(prefix='stools-radar-cli-') as work:
        pkg = pathlib.Path(work, 'radar_bundle')
        pkg.mkdir()
        with zipfile.ZipFile(io.BytesIO(code)) as z:
            for entry in z.infolist():
                if not re.fullmatch(r'[a-z_][a-z_0-9]*[.]py', entry.filename) or entry.file_size > 4194304:
                    raise ValueError()
                (pkg / entry.filename).write_bytes(z.read(entry))
        api.platform.__path__.insert(0, work)
        if hasattr(api.platform, 'radar_bundle'):
            delattr(api.platform, 'radar_bundle')
        worker = importlib.import_module('api.platform.radar_bundle.worker')
        sys.exit(worker.main(json.loads(sys.argv[1]), installed=installed))
except KeyboardInterrupt:
    sys.exit(130)
except Exception as e:
    print('Не удалось запустить обработчик в контейнере API ('+type(e).__name__+'). Проверьте совместимость версии.', file=sys.stderr)
    sys.exit(1)
"""


class OperatorError(Exception):
    pass


def _path(value):
    return Path(value).expanduser()


def _helpers():
    executable = Path(sys.argv[0]).resolve()
    if executable.is_file() and zipfile.is_zipfile(str(executable)):
        with zipfile.ZipFile(str(executable)) as archive:
            return {n[8:]: archive.read(n) for n in archive.namelist() if n.startswith("helpers/")}
    folder = Path(__file__).resolve().parents[1] / "backend/api/platform/radar_bundle"
    if not (folder / "worker.py").is_file():
        raise OperatorError("Запустите скрипт из checkout STools или используйте автономную копию, созданную командой pack.")
    return {f.name: f.read_bytes() for f in sorted(folder.glob("*.py"))}


@contextmanager
def _new_file(destination, mode=0o600):
    """Publish a completed file on the same filesystem, without overwriting a concurrent export."""
    if destination.exists() or destination.is_symlink():
        raise OperatorError("Выходной файл уже существует. Укажите новое имя.")
    fd, name = tempfile.mkstemp(prefix=".stools-radar-", dir=str(destination.parent))
    try:
        with os.fdopen(fd, "w+b") as dst:
            yield dst
            dst.flush()
            os.fsync(dst.fileno())
            os.fchmod(dst.fileno(), mode)
        os.link(name, str(destination))
    finally:
        os.unlink(name)


def _pack(destination):
    source_file = Path(__file__).resolve()
    if source_file.is_file():
        main = source_file.read_bytes()
    else:
        with zipfile.ZipFile(sys.argv[0]) as own:
            main = own.read("__main__.py")
    with _new_file(destination, 0o700) as output:
        output.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(output, "a", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("__main__.py", main)
            for name, code in _helpers().items():
                archive.writestr("helpers/" + name, code)
    print("Автономный скрипт готов.")


def _key(path):
    if path is None:
        return os.urandom(32)
    try:
        fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
                raise OperatorError("Для ключа нужен обычный файл текущего пользователя с правами 600.")
            value = f.read(33)
            if len(value) != 32:
                raise OperatorError("Файл ключа должен содержать ровно 32 байта.")
            return value
    with os.fdopen(fd, "wb") as f:
        value = os.urandom(32)
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
    return value


def _invoke(args, output, *, key=None, archive=None):
    helpers = io.BytesIO()
    with zipfile.ZipFile(helpers, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in _helpers().items():
            z.writestr(name, data)
    payload = helpers.getvalue()
    options = {k: getattr(args, k, None) for k in ("action", "max_gib", "max_record_mib", "apply", "package_id")}
    if args.container:
        if args.container.startswith("-"):
            raise OperatorError("Некорректное имя контейнера API.")
        command = ["docker", "exec", "-i", args.container]
    else:
        command = ["docker", "compose"]
        for file in args.compose_file or []:
            command.extend(["-f", str(file)])
        command.extend(["exec", "-T", "api"])
    command.extend(["python", "-c", BOOTSTRAP, json.dumps(options)])
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=output)
    try:
        try:
            with proc.stdin as writer:
                writer.write(struct.pack("!I", len(payload)))
                writer.write(payload)
                if key is not None:
                    writer.write(key)
                if archive is not None:
                    shutil.copyfileobj(archive, writer, 1024**2)
        except BrokenPipeError:
            pass
        if proc.wait():
            raise OperatorError("Операция не завершена. См. сообщение контейнера выше.")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait()


def _positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("ожидается положительное целое число")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group()
    target.add_argument("-f", "--compose-file", action="append", type=_path, help="файл Compose, можно повторять")
    target.add_argument("--container", help="запущенный контейнер API вместо сервиса Compose")
    parser.add_argument("--max-gib", type=_positive, default=64, help="предел распакованного архива в GiB (64)")
    parser.add_argument("--max-record-mib", type=_positive, default=256, help="предел одной записи/снимка в MiB (256)")
    sub = parser.add_subparsers(dest="action", required=True)
    pack = sub.add_parser("pack", help="собрать один переносимый скрипт для сервера без checkout")
    pack.add_argument("output", type=_path)
    export = sub.add_parser("export", help="создать обезличенный архив в исходном контуре")
    export.add_argument("output", type=_path)
    export.add_argument("--key-file", type=_path, help="локальный ключ для повторяемых псевдонимов, создаётся при первом запуске")
    for cmd in ("verify", "import"):
        action = sub.add_parser(cmd, help="проверить архив" if cmd == "verify" else "предпросмотр или активация на стенде")
        action.add_argument("archive", type=_path)
        if cmd == "import":
            action.add_argument("--apply", metavar="КОД", help="код конкретного архива и стенда из предпросмотра")
    restore = sub.add_parser("rollback", help="вернуть предыдущее поколение Радара")
    restore.add_argument("package_id", help="ID текущего пакета из результата импорта")
    args = parser.parse_args(argv)
    try:
        if args.action == "pack":
            _pack(args.output)
        elif args.action == "export":
            if args.key_file is not None and args.key_file.resolve() == args.output.resolve():
                raise OperatorError("Ключ и архив должны храниться в разных файлах.")
            with _new_file(args.output) as output:
                _invoke(args, output, key=_key(args.key_file))
                output.flush()
                output.seek(0)
                with zipfile.ZipFile(output) as completed:
                    if completed.testzip():
                        raise OperatorError("Повреждён поток выгрузки.")
                    manifest = json.loads(completed.read("manifest.json").decode())
            print("Архив готов. Пакет " + manifest["package_id"] + ".")
            print("Вложенных полей вне разрешённой схемы пропущено:", manifest["omitted_fields"])
        elif args.action == "rollback":
            _invoke(args, sys.stdout)
        else:
            with args.archive.open("rb") as archive:
                _invoke(args, sys.stdout, archive=archive)
    except KeyboardInterrupt:
        return 130
    except OperatorError as exc:
        print("Ошибка: " + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, zipfile.BadZipFile, KeyError) as exc:
        print(f"Не удалось прочитать или записать файл ({type(exc).__name__}). Проверьте каталог, права и свободное место.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

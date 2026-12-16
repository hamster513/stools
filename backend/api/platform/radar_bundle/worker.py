"""In-container half of the operator CLI. stdout is a data channel during export."""

import io
import json
import logging
import sys
import tempfile
import zipfile
from contextlib import redirect_stdout

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from api.db.base import get_engine
from api.settings import get_settings

from .archive import Bundle, Limits, write_bundle
from .errors import BundleError
from .install import _pointer, install, preview, revision, rollback


def export(engine, data_dir, out, key, limits, *, progress=None):
    from .privacy import Masker
    from .selection import Selection
    from .topology import fingerprints

    with Session(engine) as db, db.begin():
        db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
        rev = revision(db)
        if _pointer(db)["package_id"]:
            raise BundleError("На источнике активен диагностический срез. Для экспорта выберите исходную БД.")
        masker = Masker(key)
        result = Selection(db, data_dir, masker)
        as_of = db.scalar(text("SELECT CURRENT_DATE"))
        if progress:
            progress("Сверяю исходные маршруты и связи Радара…")
        proof = fingerprints(result)
        if progress:
            progress("Обезличиваю записи и записываю архив…")
        return write_bundle(out, result, rev, proof, limits, as_of=as_of)


def run(options, source, output, *, installed):
    action = options["action"]
    limits = Limits(options["max_gib"] * 1024**3, options["max_record_mib"] * 1024**2)
    if min(limits.total, limits.record) <= 0:
        raise BundleError("Пределы размера должны быть положительными.")
    if action == "export":
        key = source.read(32)
        if len(key) != 32:
            raise BundleError("Требуется 32-байтный ключ обезличивания.")
        export(get_engine(), get_settings().data_dir, output, key, limits,
               progress=lambda message: print(message, file=sys.stderr, flush=True))
        return
    if action in ("import", "rollback") and not installed:
        raise BundleError("Для импорта и отката стенду нужен образ API с поддержкой диагностического Радара.")
    if action == "rollback":
        result = rollback(get_engine(), get_settings().data_dir, options["package_id"])
    elif action in ("verify", "import"):
        with tempfile.TemporaryFile() as archive:
            size = 0
            while chunk := source.read(1024**2):
                size += len(chunk)
                if size > limits.total + 32 * 1024**2:
                    raise BundleError("Переданный ZIP превышает предел размера.")
                archive.write(chunk)
            with Bundle(archive, limits) as bundle:
                if action == "verify":
                    bundle.consume()
                    result = {"status": "verified", "package_id": bundle.manifest["package_id"],
                              "revision": bundle.manifest["revision"], "sections": len(bundle.manifest["members"]),
                              "as_of": bundle.manifest["as_of"],
                              "omitted_fields": bundle.manifest["omitted_fields"],
                              "topology": bundle.manifest["topology"]}
                elif options.get("apply"):
                    print("Готовлю и сверяю поколение Радара на стенде…", file=sys.stderr, flush=True)
                    result = install(get_engine(), get_settings().data_dir, bundle, options["apply"])
                else:
                    print("Проверяю связи на временной копии в БД стенда…", file=sys.stderr, flush=True)
                    result = preview(get_engine(), get_settings().data_dir, bundle)
    else:
        raise BundleError("Неизвестная команда.")
    output.write((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())


def main(options, *, installed):
    logging.disable(logging.CRITICAL)
    output = sys.stdout.buffer
    try:
        # Third-party parsers must not write source values or break a ZIP on stdout.
        with open("/dev/null", "w") as sink, redirect_stdout(sink):
            run(options, sys.stdin.buffer, output, installed=installed)
        return 0
    except BundleError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
    except zipfile.BadZipFile:
        print("ZIP повреждён. Проверьте передачу файла или повторите экспорт.", file=sys.stderr)
    except DBAPIError as exc:
        state = getattr(exc.orig, "sqlstate", None)
        code = state if isinstance(state, str) and len(state) == 5 and state.isascii() and state.isalnum() else "неизвестен"
        print(f"Операция PostgreSQL прервана. SQLSTATE {code}. Проверьте версию схемы, права роли и место для данных.",
              file=sys.stderr)
    except (OSError, ValueError, io.UnsupportedOperation) as exc:
        print(f"Ошибка обработки файла или структуры данных ({type(exc).__name__}).", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 -- database/parser errors may contain confidential values
        # SQLAlchemy errors can contain SQL parameters, including raw source JSON.
        print(f"Операция остановлена ({type(exc).__name__}). Проверьте версию API, права и свободное место.", file=sys.stderr)
    return 1

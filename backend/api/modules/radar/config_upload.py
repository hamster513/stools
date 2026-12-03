"""Bounded, streaming input for nginx -T dumps. ZIP paths never enter the filesystem."""
import hashlib
import json
import stat
import zipfile
import zlib
from pathlib import PurePosixPath

from fastapi import HTTPException

from api.modules.radar.parser import MAX_BYTES, ParseError, parse_dump

MIB = 1024 * 1024
MAX_FILES = 32
MAX_BATCH = 16 * MIB
ZIP_ENTRIES = 1024
ZIP_INPUT = 64 * MIB
ZIP_OUTPUT = 256 * MIB


def is_archive(files):
    return len(files) == 1 and (files[0].filename or '').lower().endswith('.zip')


def _members(file):
    file.seek(0, 2)
    if file.tell() > ZIP_INPUT:
        raise HTTPException(413, 'ZIP превышает 64 МиБ')
    file.seek(0)
    try:
        # Check the central directory before ZipFile allocates a ZipInfo for every member.
        end = zipfile._EndRecData(file)
        if not end:
            raise zipfile.BadZipFile()
        if end[zipfile._ECD_ENTRIES_TOTAL] > ZIP_ENTRIES or end[zipfile._ECD_SIZE] > MIB:
            raise HTTPException(413, 'Слишком много элементов в ZIP (предел 1024)')
        with zipfile.ZipFile(file) as archive:
            entries = archive.infolist()
            if len(entries) > ZIP_ENTRIES:
                raise HTTPException(413, 'Слишком много элементов в ZIP (предел 1024)')
            selected = []
            size = 0
            for entry in entries:
                path = PurePosixPath(entry.filename)
                if path.is_absolute() or '..' in path.parts or '\\' in entry.filename or ':' in entry.filename or '\x00' in entry.orig_filename:
                    raise HTTPException(422, 'Недопустимый путь в ZIP')
                if entry.is_dir() or '__MACOSX' in path.parts or path.name.startswith('._') or path.suffix.lower() != '.conf':
                    continue
                mode = stat.S_IFMT(entry.external_attr >> 16)
                if mode not in (0, stat.S_IFREG) or entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise HTTPException(422, 'Нужны обычные файлы .conf без шифрования, со сжатием Deflate или без сжатия')
                size += entry.file_size
                if entry.file_size > MAX_BYTES or size > ZIP_OUTPUT:
                    raise HTTPException(413, 'В ZIP превышен лимит: 2 МиБ на конфиг или 256 МиБ на все конфиги')
                selected.append(entry)
            if not selected:
                raise HTTPException(422, 'В архиве нет файлов .conf')
            for entry in selected:
                with archive.open(entry) as stream:
                    yield PurePosixPath(entry.filename).name, stream.read(MAX_BYTES + 1)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, UnicodeError) as exc:
        raise HTTPException(422, 'Не удалось прочитать ZIP: проверьте формат и целостность архива') from exc


def read_configs(files):
    packed = is_archive(files)
    if not packed and (not 1 <= len(files) <= MAX_FILES or any((f.filename or '').lower().endswith('.zip') for f in files)):
        raise HTTPException(422, 'Выберите один ZIP или от 1 до 32 файлов .conf')
    members = _members(files[0].file) if packed else ((f.filename or '', f.file.read(MAX_BYTES + 1)) for f in files)
    total = output_bytes = 0
    seen = set()
    for name, raw in members:
        total += len(raw)
        if total > (ZIP_OUTPUT if packed else MAX_BATCH):
            raise HTTPException(413, 'Превышен общий размер конфигураций')
        item = {'filename': name, 'sha256': hashlib.sha256(raw).hexdigest()}
        try:
            if len(raw) > MAX_BYTES:
                raise ParseError('Файл больше 2 МиБ')
            source = raw.decode('utf-8-sig')
            doc = parse_dump(name, source)
            if not packed:
                output_bytes += len(json.dumps(doc, ensure_ascii=False).encode('utf-8'))
                if output_bytes > MAX_BATCH:
                    raise HTTPException(413, 'Слишком большой результат пачки. Используйте ZIP')
            if doc['hostname'] in seen:
                raise ParseError('Сервер повторяется в пачке')
            seen.add(doc['hostname'])
            if not doc['servers'] and not doc['streams']:
                raise ParseError('Нет server-блоков в http или stream. Нужна полная выгрузка nginx -T')
            item.update(document=doc, source=source, error=None)
        except (ParseError, UnicodeError) as exc:
            item['error'] = str(exc) if isinstance(exc, ParseError) else 'Нужен текст UTF-8'
        yield item


def preview_item(item, packed):
    public = {k: v for k, v in item.items() if k not in ('source', 'document')}
    if doc := item.get('document'):
        if packed:
            public['summary'] = {'hostname': doc['hostname'], 'vhosts': len(doc['servers']),
                                 'routes': sum(len(s['routes']) for s in doc['servers']), 'streams': len(doc['streams']),
                                 'warnings': len(doc['warnings'])}
        else:
            public['document'] = doc
    return public

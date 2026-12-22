"""Networkless, single-request PDF and scanned image conversion."""
from __future__ import annotations

import json
from pathlib import Path
import re
import resource
import subprocess
import tempfile

MAX_PAGES = 24
MAX_TEXT = 2 * 1024 * 1024
MAX_PIXELS = 24_000_000


def _run(*args: str | Path, limit: int = MAX_TEXT) -> str:
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                       timeout=30, check=True)
        if output.tell() > limit:
            raise ValueError('text limit')
        errors.seek(0)
        if args[0] != 'tesseract' and errors.read(1):
            # Poppler can exit successfully after skipping a damaged object.
            raise ValueError('incomplete PDF')
        output.seek(0)
        return output.read().decode('utf-8')


def _ocr(image: Path) -> dict:
    raw = _run('tesseract', image, 'stdout', '-l', 'rus+eng', '--dpi', '240', 'tsv', limit=8 * MAX_TEXT)
    lines = []
    previous = None
    uncertain = False
    for row in raw.splitlines()[1:]:
        cols = row.split('\t', 11)
        if len(cols) != 12:
            raise ValueError('bad OCR row')
        word = cols[-1].strip()
        if cols[0] != '5' or not word:
            continue
        if cols[1:5] != previous:
            lines.append([])
            previous = cols[1:5]
        uncertain |= float(cols[10]) < 80
        lines[-1].append(word)
    return {'text': '\n'.join(' '.join(line) for line in lines), 'ocr': True, 'uncertain': uncertain}


def _images(source: Path, tmp: Path):
    from PIL import Image, ImageOps

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    with Image.open(source, formats=['JPEG', 'PNG', 'TIFF']) as doc:
        for index in range(MAX_PAGES + 1):
            try:
                doc.seek(index)
            except EOFError:
                return
            if index == MAX_PAGES or doc.width * doc.height > MAX_PIXELS:
                raise ValueError('scan limit')
            image = ImageOps.exif_transpose(doc).convert('RGBA')
            image.thumbnail((2600, 2600))
            page = Image.new('RGB', image.size, 'white')
            page.paste(image, mask=image.getchannel('A'))
            page.save(tmp / 'scan.ppm')
            yield _ocr(tmp / 'scan.ppm')


def _pdf(source: Path, tmp: Path):
    info = _run('pdfinfo', source)
    count = int(re.search(r'^Pages:\s+(\d+)', info, re.M)[1])
    if not 1 <= count <= MAX_PAGES or not re.search(r'^Encrypted:\s+no\b', info, re.M):
        raise ValueError('invalid page count or encrypted PDF')
    # A digital header or hidden text layer may coexist with a scanned document.
    images = _run('pdfimages', '-list', source)
    scanned = {int(row.split()[0]) for row in images.splitlines()[2:] if row.strip()}
    for index in range(1, count + 1):
        bounds = ('-f', str(index), '-l', str(index))
        if index not in scanned:
            text = _run('pdftotext', *bounds, '-layout', '-nopgbrk', '-enc', 'UTF-8', source, '-').strip()
            if any(c.isalnum() for c in text) and '\ufffd' not in text:
                yield {'text': text, 'ocr': False, 'uncertain': False}
                continue
        _run('pdftoppm', *bounds, '-singlefile', '-scale-to', '2400', source, tmp / 'scan')
        yield _ocr(tmp / 'scan.ppm')


def _render(source: Path, target: Path, tmp: Path) -> None:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen.canvas import Canvas

    if source.stat().st_size > 4 * MAX_TEXT:
        raise ValueError('render limit')
    pages = json.loads(source.read_text('utf-8'))
    if not isinstance(pages, list) or not 1 <= len(pages) <= MAX_PAGES:
        raise ValueError('invalid pages')
    font = TTFont('Clean', '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf')
    pdfmetrics.registerFont(font)
    # No imported PDF objects, source metadata, images, annotations or active content.
    out = Canvas(str(target), pageCompression=1, invariant=1)
    out.setAuthor('')
    out.setTitle('')
    out.setCreator('')
    for text in pages:
        lines = text.expandtabs().splitlines()
        width = max((len(line) for line in lines), default=0)
        if not 0 < width <= 1800 or not 0 < len(lines) <= 900:
            raise ValueError('page size')
        height = max(842, 64 + 14 * len(lines))
        out.setPageSize((max(595, 64 + 7 * width), height))
        out.setFont('Clean', 10)
        for number, line in enumerate(lines):
            if any(ord(c) not in font.face.charToGlyph for c in line):
                raise ValueError('unsupported glyph')
            out.drawString(32, height - 42 - 14 * number, line)
        out.showPage()
    out.save()
    # Check every rendered page before returning it for the independent detector pass.
    for expected, actual in zip(pages, _pdf(target, tmp), strict=True):
        if actual['ocr'] or expected.split() != actual['text'].split():
            raise ValueError('PDF text mismatch')


def convert_pages(source: Path) -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024,) * 2)
    with tempfile.TemporaryDirectory(prefix='pages-') as name:
        tmp = Path(name)
        if source.suffix == '.pages':
            _render(source, source.with_name('result.pdf'), tmp)
            return
        stream = _pdf(source, tmp) if source.suffix == '.pdf' else _images(source, tmp)
        pages = []
        size = 0
        for page in stream:
            text = page['text']
            size += len(text.encode('utf-8'))
            if size > MAX_TEXT or not any(c.isalnum() for c in text) or '\x00' in text or '\ufffd' in text:
                raise ValueError('unreadable page')
            pages.append(page)
        if not pages:
            raise ValueError('empty input')
        source.with_name('result.json').write_text(json.dumps(pages, ensure_ascii=False), 'utf-8')

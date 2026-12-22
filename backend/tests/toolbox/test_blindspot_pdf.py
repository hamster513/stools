"""Blindspot's page boundary. Only synthetic values, no queue or database required."""
import json
import zipfile
from types import SimpleNamespace

import pytest

from api.modules.toolbox.core.scrub import engine, files
from api.modules.toolbox.core.scrub.documents import DocumentError, output_name
from api.modules.toolbox.services import scrub
from tests.toolbox.synthetic import CTX, MemoryAliases


def page(text, ocr=False):
    return {'text': text, 'ocr': ocr, 'uncertain': ocr}


@pytest.mark.parametrize('name', ['source.pdf', 'source.PNG', 'source.jpeg', 'source.tiff'])
def test_page_scan_and_verified_clean_output(tmp_path, monkeypatch, name):
    def converter(data, suffix):
        if suffix == '.pages':
            assert b'host01' not in data and b'10.1.2.15' not in data
            return b'%PDF-' + data
        if data.startswith(b'%PDF-'):
            return json.dumps([page(t) for t in json.loads(data[5:])]).encode()
        return json.dumps([page('host01'), page('10.1.2.15', True)]).encode()

    monkeypatch.setattr(files, 'convert', converter)
    source = tmp_path / name
    source.write_bytes(b'original')
    target = tmp_path / output_name('clean-' + name)
    assert target.suffix == '.pdf'
    aliases = MemoryAliases()
    scanned = engine.scan(source, CTX, aliases)
    assert [e.page['number'] for e in scanned.entries if e.page] == [1, 2]
    assert any('низкая уверенность' in e.note for e in scanned.entries)
    assert {'host', 'ip4'} <= {f.kind for f in scanned.findings if f.checked}
    entries, _ = engine.apply(source, target, scanned.findings, CTX, aliases)
    assert [e.page for e in entries if e.page] == [e.page for e in scanned.entries if e.page]
    assert engine.verify(target, scanned.findings, CTX) == []
    target.write_bytes(b'%PDF-["host01"]')
    assert engine.verify(target, scanned.findings, CTX)


@pytest.mark.parametrize('pages', [[], [page('ok'), page(' ')], [page('ok'), {}], [page('ok')] * 25])
def test_unreadable_or_excess_page_aborts_archive(tmp_path, monkeypatch, pages):
    source = tmp_path / 'mixed.zip'
    with zipfile.ZipFile(source, 'w') as archive:
        archive.writestr('other.txt', 'ok')
        archive.writestr('input.pdf', b'bad')
    monkeypatch.setattr(files, 'convert', lambda *_: json.dumps(pages).encode())
    with pytest.raises(files.UnpackLimit):
        engine.scan(source, CTX, MemoryAliases())
    with pytest.raises(files.UnpackLimit):
        files.rewrite(source, tmp_path / 'out.zip', lambda _, text: text)


def test_failed_render_creates_no_pdf(tmp_path, monkeypatch):
    def converter(data, suffix):
        if suffix == '.pages':
            raise DocumentError('bad render')
        return json.dumps([page('ok')]).encode()

    source = tmp_path / 'in.pdf'
    target = tmp_path / 'out.pdf'
    source.write_bytes(b'input')
    monkeypatch.setattr(files, 'convert', converter)
    with pytest.raises(files.UnpackLimit):
        files.rewrite(source, target, lambda _, text: text)
    assert not target.exists()


def test_ocr_requires_manual_confirmation():
    job = SimpleNamespace(kind='scan', status='done', files_deleted=False, stats={'ocr': 1})
    db = SimpleNamespace(get=lambda *args, **kwargs: job, commit=lambda: None)
    with pytest.raises(scrub.JobBusy, match='сверьте'):
        scrub.start_apply(db, 1)
    assert job.kind == 'scan'
    scrub.start_apply(db, 1, ocr_reviewed=True)
    assert job.kind == 'apply' and job.status == 'running'

"""Bounded ZIP/JSON ingestion. Uploaded files are never extracted or executed."""
import datetime as dt
import io
import json
import math
import re
import stat
import uuid
import zipfile
import zlib
from urllib.parse import urlsplit

MAX_UPLOAD = 64 * 1024 * 1024
MAX_EXPANDED = 128 * 1024 * 1024
MAX_REPORT = 16 * 1024 * 1024
MAX_TARGETS = 20_000
SCHEMA = 'stools.external-domains.results/v1'


class ReportError(ValueError):
    pass


def timestamp(value):
    try:
        parsed = dt.datetime.fromisoformat(value)
        if parsed.tzinfo is None or parsed > dt.datetime.now(dt.UTC) + dt.timedelta(days=1):
            raise ValueError()
        return parsed
    except (ValueError, TypeError, AttributeError):
        raise ReportError('Invalid report timestamp') from None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReportError('Duplicate JSON key')
        result[key] = value
    return result


def _tree(value, depth=0):
    if depth > 16:
        raise ReportError('JSON nesting limit exceeded')
    if isinstance(value, str) and ('\x00' in value or len(value) > 65536):
        raise ReportError('Invalid or excessively long report string')
    if isinstance(value, str):
        try:
            value.encode('utf-8')
        except UnicodeError:
            raise ReportError('Invalid Unicode report string') from None
    if isinstance(value, float) and not math.isfinite(value):
        raise ReportError('Non-finite number in report')
    if isinstance(value, (list, dict)):
        if len(value) > MAX_TARGETS:
            raise ReportError('Too many report elements')
        for item in (value.items() if isinstance(value, dict) else value):
            if isinstance(value, dict):
                _tree(item[0], depth + 1)
                _tree(item[1], depth + 1)
            else:
                _tree(item, depth + 1)


def _json(data):
    try:
        value = json.loads(data, object_pairs_hook=_pairs)
        _tree(value)
        if not isinstance(value, dict):
            raise ReportError('Expected JSON object')
        return value
    except ReportError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise ReportError('Invalid JSON report') from None


def _uuid(value):
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise ReportError('Invalid collection identifier') from None


def parse(data):
    if len(data) > MAX_UPLOAD:
        raise ReportError('ZIP exceeds 64 MiB')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if not 2 <= len(entries) <= 1001 or len({i.filename for i in entries}) != len(entries):
                raise ReportError('Invalid archive file count or duplicate names')
            expanded = 0
            for item in entries:
                if item.filename != 'manifest.json' and not re.fullmatch(r'reports/[0-9]{4}\.json', item.filename):
                    raise ReportError('Unexpected archive path')
                mode = item.external_attr >> 16
                if item.flag_bits & 1 or (stat.S_IFMT(mode) not in (0, stat.S_IFREG)):
                    raise ReportError('Links and encrypted archive members are not supported')
                if item.file_size > (1024 * 1024 if item.filename == 'manifest.json' else MAX_REPORT):
                    raise ReportError('Report file is too large')
                expanded += item.file_size
            if expanded > MAX_EXPANDED:
                raise ReportError('Expanded ZIP exceeds 128 MiB')
            with archive.open('manifest.json') as stream:
                manifest = _json(stream.read(1024 * 1024 + 1))
            if manifest.get('schema') != SCHEMA:
                raise ReportError('Unsupported report archive schema')
            _uuid(manifest.get('bundle_id')); _uuid(manifest.get('run_id'))
            files = manifest.get('reports')
            expected = {i.filename for i in entries} - {'manifest.json'}
            if not isinstance(files, list) or not all(isinstance(v, str) for v in files) or set(files) != expected or len(files) != len(expected):
                raise ReportError('Report manifest does not match archive files')
            reports, targets = [], set()
            for name in sorted(files):
                with archive.open(name) as stream:
                    raw = stream.read(MAX_REPORT + 1)
                if len(raw) > MAX_REPORT:
                    raise ReportError('Report exceeds byte limit')
                report = _json(raw)
                if report.get('schema_version') != '1.0' or report.get('scan_status') not in ('completed', 'aborted'):
                    raise ReportError('Unsupported scanner report')
                _uuid(report.get('scan_id'))
                if timestamp(report.get('started_at')) > timestamp(report.get('finished_at')):
                    raise ReportError('Invalid scan time range')
                sites = report.get('sites')
                if not isinstance(sites, list) or len(sites) > 100:
                    raise ReportError('Invalid scanner batch size')
                for site in sites:
                    validate_site(site)
                    if site['target'] in targets:
                        raise ReportError('Duplicate target in reports')
                    targets.add(site['target'])
                reports.append(report)
            if not targets or len(targets) > MAX_TARGETS:
                raise ReportError('Empty report or target limit exceeded')
            return manifest, reports
    except (zipfile.BadZipFile, KeyError, OSError, RuntimeError, zlib.error, NotImplementedError, EOFError):
        raise ReportError('Damaged or unsupported report ZIP') from None


def validate_site(site, *, child=False):
    if not isinstance(site, dict):
        raise ReportError('Invalid site record')
    required = {'input_index', 'target', 'final_url', 'scan_status', 'skip_reason', 'http', 'tls',
                'technologies', 'unknown_components', 'scan_metrics', 'tools', 'resource_requests', 'errors', 'started_at', 'finished_at'}
    if not required <= site.keys() or site['scan_status'] not in ('completed', 'partial', 'skipped', 'aborted'):
        raise ReportError('Missing or invalid site fields')
    for field in ('target', 'final_url'):
        value = site[field]
        if field == 'final_url' and value is None:
            continue
        try:
            url = urlsplit(value)
            if not isinstance(value, str) or len(value) > 4096 or url.scheme not in ('http', 'https') or not url.hostname or url.username or url.password:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ReportError('Invalid report URL') from None
    if timestamp(site['started_at']) > timestamp(site['finished_at']):
        raise ReportError('Invalid site time range')
    for field in ('http', 'scan_metrics', 'tools'):
        if not isinstance(site[field], dict):
            raise ReportError('Invalid report object: ' + field)
    code = site['http'].get('status_code')
    if code is not None and (type(code) is not int or not 100 <= code <= 599):
        raise ReportError('Invalid HTTP status')
    if site['tls'] is not None and not isinstance(site['tls'], dict):
        raise ReportError('Invalid TLS data')
    for field in ('technologies', 'unknown_components', 'resource_requests', 'errors'):
        if not isinstance(site[field], list) or len(site[field]) > 2000:
            raise ReportError('Invalid report list: ' + field)
    for tech in site['technologies']:
        if not isinstance(tech, dict) or not isinstance(tech.get('name'), str) or len(tech['name']) > 512:
            raise ReportError('Invalid technology')

    pages = site.get('pages', [])
    if not isinstance(pages, list) or len(pages) > (0 if child else 4):
        raise ReportError('Invalid number or nesting of page observations')
    for page in pages:
        validate_site(page, child=True)
        parent_url = urlsplit(site['final_url'] or site['target'])
        page_url = urlsplit(page['target'])
        def origin(url):
            try:
                return url.scheme, url.hostname, url.port or (443 if url.scheme == 'https' else 80)
            except ValueError:
                raise ReportError('Invalid report port') from None
        if origin(parent_url) != origin(page_url) or page_url.query or page_url.fragment:
            raise ReportError('Page observation is outside the parent origin')

import datetime as dt
import hashlib
import io
import json
import stat
import zipfile

import pytest

from api.platform.radar_bundle.archive import Bundle, Limits, encoded, write_bundle
from api.platform.radar_bundle.errors import BundleError
from api.platform.radar_bundle.topology_kinds import REQUIRED_KINDS


class EmptySource:
    def rows(self):
        return iter(())

    def native(self):
        return iter(())


def empty_zip():
    packed = io.BytesIO()
    proof = {kind: {"count": 0, "sha256": hashlib.sha256().hexdigest()} for kind in REQUIRED_KINDS}
    write_bundle(packed, EmptySource(), "2fd6abd79f61", proof, Limits(), as_of=dt.date(2026, 1, 1))
    return packed


@pytest.mark.parametrize("failure", ["missing", "path", "symlink", "comment", "duplicate_json", "private_field", "digest", "length"])
def test_invalid_packages_are_refused(failure):
    output = io.BytesIO()
    with zipfile.ZipFile(empty_zip()) as source, zipfile.ZipFile(output, "w") as changed:
        for entry in source.infolist():
            value = source.read(entry)
            if entry.filename == "rows/asset.ndjson":
                if failure == "missing":
                    continue
                if failure == "symlink":
                    entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                if failure == "comment":
                    entry.comment = b"unmodelled data"
            if entry.filename == "manifest.json":
                manifest = json.loads(value)
                if failure == "duplicate_json":
                    value = b'{"format":"other",' + value[1:]
                if failure == "private_field":
                    manifest["topology"]["unexpected_name"] = next(iter(manifest["topology"].values()))
                if failure in ("digest", "length"):
                    section = manifest["members"]["rows/asset.ndjson"]
                    if failure == "digest":
                        section["sha256"] = "0" * 64
                    else:
                        section["bytes"] += 1
                if failure != "duplicate_json":
                    value = encoded(manifest)
            changed.writestr(entry, value)
        if failure == "path":
            changed.writestr("../outside", b"")
    with pytest.raises(BundleError), Bundle(output) as bundle:
        bundle.consume()


def test_unpacked_size_limit_applies_before_reading_rows():
    with pytest.raises(BundleError), Bundle(empty_zip(), Limits(total=100)):
        pytest.fail("oversized archive accepted")

"""Read the checked original and upgrade older parsed views without rewriting their snapshots."""
import hashlib
from typing import Any

from api.crypto import PREFIX, SecretUnreadable, decrypt
from api.modules.radar.models import RadarSnapshot
from api.modules.radar.parser import PARSER_VERSION, ParseError, parse_dump


def verified_original(encrypted: str, checksum: str) -> str | None:
    if not encrypted.startswith(PREFIX):
        return None
    try:
        source = decrypt(encrypted)
    except SecretUnreadable:
        return None
    # The import strips an optional UTF-8 BOM from text but hashes the uploaded bytes.
    if any(hashlib.sha256(source.encode(enc)).hexdigest() == checksum for enc in ('utf-8', 'utf-8-sig')):
        return source
    return None


def snapshot_document(snapshot: RadarSnapshot, *, stored_only: bool = False) -> dict[str, Any]:
    stored = snapshot.document
    if not stored_only and stored.get('parser_version', 0) < PARSER_VERSION:
        source = verified_original(snapshot.original_encrypted, snapshot.sha256)
        if source is not None:
            try:
                return parse_dump(snapshot.filename, source)
            except ParseError:
                pass
    return stored

"""Encode imported identifiers used as query parameter values in local links."""


def query_value(column: str) -> str:
    # Preserve readable CVE/UUID links; other identifiers may contain query delimiters or Unicode.
    return rf"""CASE WHEN {column} ~ '^[A-Za-z0-9._~-]+$' THEN {column}
        ELSE regexp_replace(encode(convert_to({column}, 'UTF8'), 'hex'), '(..)', '%\1', 'g') END"""

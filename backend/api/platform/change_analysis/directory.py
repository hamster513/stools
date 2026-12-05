"""Projections for an individual AD or KSC snapshot (missing field means unknown)."""
from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session

from api.modules.ad.models import AdSnapshot
from api.modules.ksc.models import KscSnapshot

from .directory_ad import ad_observations
from .directory_ksc import global_journal_observations, journal_observations, ksc_observations

__all__ = ["coverage", "global_journal_observations", "journal_observations", "observations"]


def observations(db: Session, source: str, snapshot: AdSnapshot | KscSnapshot, data_dir: Path):
    if source == "ad":
        return ad_observations(db, snapshot, data_dir)
    if source == "ksc":
        return ksc_observations(db, snapshot, data_dir)
    raise ValueError(f"Unknown directory source: {source}")


def coverage(source, snapshot, rows):
    """Unavailable sections on at least one host; no hosts means no comparable host fields."""
    expected = {"ou", "groups", "policies", "policy_content"} if source == "ad" else {"management_group", "policies"}
    missing = set()
    observed = False
    for _, _, _, fields in rows:
        observed = True
        missing.update(expected.difference(fields))
    return sorted(missing if observed else expected)

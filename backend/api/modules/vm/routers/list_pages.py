"""Строки страницы и независимо запрашиваемые счётчики списков VM."""
from typing import Any

from pydantic import BaseModel


class RowPage(BaseModel):
    items: list[dict[str, Any]]
    has_more: bool

    @classmethod
    def from_items(cls, items: list[dict[str, Any]], limit: int) -> "RowPage":
        """Выборка содержит до limit + 1 строк, чтобы не считать весь список."""
        return cls(items=items[:limit], has_more=len(items) > limit)


class ListFacets(BaseModel):
    total: int
    facets: dict[str, dict[str, int]]

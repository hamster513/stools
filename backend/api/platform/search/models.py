from typing import Literal

from pydantic import BaseModel, Field

from api.modules.toolbox.services.lookup_types import Evidence, Fact, Group


class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=255)
    all_host_users: bool = False
    radar_address: bool = False
    radar_package: str | None = Field(default=None, pattern=r"^(?:[0-9a-f]{32}|live)$")
    kind: Literal["auto", "ip", "host", "domain", "cve", "user", "group"] = "auto"
    entity_id: str | None = Field(
        default=None,
        pattern=r"^(?:(host|user|group):[1-9][0-9]{0,18}|kscgroup:[1-9][0-9]{0,18}:[0-9]{1,19})$",
    )


class GraphRisk(BaseModel):
    source: Literal["VM", "AD", "Assets", "Assets + VM"]
    state: Literal["open", "clear", "unknown"]
    level: Literal["critical", "high", "medium", "low", "info"] | None = None
    reason: str


class Entity(BaseModel):
    id: str
    kind: Literal["host", "user", "group"]
    title: str
    domain: str = ""
    href: str
    risk: GraphRisk | None = None
    facts: list[Fact] = Field(default_factory=list)


class Row(Evidence):
    target: Entity | None = None


class FindingSoftware(BaseModel):
    host_key: str
    products: dict[str, list[Literal["SBOM", "KSC"]]] = Field(default_factory=dict)


class Section(BaseModel):
    id: str
    title: str
    note: str = ""
    items: list[Row] = Field(default_factory=list)
    has_more: bool = False
    high_risk_count: int | None = None
    software_by_finding: dict[str, FindingSoftware] = Field(default_factory=dict)


class RadarNode(Row):
    kind: Literal["entry", "nat", "proxy", "endpoint", "sensor"]


class RadarService(BaseModel):
    protocol: str
    port: str


class RadarEdge(BaseModel):
    source: str
    target: str
    label: str
    services: list[RadarService] = Field(default_factory=list)


class ExposureGraph(BaseModel):
    nodes: list[RadarNode]
    edges: list[RadarEdge]
    anchors: list[str]


class Dossier(BaseModel):
    entity: Entity
    sections: list[Section]
    external_access: ExposureGraph | None = None
    notes: list[str] = Field(default_factory=list)


class SearchResult(BaseModel):
    query: str
    matches: list[Entity] = Field(default_factory=list)
    dossier: Dossier | None = None
    groups: list[Group] = Field(default_factory=list)
    has_more: bool = False
    notes: list[str] = Field(default_factory=list)
    radar_package: str | None = None
    # A second, independently addressable result when the stand and package both match.
    matching_radar_package: str | None = None

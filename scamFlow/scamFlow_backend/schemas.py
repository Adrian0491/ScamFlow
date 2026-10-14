from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel

AuthResult = Literal["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "unknown"]
GraphNodeKind = Literal["domain", "ip", "asn", "link"]

Section = Optional[Dict[str, Any]]


class AuthChecks(BaseModel):
    spf: AuthResult
    dkim: AuthResult
    dmarc: AuthResult


class AnalysisSummary(BaseModel):
    id: str
    analyzed_at: Optional[str]
    sender: Optional[str]
    sender_domain: Optional[str]
    subject: Optional[str]
    ip: Optional[str]
    spf: AuthResult
    source: Literal["analysis", "fixture"]
    synthetic: bool


class AnalysisDetail(AnalysisSummary):
    """Summary plus one optional section per pipeline output."""

    auth: AuthChecks
    parsed: Section = None
    dns: Section = None
    reverse_dns: Section = None
    ip_enrichment: Section = None
    abuse_check: Section = None
    geolocation: Section = None
    whois: Section = None
    safe_browsing: Section = None
    campaign: Section = None


class LabelValues(BaseModel):
    labels: List[str]
    values: List[int]


class NameValue(BaseModel):
    name: str
    value: int


class ChartsOverview(BaseModel):
    emails_per_domain: LabelValues
    spf_results: List[NameValue]
    timeline: LabelValues


class GraphNode(BaseModel):
    id: str
    label: str
    kind: GraphNodeKind
    count: int


class GraphEdge(BaseModel):
    source: str
    target: str
    relations: List[str]
    weight: int


class GraphData(BaseModel):
    nodes: List[GraphNode]
    edges: List[GraphEdge]

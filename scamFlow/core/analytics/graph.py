from typing import Dict, List, Set, Tuple
from urllib.parse import urlparse

from scamFlow.core.report import _extract_domain

Node = Tuple[str, str]
Edge = Tuple[str, str, str]


def _clean_addresses(values) -> List[str]:
    return [v for v in (values or []) if isinstance(v, str) and v and not v.startswith("Error")]


def _asn_label(report: Dict):
    whois_ip = (report.get("whois") or {}).get("IP WHOIS") or {}
    asn = whois_ip.get("ASN")
    if asn:
        return f"AS{asn}"
    name = (report.get("ip_enrichment") or {}).get("AS Name")
    return name if isinstance(name, str) and name else None


def _link_hosts(links, exclude: str) -> List[str]:
    hosts = []
    for link in links or []:
        host = urlparse(link).hostname if isinstance(link, str) else None
        if host and host != exclude and host not in hosts:
            hosts.append(host)
    return hosts


def _report_graph(report: Dict) -> Tuple[Set[Node], Set[Edge]]:
    parsed = report.get("parsed") or {}
    domain = _extract_domain(parsed.get("From"))
    origin_ip = parsed.get("X-Originating-Ip")
    origin_ip = origin_ip if isinstance(origin_ip, str) and origin_ip else None

    nodes: Set[Node] = set()
    edges: Set[Edge] = set()

    if domain:
        nodes.add(("domain", domain))
    if origin_ip:
        nodes.add(("ip", origin_ip))
        asn = _asn_label(report)
        if asn:
            nodes.add(("asn", asn))
            edges.add((f"ip:{origin_ip}", f"asn:{asn}", "announced by"))
        if domain:
            edges.add((f"domain:{domain}", f"ip:{origin_ip}", "sent from"))

    if domain:
        for ip in _clean_addresses((report.get("dns") or {}).get("A Records")):
            nodes.add(("ip", ip))
            edges.add((f"domain:{domain}", f"ip:{ip}", "resolves to"))
        for host in _link_hosts(parsed.get("Links"), exclude=domain):
            nodes.add(("link", host))
            edges.add((f"domain:{domain}", f"link:{host}", "links to"))

    return nodes, edges


def build_graph(reports: List[Dict]) -> Dict:
    """Node/edge lists joining identical domains, IPs, ASNs and link hosts across reports."""
    node_counts: Dict[Node, int] = {}
    edge_weights: Dict[Tuple[str, str], Dict] = {}

    for report in reports:
        nodes, edges = _report_graph(report)
        for node in nodes:
            node_counts[node] = node_counts.get(node, 0) + 1
        for source, target, relation in edges:
            entry = edge_weights.setdefault((source, target), {"weight": 0, "relations": set()})
            entry["weight"] += 1
            entry["relations"].add(relation)

    return {
        "nodes": [
            {"id": f"{kind}:{label}", "label": label, "kind": kind, "count": count}
            for (kind, label), count in sorted(node_counts.items())
        ],
        "edges": [
            {"source": source, "target": target, "relations": sorted(entry["relations"]), "weight": entry["weight"]}
            for (source, target), entry in sorted(edge_weights.items())
        ],
    }

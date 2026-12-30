"""Dependency blast-radius graph builder powered by NetworkX & live deps.dev v3 edges."""
from __future__ import annotations

from typing import Any

import networkx as nx

from patchproof.models import DependencyItem, GraphEdge, VulnerabilityFinding


def build_blast_radius(
    dependencies: list[DependencyItem],
    raw_graphs: dict[str, dict[str, Any]],
    findings: list[VulnerabilityFinding],
) -> tuple[list[dict[str, Any]], list[GraphEdge]]:
    """Build real directed dependency graph and attach exposure paths to each finding."""
    G = nx.DiGraph()
    vuln_packages = {f.package_name.lower() for f in findings}
    direct_root_keys = {(d.canonical_name or d.name).lower() for d in dependencies}

    root_app = "your-app"
    G.add_node(root_app, kind="app", label="Your Manifest", vulnerable=False)

    # First register ALL direct dependencies so manifest canonical casing always wins for display labels
    for dep in dependencies:
        pkg_label = dep.canonical_name or dep.name
        pkg_key = pkg_label.lower()
        is_vuln = pkg_key in vuln_packages or dep.name.lower() in vuln_packages
        G.add_node(
            pkg_key,
            kind="direct",
            label=pkg_label,
            version=dep.version or "",
            ecosystem=dep.ecosystem,
            vulnerable=is_vuln,
        )
        G.add_edge(root_app, pkg_key, relation="declares")

    for dep in dependencies:
        pkg_label = dep.canonical_name or dep.name
        pkg_key = pkg_label.lower()
        gdata = raw_graphs.get(pkg_key) or raw_graphs.get(dep.name.lower()) or {}
        nodes_list = gdata.get("nodes", [])
        edges_list = gdata.get("edges", [])

        idx_to_key: dict[int, str] = {}
        for idx, node in enumerate(nodes_list):
            vk = node.get("versionKey", {})
            n_name = str(vk.get("name", "")).strip()
            n_ver = str(vk.get("version", "")).strip()
            if not n_name:
                continue
            n_key = n_name.lower()
            idx_to_key[idx] = n_key
            if n_key not in G:
                G.add_node(
                    n_key,
                    kind="transitive",
                    label=n_name,
                    version=n_ver,
                    ecosystem=dep.ecosystem,
                    vulnerable=n_key in vuln_packages,
                )
            else:
                if n_key in vuln_packages:
                    G.nodes[n_key]["vulnerable"] = True
                if not G.nodes[n_key].get("version") and n_ver:
                    G.nodes[n_key]["version"] = n_ver
                # Keep direct manifest label; otherwise preserve mixed-case display if current is all lowercase
                cur_label = str(G.nodes[n_key].get("label") or n_key)
                if G.nodes[n_key].get("kind") != "direct" and cur_label == cur_label.lower() and n_name != n_name.lower():
                    G.nodes[n_key]["label"] = n_name

        # Add capped real transitive edges (keeps interactive graph crisp and readable)
        for edge in edges_list[:120]:
            src = idx_to_key.get(edge.get("fromNode"))
            dst = idx_to_key.get(edge.get("toNode"))
            if src and dst and src != dst:
                G.add_edge(src, dst, relation=str(edge.get("requirement", "depends_on")))

    def _display(node_key: str) -> str:
        if node_key == root_app:
            return root_app
        return str(G.nodes[node_key].get("label") or node_key) if node_key in G else node_key

    # Reverse lookup: how many nodes depend on / are exposed by each vulnerable package
    rev_G = G.reverse(copy=False)
    for finding in findings:
        target = finding.package_name.lower()
        if target in G:
            # Upstream dependents (who pulls this in) + downstream subtree
            ancestors = nx.ancestors(G, target) - {root_app}
            descendants = nx.descendants(G, target)
            finding.blast_radius_count = max(1, len(ancestors) + len(descendants) + (1 if target in direct_root_keys else 0))
            try:
                path = nx.shortest_path(G, root_app, target)
                finding.exposure_paths = [" → ".join(_display(x) for x in path)]
            except nx.NetworkXNoPath:
                finding.exposure_paths = [f"{root_app} → {_display(target)}"]
            # Also capture up to 2 reverse-dependent examples
            if ancestors and len(finding.exposure_paths) < 3:
                for anc in sorted(ancestors)[:2]:
                    if anc in rev_G:
                        finding.exposure_paths.append(f"via {_display(anc)} → {_display(target)}")
        else:
            finding.blast_radius_count = 1
            finding.exposure_paths = [f"{root_app} → {finding.package_name}"]

    # Build per-package risk metadata for hover cards & severity coloring
    pkg_kev: dict[str, bool] = {}
    pkg_epss: dict[str, float] = {}
    pkg_blast: dict[str, int] = {}
    pkg_path: dict[str, str] = {}
    pkg_vuln_count: dict[str, int] = {}
    for f in findings:
        k = f.package_name.lower()
        pkg_kev[k] = pkg_kev.get(k, False) or f.in_cisa_kev
        pkg_epss[k] = max(pkg_epss.get(k, 0.0), f.epss_score or 0.0)
        pkg_blast[k] = max(pkg_blast.get(k, 1), f.blast_radius_count)
        pkg_vuln_count[k] = pkg_vuln_count.get(k, 0) + 1
        if k not in pkg_path and f.exposure_paths:
            pkg_path[k] = f.exposure_paths[0]

    # Cap total visual nodes so Plotly stays crisp while preserving ALL direct + vulnerable nodes
    keep_nodes = {root_app}
    for n, attrs in G.nodes(data=True):
        if attrs.get("kind") == "direct" or attrs.get("vulnerable"):
            keep_nodes.add(n)
    for n in G.nodes:
        if len(keep_nodes) >= 52:
            break
        keep_nodes.add(n)

    sub = G.subgraph(keep_nodes)

    # Clean 3-tier deterministic hierarchical layout (zero cramped label overlaps)
    # Tier 0 (x=0.0): Manifest Root | Tier 1 (x=1.0): Direct Deps | Tier 2 (x=2.0): Transitive Deps
    tier_direct = sorted(
        [n for n, a in sub.nodes(data=True) if a.get("kind") == "direct"],
        key=lambda n: (not pkg_kev.get(n.lower(), False), -pkg_epss.get(n.lower(), 0.0), n.lower()),
    )
    tier_trans = sorted(
        [n for n, a in sub.nodes(data=True) if a.get("kind") == "transitive"],
        key=lambda n: (not sub.nodes[n].get("vulnerable", False), -sub.degree(n), n.lower()),
    )

    pos: dict[str, tuple[float, float]] = {root_app: (0.0, 0.0)}

    def _place_column(names: list[str], x_val: float, span: float) -> None:
        if not names:
            return
        if len(names) == 1:
            pos[names[0]] = (x_val, 0.0)
            return
        step = span / (len(names) - 1)
        top = span / 2.0
        for idx, name in enumerate(names):
            # Subtle horizontal stagger for large transitive columns so labels stay crisp
            x_off = (0.14 if (x_val >= 2.0 and len(names) > 10 and idx % 2 == 1) else 0.0)
            pos[name] = (x_val + x_off, top - idx * step)

    _place_column(tier_direct, 1.0, max(2.2, len(tier_direct) * 0.42))
    _place_column(tier_trans, 2.05, max(2.6, len(tier_trans) * 0.30))

    out_nodes: list[dict[str, Any]] = []
    for n, attrs in sub.nodes(data=True):
        x, y = pos.get(n, (1.5, 0.0))
        nk = n.lower()
        is_vuln = bool(attrs.get("vulnerable", False))
        is_kev = bool(pkg_kev.get(nk, False))
        epss_v = float(pkg_epss.get(nk, 0.0))
        out_nodes.append(
            {
                "id": n,
                "label": str(attrs.get("label") or n),
                "kind": attrs.get("kind", "transitive"),
                "version": attrs.get("version", ""),
                "vulnerable": is_vuln,
                "kev": is_kev,
                "epss": round(epss_v, 4),
                "vuln_count": int(pkg_vuln_count.get(nk, 0)),
                "blast_radius": int(pkg_blast.get(nk, 1 if is_vuln else 0)),
                "exposure_path": pkg_path.get(nk, f"{root_app} → {n}"),
                "x": round(float(x), 4),
                "y": round(float(y), 4),
                "degree": int(sub.degree(n)),
            }
        )

    out_edges: list[GraphEdge] = []
    for u, v, attrs in sub.edges(data=True):
        vuln = bool(sub.nodes[v].get("vulnerable", False) or sub.nodes[u].get("vulnerable", False))
        out_edges.append(
            GraphEdge(
                source=u,
                target=v,
                relation=str(attrs.get("relation", "depends_on")),
                vulnerable=vuln,
            )
        )

    return out_nodes, out_edges

"""Module F: Security Knowledge Graph integration.

Projects stored AegisLab projects, assets, dependencies, findings, categories,
security controls, and remediation proposals into Decepticon's canonical
``decepticon_core.types.kg.KnowledgeGraph`` model.
"""

from __future__ import annotations

from decepticon.aegislab.models import (
    GraphEdgeOut,
    GraphNodeOut,
    KnowledgeGraphOut,
)
from decepticon.aegislab.storage import AegisStore
from decepticon_core.types.kg import Edge, EdgeKind, KnowledgeGraph, Node, NodeKind


def build_security_knowledge_graph(
    store: AegisStore,
    *,
    project_id: str | None = None,
    search: str | None = None,
    node_kind: str | None = None,
    min_severity: str | None = None,
) -> KnowledgeGraphOut:
    """Build an interactive Security Knowledge Graph directly from stored AegisLab records."""
    kg = KnowledgeGraph()
    projects = (
        [p for p in [store.get_project(project_id)] if p is not None]
        if project_id
        else store.list_projects()
    )

    for proj in projects:
        proj_node = Node.make(
            NodeKind.REPOSITORY,
            proj.name,
            key=f"project::{proj.id}",
            project_id=proj.id,
            asset_type=proj.asset_type,
            is_demo=proj.is_demo,
        )
        kg.upsert_node(proj_node)

        findings = store.list_findings(project_id=proj.id)
        for f in findings:
            file_node = Node.make(
                NodeKind.SOURCE_FILE,
                f.file_path,
                key=f"file::{proj.id}::{f.file_path}",
                project_id=proj.id,
            )
            kg.upsert_node(file_node)
            kg.upsert_edge(Edge.make(proj_node.id, file_node.id, EdgeKind.CONTAINS, weight=0.2))

            finding_node = Node.make(
                NodeKind.FINDING,
                f.title,
                key=f"finding::{f.id}",
                severity=f.severity.value,
                cwe=f.cwe or "",
                category=f.category,
                status=f.verification_status.value,
                file_path=f.file_path,
                line=f.line_start,
            )
            kg.upsert_node(finding_node)
            kg.upsert_edge(Edge.make(finding_node.id, file_node.id, EdgeKind.DEFINED_IN, weight=0.3))

            cat_label = f.cwe or f.category
            weakness_node = Node.make(
                NodeKind.WEAKNESS,
                cat_label,
                key=f"weakness::{cat_label}",
                category=f.category,
            )
            kg.upsert_node(weakness_node)
            kg.upsert_edge(Edge.make(finding_node.id, weakness_node.id, EdgeKind.INSTANCE_OF, weight=0.4))

            control_node = Node.make(
                NodeKind.DEFENSE_ACTION,
                f"Control: {f.category}",
                key=f"control::{f.category}",
                guidance=f.recommended_correction[:200],
            )
            kg.upsert_node(control_node)
            kg.upsert_edge(Edge.make(control_node.id, weakness_node.id, EdgeKind.DETECTED, weight=0.5))

        for dep in store.list_dependencies(project_id=proj.id):
            dep_node = Node.make(
                NodeKind.SERVICE,
                f"{dep.package_name}@{dep.version_spec}",
                key=f"dep::{proj.id}::{dep.ecosystem}::{dep.package_name}",
                ecosystem=dep.ecosystem,
                manifest=dep.manifest_path,
            )
            kg.upsert_node(dep_node)
            kg.upsert_edge(Edge.make(proj_node.id, dep_node.id, EdgeKind.USES, weight=0.3))
            for cve_id in dep.known_cves:
                cve_node = Node.make(
                    NodeKind.CVE,
                    cve_id,
                    key=f"cve::{cve_id}",
                    severity="high",
                )
                kg.upsert_node(cve_node)
                kg.upsert_edge(Edge.make(dep_node.id, cve_node.id, EdgeKind.HAS_VULN, weight=0.7))

        for rem in store.list_remediations(project_id=proj.id):
            patch_node = Node.make(
                NodeKind.PATCH,
                rem.title,
                key=f"patch::{rem.id}",
                decision=rem.decision.value,
            )
            kg.upsert_node(patch_node)
            finding_key_node = Node.make(NodeKind.FINDING, "", key=f"finding::{rem.finding_id}")
            if finding_key_node.id in kg.nodes:
                kg.upsert_edge(Edge.make(patch_node.id, finding_key_node.id, EdgeKind.PATCHES, weight=0.2))

    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    min_rank = sev_order.get((min_severity or "").lower(), -1)
    q = (search or "").strip().lower()

    filtered_nodes: list[GraphNodeOut] = []
    kept_ids: set[str] = set()
    for node in kg.nodes.values():
        if node_kind and node.kind.value.lower() != node_kind.lower():
            continue
        node_sev = node.props.get("severity")
        if min_rank >= 0 and node_sev and sev_order.get(str(node_sev).lower(), 0) < min_rank:
            continue
        if q and q not in node.label.lower() and q not in node.kind.value.lower():
            continue
        kept_ids.add(node.id)
        filtered_nodes.append(
            GraphNodeOut(
                id=node.id,
                kind=node.kind.value,
                label=node.label,
                severity=str(node_sev) if node_sev else None,
                props={k: v for k, v in node.props.items() if k != "key"},
            )
        )

    filtered_edges = [
        GraphEdgeOut(
            id=edge.id,
            src=edge.src,
            dst=edge.dst,
            kind=edge.kind.value,
            weight=edge.weight,
        )
        for edge in kg.edges.values()
        if edge.src in kept_ids and edge.dst in kept_ids
    ]

    return KnowledgeGraphOut(
        project_id=project_id,
        backend="decepticon_core.KnowledgeGraph",
        nodes=filtered_nodes,
        edges=filtered_edges,
        stats=kg.stats(),
    )

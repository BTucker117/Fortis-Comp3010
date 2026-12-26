"""Threat intelligence enrichment for structured security findings."""

from typing import Any, Dict, List

from . import vectorstore


def _finding_value(finding: Any, field: str) -> str:
    """Read a field from either a dictionary or a Pydantic model."""
    if isinstance(finding, dict):
        value = finding.get(field)
    else:
        value = getattr(finding, field, None)

    return str(value).strip() if value is not None else ""


def _build_search_query(finding: Any) -> str:
    """Build a retrieval query from the available finding details."""
    fields = ("title", "description", "evidence", "remediation")

    parts = [
        _finding_value(finding, field)
        for field in fields
    ]

    return " ".join(part for part in parts if part)


def _format_matches(hits: List[Dict]) -> List[Dict]:
    """Return relevant source information without losing provenance."""
    matches = []

    for hit in hits:
        metadata = hit.get("metadata") or {}

        matches.append({
            "framework": metadata.get("framework"),
            "id": metadata.get("control_id"),
            "title": metadata.get("title"),
            "text": hit.get("text", ""),
            "source_url": metadata.get("source_url"),
            "version": metadata.get("version"),
            "distance": hit.get("distance"),
        })

    return matches


def enrich_finding(
    finding: Any,
    top_k: int = 3,
) -> Dict:
    """
    Retrieve candidate MITRE ATT&CK and CISA KEV references
    for one security finding.
    """
    query = _build_search_query(finding)

    if not query:
        return {
            "finding": finding,
            "mitre_attack_candidates": [],
            "cisa_kev_candidates": [],
        }

    attack_matches = vectorstore.query_frameworks_hybrid(
        query=query,
        top_k=top_k * 5,
        framework="MITRE_ATTACK",
        object_type="attack-pattern",
    )

    attack_matches = []

    for hit in attack_matches:
        metadata = hit.get("metadata") or {}

        # Only include ATT&CK techniques and sub-techniques.
        if metadata.get("function") != "attack-pattern":
            continue

        attack_id = metadata.get("attack_id")

        if not attack_id:
            continue

        attack_matches.append({
            "framework": "MITRE_ATTACK",
            "id": attack_id,
            "stix_id": metadata.get("control_id"),
            "title": metadata.get("title"),
            "text": hit.get("text", ""),
            "source_url": metadata.get("source_url"),
            "version": metadata.get("version"),
        })

        if len(attack_matches) >= top_k:
            break

    kev_hits = vectorstore.query_frameworks_hybrid(
        query=query,
        top_k=top_k,
        framework="CISA_KEV",
    )

    return {
        "finding": finding,
        "mitre_attack_candidates": attack_matches,
        "cisa_kev_candidates": _format_matches(kev_hits),
    }


def enrich_findings(
    findings: List[Any],
    top_k: int = 3,
) -> List[Dict]:
    """Enrich a collection of security findings."""
    return [
        enrich_finding(finding, top_k=top_k)
        for finding in findings
    ]
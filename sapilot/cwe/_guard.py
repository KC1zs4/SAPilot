"""Generic guards for CWE-scoped API role classifications.

These helpers keep LLM-provided API roles scoped to the target CWE without
encoding per-project endpoint or payload knowledge.  They only use the central
CWE registry's known API role lists as weak constraints.
"""

from __future__ import annotations

from typing import Any

from sapilot.cwe._registry import CweRegistry


def normalize_cwe_id(cwe_id: str | None) -> str:
    """Normalize CWE identifiers for comparison.

    This pads numeric identifiers to the registry's three-digit form, so values
    such as ``CWE-079``, ``CWE-79``, ``079``, and ``79`` compare equal while
    still producing stable display text.
    """
    normalized = str(cwe_id or "").strip().lower()
    if normalized.startswith("cwe-"):
        normalized = normalized[4:]
    if normalized.isdigit():
        return f"{int(normalized):03d}"
    return normalized


def api_matches_entry(api: Any, entry: dict) -> bool:
    """Return True when an ApiRecord-like object matches a registry entry."""
    entry_pkg = str(entry.get("package", "") or "")
    entry_cls = str(entry.get("class", "") or "")
    entry_method = str(entry.get("method", "") or "")

    api_pkg = str(getattr(api, "package", "") or "")
    api_cls = str(getattr(api, "class_name", "") or "")
    api_method = str(
        getattr(api, "method_name", "") or getattr(api, "api_name", "").split(".")[-1]
    )

    if entry_method and entry_method != api_method:
        return False
    if entry_cls and entry_cls != api_cls:
        return False
    if entry_pkg and entry_pkg != api_pkg:
        return False
    return bool(entry_method or entry_cls or entry_pkg)


def _matching_cwes_for_role(api: Any, role: str, registry: CweRegistry) -> set[str]:
    matches: set[str] = set()
    role_field = {
        "source": "sources",
        "sink": "sinks",
        "taint_propagator": "taint_propagators",
    }.get(role)
    if not role_field:
        return matches

    for descriptor in registry.list_all():
        entries = getattr(descriptor, role_field, []) or []
        if any(api_matches_entry(api, entry) for entry in entries):
            matches.add(normalize_cwe_id(descriptor.cwe_id))
    return matches


def sink_conflicts_with_target_cwe(
    api: Any,
    target_cwe_id: str,
    registry: CweRegistry | None = None,
) -> tuple[bool, set[str]]:
    """Return whether a sink role is known to belong only to other CWEs.

    This is intentionally conservative: if the API is a known sink for the
    target CWE, or if it is not listed as a known sink anywhere, no conflict is
    reported.  Only exact registry matches that point to another CWE and not the
    target CWE are treated as conflicts.
    """
    registry = registry or CweRegistry()
    target = normalize_cwe_id(target_cwe_id)
    sink_cwes = _matching_cwes_for_role(api, "sink", registry)
    if not sink_cwes or target in sink_cwes:
        return False, sink_cwes
    return True, sink_cwes

"""Source code snippet extraction — shared utility for reading code around dataflow nodes.

This module provides the canonical ``read_snippet()`` function used by all
pipeline stages and verification modules that need to show source code
context around vulnerability chain nodes.

Extracted from ``ChainPromptBuilder._read_snippet()`` to avoid importing
private methods across module boundaries.
"""

from __future__ import annotations

from pathlib import Path


def resolve_source_path(file_path: str, project_root: Path | None) -> Path | None:
    """Resolve a relative file path against the project root.

    Tries: project_root / file_path, project_root/src/main/java/file_path,
    and the bare filename as fallback.
    """
    if not file_path or not project_root:
        return None
    full_path = project_root / file_path
    if full_path.exists():
        return full_path
    alt = project_root / "src/main/java" / file_path
    if alt.exists():
        return alt
    if "/" in file_path:
        alt = project_root / file_path.split("/")[-1]
        if alt.exists():
            return alt
    return None


def closest_decl(decls: dict | None, kind: str, file_path: str, line: int) -> dict | None:
    """Find the closest enclosing declaration of a given kind.

    ``kind`` is "functions" or "classes". Returns the innermost
    declaration whose range contains the given line.
    """
    if not decls:
        return None
    candidates = [
        d for d in decls.get(kind, [])
        if d.get("file") == file_path
        and str(d.get("start_line", "0")).isdigit()
        and str(d.get("end_line", "0")).isdigit()
        and int(d["start_line"]) <= line <= int(d["end_line"])
    ]
    return max(candidates, key=lambda d: int(d["start_line"])) if candidates else None


def read_snippet(
    file_path: str,
    line: int,
    project_root: Path | None,
    context_lines: int = 3,
    decls: dict | None = None,
) -> str:
    """Read a code snippet around a given line with boundary awareness.

    Extracts source code surrounding the target line, clipped to
    the enclosing function boundary when declaration data is available.
    Formats the result with nested class/func declarations rather than
    flat comment headers.

    Returns a formatted code snippet string, or a fallback message.
    """
    full_path = resolve_source_path(file_path, project_root)
    if not full_path:
        return "(source not available: file not found)"

    try:
        source_lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return "(source not available: read error)"

    if not source_lines or line < 1 or line > len(source_lines):
        return "(source not available: line out of range)"

    boundary_start = 0
    boundary_end = len(source_lines)
    func_decl_line: str | None = None
    class_decl_line: str | None = None
    closest_func = None
    closest_class = None

    if decls:
        closest_func = closest_decl(decls, "functions", file_path, line)
        closest_class = closest_decl(decls, "classes", file_path, line)
        if closest_func:
            boundary_start = int(closest_func["start_line"]) - 1
            boundary_end = int(closest_func["end_line"])
            func_decl_line = source_lines[int(closest_func["start_line"]) - 1].strip()
        if closest_class:
            class_decl_line = source_lines[int(closest_class["start_line"]) - 1].strip()

    body_start: int
    if closest_func:
        body_start = int(closest_func["start_line"])
    elif closest_class:
        body_start = int(closest_class["start_line"])
    else:
        body_start = boundary_start

    snippet_start = max(line - 1 - context_lines, body_start)
    snippet_end = min(line + context_lines, boundary_end)

    snippet_parts: list[str] = []
    for i in range(snippet_start, snippet_end):
        prefix = "    "
        if i == line - 1:
            snippet_parts.append(f"{prefix}{source_lines[i]}  // <---- {file_path}:{line}")
        else:
            snippet_parts.append(f"{prefix}{source_lines[i]}")

    snippet_body = "\n".join(snippet_parts)

    if class_decl_line and func_decl_line:
        return class_decl_line + "\n  " + func_decl_line + "\n" + snippet_body + "\n  }\n}"
    if class_decl_line:
        return class_decl_line + "\n" + snippet_body + "\n}"
    if func_decl_line:
        return "  " + func_decl_line + "\n" + snippet_body + "\n  }"
    return snippet_body


def merge_path_nodes(path_nodes: list[dict]) -> list[dict]:
    """Merge path nodes at the same (file, line) location.

    Duplicate locations are collapsed into single entries with a count
    and combined SARIF messages.  Returns a list of dicts with keys:
    index (first occurrence), file, line, message (first),
    messages (all unique), count, is_source, is_sink.
    """
    seen_locs: dict[tuple[str, int], dict] = {}
    merged = []
    for i, node in enumerate(path_nodes):
        f = node.get("file", "")
        ln = node.get("line", 0)
        msg = node.get("message", "")
        key = (f, int(ln) if ln else 0)
        if key in seen_locs:
            existing = seen_locs[key]
            existing["count"] = existing.get("count", 1) + 1
            if msg and msg not in existing.get("messages", []):
                existing.setdefault("messages", []).append(msg)
        else:
            entry = {
                "index": i,
                "file": f,
                "line": int(ln) if ln else 0,
                "message": msg,
                "count": 1,
                "messages": [msg] if msg else [],
                "is_source": (i == 0),
                "is_sink": (i == len(path_nodes) - 1),
            }
            seen_locs[key] = entry
            merged.append(entry)
    return merged



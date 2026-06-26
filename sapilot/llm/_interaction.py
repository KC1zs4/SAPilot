"""LLM agent session logger — one comprehensive JSON file per agent session.

Each agent invocation (Runner.run()) produces a single JSON file
containing the *complete* session: input, instructions, every turn
(reasoning, tool calls, tool outputs, messages), final output, and
token usage.

Directory structure:
  logs/llm/<AgentName>[_<session_id>].json

Examples:
  logs/llm/ApiClassifier.json
  logs/llm/ModeDecider.json
  logs/llm/ChainAnalyzer_4ab309c2c811.json
  logs/llm/EnvironmentSetup_bd408ad2af6b.json
  logs/llm/VulnerabilityVerifier_f89024be0562.json
  logs/llm/ReportReviewer_4ab309c2c811.json
  logs/llm/ControlLogFormatter.json
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def log_agent_session(
    log_dir: str | Path | None = None,
    *,
    agent_name: str = "",
    stage: str = "",
    session_id: str | None = None,
    input_prompt: Any = None,
    instructions: str = "",
    turns: list[dict] | None = None,
    final_output: str = "",
    usage: dict | None = None,
    error: str | None = None,
    duration_ms: int | None = None,
    model: str | None = None,
    retry_count: int | None = None,
) -> str | None:
    """Log one complete agent session to a single JSON file.

    All turns, tool calls, reasoning, and output are written to one file
    at <log_dir>/logs/llm/<agent_name>[_<session_id>].json.
    No subdirectories per method — flat directory structure.

    The file is overwritten on re-run (no timestamps) so the directory
    only contains the latest session for each (agent, session_id) pair.

    Returns the file path as a string, or None when log_dir is falsy.
    """
    if not log_dir:
        return None

    log_dir = Path(log_dir) / "logs" / "llm"
    log_dir.mkdir(parents=True, exist_ok=True)

    # Flat structure: <AgentName>[_<session_id>].json
    filename = agent_name
    if session_id:
        filename += f"_{session_id}"
    filename += ".json"

    filepath = log_dir / filename

    # Truncation helpers
    _MAX_STR = 250000

    def _trunc(val: Any, max_len: int = _MAX_STR) -> Any:
        if isinstance(val, str) and len(val) > max_len:
            return val[:max_len] + f"\n... [truncated {len(val) - max_len} chars]"
        if isinstance(val, dict):
            return {k: _trunc(v, max_len) for k, v in val.items()}
        if isinstance(val, list):
            return [_trunc(v, max_len) for v in val]
        return val

    # Build entry
    entry: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent": agent_name,
        "stage": stage,
    }
    if session_id:
        entry["session_id"] = session_id
    if input_prompt is not None:
        entry["input"] = _trunc(input_prompt)
    if instructions:
        entry["instructions"] = _trunc(instructions)
    entry["turns"] = _trunc(turns or [])
    if final_output:
        entry["final_output"] = _trunc(final_output)
    if usage:
        entry["usage"] = _trunc(usage)
    if error:
        entry["error"] = error
    if duration_ms is not None:
        entry["duration_ms"] = duration_ms
    if model:
        entry["model"] = model
    if retry_count is not None:
        entry["retry_count"] = retry_count

    filepath.write_text(
        json.dumps(entry, indent=2, ensure_ascii=False, default=str),
    )

    return str(filepath)

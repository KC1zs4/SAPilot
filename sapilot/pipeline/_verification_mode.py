"""Verification mode detection — determines whether to use project Docker or sandbox.

Three modes:
  - ``"auto"`` (default): LLM inspects the project and decides.
  - ``"project-docker"``: force project's own Docker.
  - ``"sandbox"``: force pre-built sandbox image.

For ``"auto"`` mode, the LLM always makes the final decision by inspecting
the project's Docker infrastructure. Falls back to ``"sandbox"`` if the LLM
cannot determine.  No programmatic keyword matching is used for the decision.

Once determined (via CLI or LLM), the mode is fixed for all chains in the run.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional


def detect_verification_mode(
    project_path: Path,
    cli_override: Optional[str] = None,
) -> Optional[str]:
    """Determine the verification mode — returns ``None`` when LLM should decide.

    Parameters
    ----------
    project_path : Path
        Root of the target project.
    cli_override : str or None
        Value of ``--verification-mode`` from CLI.  ``"auto"`` or ``None``
        means the LLM should decide.

    Returns
    -------
    str or None
        - ``"sandbox"`` or ``"project-docker"`` when ``--verification-mode``
          was explicitly specified on the CLI.
        - ``None`` when mode is ``"auto"`` — the LLM must inspect the project
          and decide.  ``"sandbox"`` is the default fallback if the LLM
          cannot determine.
    """
    if cli_override and cli_override != "auto":
        return cli_override

    # Auto mode: LLM always decides. No programmatic keyword matching.
    return None

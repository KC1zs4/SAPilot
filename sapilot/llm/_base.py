"""Abstract LLM interface -- chain analysis and verification orchestration.

The LLM plays a central role across the pipeline:
  1. Classifies extracted APIs as source/sink/taint-propagator (Stage 2).
  2. Analyzes vulnerability chains (Stage 4).
  3. Runs the full verification loop (Stage 5) -- the LLM decides when to
     set up the environment, what PoC to send, how to analyze results,
     when to retry with adjustments, and when to tear down.
"""

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sapilot._environment import EnvironmentManager

class LlmBase(ABC):
    """Interface for LLM-based chain analysis and verification orchestration."""

    # ── Stage 2: API classification ───────────────────────────────────

    @abstractmethod
    def classify_api_batch(self, apis: list[dict], cwe_info: dict) -> list[dict]:
        """Classify a batch of APIs as source/sink/taint-propagator for a given CWE.

        Parameters
        ----------
        apis : list[dict]
            Each dict has keys: api_name, signature, package, class_name,
            method_name, return_type, parameter_types.
            When available, may also include:
            param_names (list[str]), internal_signature (str),
            location_str (str), doc (str — javadoc text).
        cwe_info : dict
            CWE descriptor as dict (from ``CweDescriptor.to_dict()``), containing
            ``sources``, ``sinks``, ``taint_propagators``, ``name``, ``description``.

        Returns
        -------
        list[dict] -- one entry per input API (same order), each with:
          - api_name: str
          - role: "source" | "sink" | "taint_propagator" | "irrelevant"
          - confidence: float (0.0 to 1.0)
          - reasoning: str
          - sink_args: list[str] -- parameter names that receive tainted
            data (only meaningful for "sink" role; empty list otherwise)
        """

    # ── Stage 4: Chain analysis ───────────────────────────────────────────

    @abstractmethod
    def analyze_chain(
        self,
        chain_data: dict,
        cwe_info: dict,
        prompt: list[dict] | None = None,
        max_turns: int = 40,
        on_round=None,
    ) -> dict:
        """Analyze a candidate vulnerability chain.

        Parameters
        ----------
        chain_data : dict
            The chain record as a dict (``ChainRecord.to_dict()``).
        cwe_info : dict
            CWE descriptor as dict (from ``CweDescriptor.to_dict()``).
        prompt : list[dict] | None, optional
            Pre-built prompt messages containing source-code context.
            When provided, the LLM should use this prompt directly
            instead of constructing its own from raw metadata.
            Built by ``ChainPromptBuilder.build_prompt()`` in Stage 4.
        max_turns : int, optional
            Max tool-calling turns for the ReAct agent (default: 40).
            When > 1, the LLM can make additional tool calls to attempt
            bypass of identified defenses.
        on_round : callable, optional
            Called after each round with ``(round_number, result_dict)``.

        Returns dict with keys: is_vulnerable, harm_score, explanation, poc_draft.
        """

    # ── Stage 5: Verification mode decision ──────────────────────────────

    @abstractmethod
    def decide_verification_mode(
        self,
        project_path: str,
        language: str = "java",
    ) -> str:
        """Inspect the project and decide whether to use sandbox or project-docker mode.

        The LLM uses file-inspection tools to check for Dockerfile, docker-compose,
        README instructions, and build system characteristics before deciding.

        Parameters
        ----------
        project_path : str
            Root path of the target project.
        language : str, optional
            Project language identifier (default "java").

        Returns
        -------
        str
            ``"sandbox"`` or ``"project-docker"``.
        """

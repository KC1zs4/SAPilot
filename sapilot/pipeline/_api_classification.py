"""Stage 2: LLM API Classification - classify extracted APIs for the target CWE.

Each API extracted in Stage 1 is classified as ``source``, ``sink``,
``taint_propagator``, or ``irrelevant`` with respect to the target CWE.
The classifications are stored as metadata on ``ApiRecord`` objects and
consumed by Stage 3 (CodeQL Modeling) to build targeted vulnerability chains.

Stage 2 requires a real LLM provider (DeepSeek) - there is no ``mock``
fallback.  Users must configure ``.sapilot/config.toml`` with a valid
API key before running this stage.

but adapted to SAPilot's modular pipeline:
  - Batch size is configurable via ``--api-classification-batch-size``.
  - Uses SAPilot's ``LlmBase`` abstraction rather than a hardcoded GPT call.
  - Results are stored as ApiRecord metadata rather than separate JSON files.
  - The ``--resume`` mechanism handles incremental processing out of the box.
"""

from sapilot._config import Config
from sapilot.cwe._guard import normalize_cwe_id, sink_conflicts_with_target_cwe
from sapilot.cwe._registry import CweRegistry
from sapilot.llm._base import LlmBase
from sapilot._logging import Logger
from sapilot.pipeline._base import PipelineStage
from sapilot._state import ApiClassificationCache, ApiRecord, StateStore

class LlmApiClassificationStage(PipelineStage):
    """Classify extracted APIs as source/sink/taint-propagator for the target CWE."""

    @property
    def stage_number(self) -> int:
        return 2

    @classmethod
    def description(cls) -> str:
        return (
            "LLM API Classification (DeepSeek) - classify extracted APIs as "
            "source/sink/taint-propagator for the target CWE"
        )

    def __init__(self, config: Config, logger: Logger, state: StateStore):
        super().__init__(config, logger, state)
        if not config.llm_provider:
            config.llm_provider = "deepseek"
        self._llm: LlmBase = self._build_llm(config)
        self._batch_size = getattr(config, 'api_classification_batch_size', 30)

    @staticmethod
    def _build_llm(config: Config) -> LlmBase:
        """Build the LLM provider for Stage 2."""
        from sapilot.llm._config import build_provider_llm
        return build_provider_llm(config, stage_name="Stage 2")

    @staticmethod
    def _normalize_cwe_id(cwe_id: str | None) -> str:
        return normalize_cwe_id(cwe_id)

    def _has_current_cwe_classification(self, api: ApiRecord) -> bool:
        if api.status != "classified":
            return False
        return normalize_cwe_id(api.classification_cwe_id) == normalize_cwe_id(
            self.config.cwe_id
        )

    @staticmethod
    def _clear_classification(api: ApiRecord) -> None:
        api.status = "extracted"
        api.classification = None
        api.classification_confidence = None
        api.classification_reasoning = None
        api.classification_cwe_id = None
        api.sink_args = None

    def _apply_role_guard(
        self,
        api_record: ApiRecord,
        role: str,
        confidence: float,
        reasoning: str,
        sink_args,
    ) -> tuple[str, float, str, list]:
        """Conservatively keep sink roles scoped to the target CWE.

        The LLM remains the primary classifier.  This guard only corrects exact
        registry conflicts where an API is a known sink for another CWE and is
        not a known sink for the current target CWE.  For unknown/custom APIs it
        does nothing, preserving extensibility.
        """
        normalized_sink_args = sink_args if isinstance(sink_args, list) else []
        if role != "sink":
            return role, confidence, reasoning, normalized_sink_args

        conflicts, other_cwes = sink_conflicts_with_target_cwe(
            api_record, self.config.cwe_id,
        )
        if not conflicts:
            return role, confidence, reasoning, normalized_sink_args

        other_list = ", ".join(f"CWE-{cwe}" for cwe in sorted(other_cwes))
        guard_reason = (
            f"Downgraded from sink for CWE-{self.config.cwe_id}: "
            f"this API is registered as a sink for {other_list}, not for the "
            f"target CWE."
        )
        if reasoning:
            guard_reason = f"{guard_reason} Original LLM reasoning: {reasoning}"
        return "irrelevant", 0.0, guard_reason, []

    def run(self, top_n: int | None = None) -> None:
        apis = self.state.load_apis()
        if not apis:
            self.log.info("No APIs to classify", phase="Stage2")
            return

        # ── Resume check: skip only classifications for this CWE ────
        stale_count = 0
        for api in apis:
            if api.status == "classified" and not self._has_current_cwe_classification(api):
                self._clear_classification(api)
                stale_count += 1

        if stale_count:
            self.log.info(
                f"Reset {stale_count} stale API classification(s) from a different CWE",
                phase="Stage2",
            )
            self.state.save_apis(apis)

        pending = [a for a in apis if a.status == "extracted"]
        if not pending:
            self.log.info(
                f"All {len(apis)} APIs already classified for CWE-{self.config.cwe_id}; nothing to do",
                phase="Stage2",
            )
            return

        if top_n is not None and top_n >= 0 and len(pending) > top_n:
            self.log.info(
                f"Limiting classification to top {top_n} of {len(pending)} APIs",
                phase="Stage2",
            )
            pending = pending[:top_n]

        # ── CWE-scoped cache check ─────────────────────────────────
        # Cache API classifications per target CWE.  The same method can be a
        # sink for one weakness class and irrelevant for another, so only
        # classifications made for this CWE are reusable here.
        cache = ApiClassificationCache(self.config.common_cache_dir)
        _resolved_from_cache = 0
        _cache_resolved_apis = []
        _still_pending = []
        for api in pending:
            cached = cache.lookup(api, self.config.cwe_id)
            if cached:
                role = cached["classification"]
                confidence = cached["confidence"]
                reasoning = cached.get("reasoning", "")
                sink_args = cached.get("sink_args")
                role, confidence, reasoning, sink_args = self._apply_role_guard(
                    api, role, confidence, reasoning, sink_args,
                )
                api.classification = role
                api.classification_confidence = confidence
                api.classification_reasoning = reasoning
                api.classification_cwe_id = self.config.cwe_id
                api.sink_args = sink_args
                api.status = "classified"
                _resolved_from_cache += 1
                _cache_resolved_apis.append(api)
            else:
                _still_pending.append(api)

        if _resolved_from_cache:
            self.log.info(
                f"Cache hit: {_resolved_from_cache} APIs resolved from "
                f"CWE-{self.config.cwe_id} cache ({len(_still_pending)} remaining)",
                phase="Stage2",
            )
            # Persist cache-resolved classifications immediately
            self.state.save_apis(apis)
            # Rewrite guarded cache hits so stale pre-guard cache entries do
            # not keep reappearing on later runs.
            cache.update(_cache_resolved_apis, self.config.cwe_id)

        if not _still_pending:
            self.log.info(
                f"All APIs resolved from CWE-{self.config.cwe_id} cache; nothing to do"
            )
            return

        pending = _still_pending

        cwe_info = CweRegistry().get(self.config.cwe_id).to_dict()
        self.log.info(
            f"Classifying {len(pending)} APIs via LLM "
            f"(batch_size={self._batch_size})...",
            phase="Stage2",
        )

        for i in range(0, len(pending), self._batch_size):
            batch = pending[i : i + self._batch_size]
            api_dicts = [a.to_dict() for a in batch]
            results = self._llm.classify_api_batch(api_dicts, cwe_info, batch_num=i // self._batch_size + 1)

            # Merge classification results back onto ApiRecord objects
            for api_record, result in zip(batch, results):
                role = result.get("role", "irrelevant")
                confidence = result.get("confidence", 0.0)

                # Validate and sanitize
                if role not in ("source", "sink", "taint_propagator", "irrelevant"):
                    self.log.warn(
                        f"Invalid role '{role}' for {api_record.api_name}; "
                        f"defaulting to 'irrelevant'",
                        phase="Stage2",
                    )
                    role = "irrelevant"

                if not isinstance(confidence, (int, float)):
                    confidence = 0.0
                else:
                    confidence = max(0.0, min(1.0, float(confidence)))

                role, confidence, reasoning, sink_args = self._apply_role_guard(
                    api_record,
                    role,
                    confidence,
                    result.get("reasoning", ""),
                    result.get("sink_args"),
                )
                api_record.classification = role
                api_record.classification_confidence = confidence
                api_record.classification_reasoning = reasoning
                api_record.classification_cwe_id = self.config.cwe_id
                api_record.sink_args = sink_args
                api_record.status = "classified"

            # Incremental save after each batch
            self.state.save_apis(apis)

            # Update the CWE-scoped cache with newly classified APIs
            cache.update(batch, self.config.cwe_id)

            classified_roles = {
                role: sum(1 for a in batch if a.classification == role)
                for role in ("source", "sink", "taint_propagator", "irrelevant")
            }
            classified_summary = ", ".join(f"{k}={v}" for k, v in classified_roles.items() if v > 0)
            self.log.info(
                f"Classifying batch {i // self._batch_size + 1}/"
                f"{len(pending) // self._batch_size + 1}: "
                f"{len(batch)} APIs...", phase="Stage2")

        role_counts = {
            role: sum(1 for a in apis if a.classification == role)
            for role in ("source", "sink", "taint_propagator", "irrelevant")
        }
        self.log.info(
            f"Classification complete: "
            + ", ".join(f"{k}={v}" for k, v in role_counts.items()),
            phase="Stage2",
        )

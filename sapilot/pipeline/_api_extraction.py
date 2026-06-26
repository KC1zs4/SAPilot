"""Stage 1: API extraction from the target project.

Uses CodeQL to extract external API usages from the target project.
Results are filtered and deduplicated before being persisted as
``ApiRecord`` objects.
"""

from sapilot._config import Config
from sapilot._logging import Logger
from sapilot.codeql._runner import CodeqlRunner
from sapilot.languages._base import LanguageBase
from sapilot.pipeline._base import PipelineStage
from sapilot.pipeline._api_extract_filter import ApiFilter
from sapilot._state import ApiRecord, StateStore

class ApiExtractionStage(PipelineStage):
    """Extract external API usages via CodeQL."""

    @property
    def stage_number(self) -> int:
        return 1

    @classmethod
    def description(cls) -> str:
        return "API Extraction — extract external API usages via CodeQL"

    def __init__(self, config: Config, logger: Logger, state: StateStore):
        super().__init__(config, logger, state)

        # Build the CodeQL runner (may be unavailable — Stage 1 returns
        # empty results gracefully).
        # When unavailable, a prominent warning is issued so the user
        # knows the pipeline will produce no API records.
        self._runner: CodeqlRunner | None = None
        if config.codeql_path:
            ws = config.workspace_dir / "codeql_workspace"
            self._runner = CodeqlRunner(
                codeql_bin=config.codeql_path,
                workspace=ws,
                log=self.log,
            )

    def run(self, top_n: int | None = None) -> None:
        project_path = self.config.project_path
        if not project_path:
            self.log.error("No project path configured")
            raise RuntimeError("No project path configured")
        if not project_path.is_dir():
            self.log.error(f"Project path does not exist: {project_path}")
            raise RuntimeError(f"Project path does not exist: {project_path}")

        lang = LanguageBase.get_language(self.config.language)

        # ── Run the language's CodeQL-based API extraction ──────────────
        codeql_available = (
            self._runner is not None and self._runner.is_available()
        )
        if not codeql_available:
            msg = (
                "CodeQL CLI is not available. "
                "Stage 1 (API Extraction) requires CodeQL to analyze Java source code. "
                "Install CodeQL (https://github.com/github/codeql-cli-binaries/releases) "
                "and ensure it is on PATH, or use --codeql-path to specify the binary location."
            )
            self.log.error(msg, phase="Stage1")
            raise RuntimeError(msg)

        self.log.info(
            f"Extracting APIs from {project_path} (language={lang.name})",
            phase="Stage1",
        )

        db_path = self.config.codeql_db_path
        raw_apis = lang.extract_api_usages(project_path, db_path, self._runner)
        filter_obj = ApiFilter(project_path, blacklist=lang.extract_blacklisted_types, trivial_types=lang.trivial_return_types)
        filtered = filter_obj.apply(raw_apis)
        removed = len(raw_apis) - len(filtered)
        self.log.info(
            f"Extracted {len(raw_apis)} raw → {len(filtered)} kept "
            f"({removed} filtered out)", phase="Stage1")

        if top_n is not None and top_n >= 0 and len(filtered) > top_n:
            self.log.info(f"Limiting to top {top_n} APIs", phase="Stage1")
            filtered = filtered[:top_n]

        records = []
        for api in filtered:
            record = ApiRecord(
                api_name=api.get("api_name", ""),
                signature=api.get("signature", ""),
                location=api.get("location", {}),
                status="extracted",
                # Extended metadata
                package=api.get("package"),
                class_name=api.get("class"),
                method_name=api.get("method"),
                return_type=api.get("return_type"),
                is_static=None
                if api.get("is_static") is None
                else api["is_static"].lower() == "true",
                kind=api.get("kind", "call_site"),
                parameter_types=(
                    api["parameter_types"].split(";")
                    if isinstance(api.get("parameter_types"), str)
                    and api["parameter_types"]
                    else None
                ),
                # Enhanced metadata from fetch_used_apis.ql
                param_names=api.get("param_names"),
                internal_signature=api.get("internal_signature"),
                location_str=api.get("location_str"),
                doc=api.get("doc"),
                framework=api.get("framework"),
                param_index=(
                    int(api["param_index"])
                    if isinstance(api.get("param_index"), str)
                    and api["param_index"].isdigit()
                    else None
                ),
                param_name=api.get("param_name") or None,
                param_type=api.get("param_type") or None,
            )
            records.append(record)

        self.state.save_apis(records)
        self.log.info(f"Saving {len(records)} API records...", phase="Stage1")


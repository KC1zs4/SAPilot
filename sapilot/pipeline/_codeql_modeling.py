"""Stage 3: CodeQL modeling — generate candidate vulnerability chains.

This stage consumes the LLM-classified API records from Stage 2 and
produces candidate vulnerability chains by running CodeQL dataflow path
queries.  The process is a single integrated pipeline:

  a) QLL generation (enhanced CodeqlQueryBuilder): dynamically build
     MySources.qll / MySinks.qll / MySummaries.qll from classified APIs,
     with predicate subsetting and sink-argument-precision matching.

  b) CWE query assembly: copy the CWE-specific ``.ql`` and ``.qll``
     path-query files into the generated query pack.

  c) pack install + path query execution: run ``codeql database analyze``
     with the assembled query pack to obtain real dataflow paths (SARIF).

  d) SARIF post-processing: parse SARIF JSON, filter test-directory paths
     and trivial sinks, enrich node names from ApiRecords, then convert
     to ChainRecord objects.

Each step reports its status.  CodeQL path queries that find no dataflow
paths produce 0 chains without error.  Pre-checks (CodeQL availability,
database creation, classified API presence) still raise ``RuntimeError``.
"""

import shutil
from pathlib import Path

from sapilot._config import Config
from sapilot.codeql._query_builder import CodeqlQueryBuilder
from sapilot.codeql._runner import CodeqlRunner
from sapilot.cwe._guard import normalize_cwe_id
from sapilot.cwe._registry import CweRegistry
from sapilot.languages._base import LanguageBase
from sapilot._logging import Logger
from sapilot.pipeline._base import PipelineStage

from sapilot._state import ApiRecord, ChainRecord, StateStore

class CodeqlModelingStage(PipelineStage):
    """Generate candidate vulnerability chains via CodeQL dataflow path queries."""

    def __init__(self, config: Config, logger: Logger, state: StateStore):
        super().__init__(config, logger, state)
        self._runner: CodeqlRunner | None = None
        if config.codeql_path:
            ws = config.workspace_dir / "codeql_workspace"
            self._runner = CodeqlRunner(
                codeql_bin=config.codeql_path,
                workspace=ws,
                log=self.log,
            )

    @property
    def stage_number(self) -> int:
        return 3

    @classmethod
    def description(cls) -> str:
        return (
            "CodeQL Modeling — generate candidate vulnerability chains "
            "via CodeQL dataflow path queries"
        )

    def run(self, top_n: int | None = None) -> None:
        """Execute Stage 3: generate vulnerability chains via CodeQL path queries.

        Empty CodeQL results produce 0 chains.  Pre-check failures raise RuntimeError.
        """
        if not self._runner or not self._runner.is_available():
            raise RuntimeError(
                "CodeQL CLI is not available.  Stage 3 (CodeQL Modeling) requires "
                "CodeQL to execute dataflow path queries..\n"

                "Install CodeQL (https://github.com/github/codeql-cli-binaries/releases) "
                "and ensure it is on PATH, or use --codeql-path to specify the binary."
            )

        project_path = self.config.project_path
        db_path = self.config.codeql_db_path
        cwe_descriptor = CweRegistry().get(self.config.cwe_id)
        cwe_id = cwe_descriptor.cwe_id
        lang = LanguageBase.get_language(self.config.language)

        if not project_path or not project_path.is_dir():
            raise RuntimeError(
                f"Project path does not exist or is not a directory: {project_path}"
            )
        if not db_path:
            raise RuntimeError(
                "CodeQL database path is not configured.  "
                "Run Stage 1 first to create the CodeQL database."
            )

        self._runner.ensure_database(project_path, db_path, lang)
        if not self._runner.ensure_database(project_path, db_path, lang):
            raise RuntimeError(
                f"Failed to create or validate CodeQL database at {db_path}.\n"
                f"The project could not be built by CodeQL\'s autobuilder.\n"
                f"Try building the CodeQL database manually:\n"
                f"  {self.config.codeql_path} database create {db_path} "
                f"--language={lang.name} --source-root={project_path}"
            )

        all_apis = self.state.load_apis()
        current_cwe = normalize_cwe_id(cwe_id)
        apis = [
            a for a in all_apis
            if getattr(a, "classification", None)
            and normalize_cwe_id(getattr(a, "classification_cwe_id", None))
            == current_cwe
        ]
        ignored = [
            a for a in all_apis
            if getattr(a, "classification", None)
            and normalize_cwe_id(getattr(a, "classification_cwe_id", None))
            != current_cwe
        ]
        if ignored:
            self.log.info(
                f"Ignored {len(ignored)} API classification(s) from a different "
                f"CWE while modeling CWE-{cwe_id}",
                phase="Stage3",
            )
        sources = [a for a in apis if getattr(a, "classification", None) == "source"]
        sinks = [a for a in apis if getattr(a, "classification", None) == "sink"]
        propagators = [
            a for a in apis
            if getattr(a, "classification", None) == "taint_propagator"
        ]

        if not sources:
            raise RuntimeError(
                f"No source APIs found for CWE-{cwe_id}.  "
                f"Stage 2 (LLM API Classification) must classify at least one API "
                f"as a source for this CWE before Stage 3 can proceed..\n"

                f"Check stage1_apis/apis.json for extracted APIs, and verify that "
                f"the .sapilot/config.toml LLM configuration is correct."
            )
        if not sinks:
            raise RuntimeError(
                f"No sink APIs found for CWE-{cwe_id}.  "
                f"Stage 2 (LLM API Classification) must classify at least one API "
                f"as a sink for this CWE before Stage 3 can proceed..\n"

                f"Check stage1_apis/apis.json for extracted APIs."
            )

        self.log.info(
            f"Loaded {len(sources)} sources, {len(sinks)} sinks, "
            f"{len(propagators)} propagators from Stage 2",
            phase="Stage3",
        )

        # ── Single pipeline: CodeQL path query ──
        chains = self._run_path_query_pipeline(
            sources, sinks, propagators, cwe_id, project_path, db_path, lang,
        )

        # ── Top-N + save ──
        if top_n is not None and top_n >= 0 and len(chains) > top_n:
            self.log.info(f"Limiting to top {top_n} chains", phase="Stage3")
            chains = chains[:top_n]

        self.state.save_chains(chains)
        self.log.info(
            f"Saving {len(chains)} candidate chains...",
            phase="Stage3",
        )

    # ── Integrated CodeQL path-query pipeline ──

    def _run_path_query_pipeline(
        self,
        sources: list[ApiRecord],
        sinks: list[ApiRecord],
        propagators: list[ApiRecord],
        cwe_id: str,
        project_path: Path,
        db_path: Path,
        lang=None,
    ) -> list[ChainRecord]:
        """Run the full CodeQL path-query pipeline.

        Sub-phases:
          1. QLL generation (CodeqlQueryBuilder with predicate subsetting)
          2. CWE query file assembly (copy .ql/.qll into query pack)
          3. pack install + codeql database analyze → SARIF
          4. SARIF parsing → path dicts
          5. Post-processing (test paths, trivial sinks, empty paths)
          6. API name enrichment + ChainRecord conversion

        Returns empty list when CodeQL finds no paths (graceful degradation).
        Raises RuntimeError only on pre-check or configuration failures.
        """
        self.log.info(
            f"Building CodeQL query pack from {len(sources)} sources, "
            f"{len(sinks)} sinks, {len(propagators)} propagators",
            phase="Stage3",
        )

        output_dir = self.config.stage3_dir / "myqueries"
        output_dir.mkdir(parents=True, exist_ok=True)

        builder = CodeqlQueryBuilder()
        source_qll = builder.build_source_qll(sources, language=self.config.language)
        sink_qll = builder.build_sink_qll(sinks, language=self.config.language)
        summary_qll = builder.build_summary_qll(propagators, language=self.config.language)
        extension_yml = builder.build_extension_yml(sources, sinks, cwe_id)

        query_pack_dir = builder.write_query_pack(
            output_dir, source_qll, sink_qll, summary_qll, extension_yml,
        )
        self.log.debug(f"Query pack written to {query_pack_dir}", phase="Stage3")

        # ── (b) Copy CWE-specific .ql/.qll into the query pack ──
        cwe_src_dir = CodeqlRunner.get_cwe_query_dir(cwe_id, self.config.language)
        if not cwe_src_dir.exists():
            raise RuntimeError(
                f"CWE-specific query files not found: {cwe_src_dir}\n"
                f"Expected files: cwe-{cwe_id}-path-query.ql, MyCwe{cwe_id}Query.qll"
            )

        copied = 0
        for f in cwe_src_dir.iterdir():
            if f.suffix in (".ql", ".qll"):
                shutil.copy2(str(f), str(query_pack_dir / f.name))
                copied += 1
        if copied == 0:
            raise RuntimeError(
                f"No .ql or .qll files found in CWE query directory: {cwe_src_dir}"
            )
        self.log.info(
            f"Copied {copied} CWE query file(s) from {cwe_src_dir}",
            phase="Stage3",
        )

        # Find the main .ql entry point in the query pack
        ql_files = list(query_pack_dir.glob("cwe-*-path-query.ql"))
        if not ql_files:
            raise RuntimeError(
                f"No path-query .ql file found in query pack: {query_pack_dir}"
            )
        query_path = ql_files[0]

        # ── (c) Run codeql database analyze → SARIF ──
        self.log.info(
            f"Running CodeQL path query: {query_path.name} "
            f"(database: {db_path.name})",
            phase="Stage3",
        )

        sarif_path = self._runner.run_path_query(
            db_path=db_path,
            query_path=query_path,
            query_pack_dir=query_pack_dir,
        )
        if not sarif_path:
            self.log.warn(
                f"CodeQL path query returned no results for CWE-{cwe_id}. "
                f"The classified source/sink APIs may not form a real dataflow "
                f"path in this project.",
                phase="Stage3",
            )
            return []

        # ── (d) Parse SARIF → path dicts ──
        raw_paths = CodeqlRunner.parse_sarif_paths(sarif_path)
        if not raw_paths:
            self.log.info(
                f"CodeQL query produced SARIF output but no dataflow paths "
                f"were found matching the configured source/sink pairs.",
                phase="Stage3",
            )
            return []
        self.log.info(
            f"SARIF parsing: {len(raw_paths)} raw path(s) extracted",
            phase="Stage3",
        )

        # ── (e) Post-process paths ──
        filtered = CodeqlResultProcessor.filter_test_paths(raw_paths, self.log)
        filtered = CodeqlResultProcessor.filter_trivial_sinks(
            filtered, project_path, self.log, classified_apis=sources + sinks,
        )
        filtered = CodeqlResultProcessor.remove_empty_paths(filtered, self.log)

        if not filtered:
            self.log.info(
                f"All {len(raw_paths)} CodeQL paths were removed during "
                f"post-processing (test paths, trivial sinks, or empty paths). "
                f"No vulnerability chains remain for CWE-{cwe_id}.",
                phase="Stage3",
            )
            return []
        self.log.info(
            f"Post-processing: {len(filtered)} path(s) remain after filtering",
            phase="Stage3",
        )

        # ── (f) Enrich API names + convert to ChainRecord ──
        enriched = CodeqlResultProcessor.enrich_api_names(
            filtered, sources + sinks + propagators,
        )
        chains = CodeqlResultProcessor.paths_to_chain_records(enriched, cwe_id)
        self.log.info(
            f"Generated {len(chains)} candidate chain(s) from CodeQL path query",
            phase="Stage3",
        )

        self.log.debug("Extracting function and class locations...", phase="Stage3")
        decls = self._runner.extract_enclosing_decls(
            db_path, self.config.language,
        )
        self.state.save_enclosing_decls(decls)
        self.log.info(
            f"Saved {len(decls.get('functions', []))} function and "
            f"{len(decls.get('classes', []))} class locations",
            phase="Stage3",
        )

        return chains


_TRIVIAL_SINK_PATTERNS = [
    ".println(",
    ".print(",
    ".toString",
    ".equals(",
    ".compareTo(",
    ".compare(",
]

class CodeqlResultProcessor:
    """Filter and transform CodeQL path-query results.

    The processor applies a sequence of filters independently adapted from common SAST result filtering patterns:
    The processor applies a sequence of filters for CodeQL dataflow path results:
      1. Exclude paths that pass through ``src/test`` directories.
      2. Exclude paths ending in trivial sinks (``println``, ``print``, ``toString``),
         unless Stage 2 explicitly classified that location or method as a sink
         for the target CWE.
      3. Enrich with API names from classified ApiRecords.
      4. Convert to ChainRecord objects.

    Each filter method accepts and returns the same list-of-dicts
    structure, enabling them to be composed as a pipeline.
    """

    @staticmethod
    def filter_test_paths(paths: list[dict], log=None) -> list[dict]:
        """Remove paths whose nodes pass through test directories.

        Excludes any node whose file path contains ``/src/test/`` or
        starts with ``src/test/``.

                """
        result = []
        removed = 0
        for p in paths:
            nodes = p.get("nodes", [])
            has_test = any(
                "/src/test/" in n.get("file", "")
                or n.get("file", "").startswith("src/test/")
                for n in nodes
            )
            if has_test:
                removed += 1
            else:
                result.append(p)

        if log and removed:
            log.info(
                f"  filter_test_paths: removed {removed} paths "
                f"({len(result)} remaining)",
            )
        return result

    @staticmethod
    def filter_trivial_sinks(
        paths: list[dict],
        project_path: Path | None = None,
        log=None,
        classified_apis: list | None = None,
    ) -> list[dict]:
        """Remove paths ending in non-vulnerability sinks.

        Inspects the sink node's source line.  If the line contains
        ``println``, ``print``, ``toString``, ``equals``, ``compareTo``,
        ``compare``, the path is excluded, unless the sink location or method
        matches an API that Stage 2 explicitly classified as a sink for the
        target CWE.

                  ``if ".println(" in line or ".print(" in line: return False``
        """
        if not paths:
            return []

        (
            classified_sink_locations,
            classified_sink_methods,
        ) = CodeqlResultProcessor._classified_sink_preservation(classified_apis)

        result = []
        removed = 0
        for p in paths:
            sink = p.get("sink", {})
            sink_file = sink.get("file", "")
            sink_line = sink.get("line", 0)

            if not sink_file or not sink_line:
                result.append(p)
                continue

            if (sink_file, int(sink_line)) in classified_sink_locations:
                result.append(p)
                continue

            # Read the source line to check for trivial sink patterns
            line_text = CodeqlResultProcessor._read_source_line(
                sink_file, sink_line, project_path,
            )

            if (
                line_text
                and CodeqlResultProcessor._line_has_trivial_sink(line_text)
            ):
                if CodeqlResultProcessor._line_uses_classified_sink_method(
                    line_text, classified_sink_methods,
                ):
                    result.append(p)
                    continue
                removed += 1
            else:
                result.append(p)

        if log and removed:
            log.info(
                f"  filter_trivial_sinks: removed {removed} paths "
                f"({len(result)} remaining)",
            )
        return result

    @staticmethod
    def remove_empty_paths(paths: list[dict], log=None) -> list[dict]:
        """Remove entries with no valid path nodes."""
        result = [p for p in paths if p.get("nodes")]
        if log and len(result) < len(paths):
            log.info(
                f"  remove_empty_paths: removed {len(paths) - len(result)} "
                f"empty paths",
            )
        return result

    @staticmethod
    def enrich_api_names(paths: list[dict], classified_apis: list) -> list[dict]:
        """Match SARIF path source/sink nodes against classified ApiRecords
        by (file, line) position and fill in ``api_name``.

        When no ApiRecord matches the exact line, uses ``"file:line"`` as
        a fallback identifier.
        """
        # Build lookup: (file, line) → api_name
        lookup: dict[tuple[str, int], str] = {}
        for api in classified_apis:
            loc = getattr(api, "location", {}) or {}
            lfile = loc.get("file", "")
            lline = loc.get("line", 0)
            if lfile and lline:
                key = (lfile, lline)
                if key not in lookup:
                    lookup[key] = getattr(api, "api_name", f"{lfile}:{lline}")

        for p in paths:
            src = p.get("source", {})
            snk = p.get("sink", {})

            src_key = (src.get("file", ""), src.get("line", 0))
            snk_key = (snk.get("file", ""), snk.get("line", 0))

            if "api_name" not in src:
                src["api_name"] = lookup.get(src_key, f"{src_key[0]}:{src_key[1]}")
            if "api_name" not in snk:
                snk["api_name"] = lookup.get(snk_key, f"{snk_key[0]}:{snk_key[1]}")
        return paths

    @staticmethod
    def paths_to_chain_records(paths: list[dict], cwe_id: str) -> list:
        """Convert filtered CodeQL path records to ChainRecord objects.

        Each path dict is expected to have::

            {
                "source": {"api_name": str, "file": str, "line": int},
                "sink": {"api_name": str, "file": str, "line": int},
                "nodes": [{"file": str, "line": int, "end_line": int, "message": str}, ...],
            }
        """
        from sapilot._state import ChainRecord

        chains = []
        for p in paths:
            source = p.get("source", {})
            sink = p.get("sink", {})
            nodes = p.get("nodes", [])

            path_steps = [
                {"file": n.get("file", ""), "line": n.get("line", 0),
                 "end_line": n.get("end_line", n.get("line", 0)),
                 "message": n.get("message", "")}
                for n in nodes
            ] if nodes else [
                {"file": source.get("file", ""), "line": source.get("line", 0)},
                {"file": sink.get("file", ""), "line": sink.get("line", 0)},
            ]

            chains.append(ChainRecord(
                source={
                    "api_name": source.get("api_name", ""),
                    "file": source.get("file", ""),
                    "line": source.get("line", 0),
                },
                sink={
                    "api_name": sink.get("api_name", ""),
                    "file": sink.get("file", ""),
                    "line": sink.get("line", 0),
                },
                path=path_steps,
                cwe_id=cwe_id,
                status="modeled",
            ))
        return chains

    @staticmethod
    def _classified_sink_preservation(
        classified_apis: list | None,
    ) -> tuple[set[tuple[str, int]], set[str]]:
        """Return locations and method names that Stage 2 classified as sinks."""
        locations: set[tuple[str, int]] = set()
        methods: set[str] = set()

        for api in classified_apis or []:
            if getattr(api, "classification", None) != "sink":
                continue

            loc = getattr(api, "location", {}) or {}
            lfile = loc.get("file", "")
            lline = loc.get("line", 0)
            if lfile and lline:
                locations.add((lfile, int(lline)))

            for candidate in (
                getattr(api, "method_name", None),
                CodeqlResultProcessor._method_from_api_name(
                    getattr(api, "api_name", ""),
                ),
            ):
                if candidate:
                    methods.add(str(candidate))

        return locations, methods

    @staticmethod
    def _method_from_api_name(api_name: str) -> str:
        """Extract a best-effort method name from a dotted API name."""
        if not api_name:
            return ""
        return api_name.rsplit(".", 1)[-1].strip()

    @staticmethod
    def _line_has_trivial_sink(line_text: str) -> bool:
        return any(pattern in line_text for pattern in _TRIVIAL_SINK_PATTERNS)

    @staticmethod
    def _line_uses_classified_sink_method(
        line_text: str, classified_sink_methods: set[str],
    ) -> bool:
        """Return True when a trivial-looking line calls a classified sink."""
        for method in classified_sink_methods:
            if not method:
                continue
            if f".{method}(" in line_text or f".{method} " in line_text:
                return True
        return False

    @staticmethod
    def _read_source_line(
        file_path: str, line: int, project_root: Path | None,
    ) -> str | None:
        """Read a single source line from the project.

        Tries to resolve *file_path* relative to *project_root*.
        Returns the line text, or ``None`` if the file is unavailable.
        """
        if not file_path or not project_root:
            return None

        # Try direct resolution
        full_path = project_root / file_path
        if not full_path.exists():
            # Try src/main/java/ prefix
            alt = project_root / "src/main/java" / file_path
            if not alt.exists():
                return None
            full_path = alt

        try:
            lines = full_path.read_text(
                encoding="utf-8", errors="replace",
            ).splitlines()
        except Exception:
            return None

        if not lines or line < 1 or line > len(lines):
            return None

        return lines[line - 1]

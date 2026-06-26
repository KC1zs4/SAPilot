"""Stage 4: LLM chain analysis — evaluate each candidate chain.

Uses the configured LLM (DeepSeek) to analyze, score, and generate
structured PoC plans for candidate chains.
"""

import json
import hashlib
import shutil
from pathlib import Path

from sapilot._config import Config
from sapilot.cwe._registry import CweRegistry
from sapilot._snippet import closest_decl, read_snippet, resolve_source_path, merge_path_nodes

from sapilot.llm._base import LlmBase
from sapilot._logging import Logger
from sapilot.pipeline._base import PipelineStage
from sapilot._state import ChainRecord, StateStore
from sapilot.pipeline._output import generate_per_chain_report

def _resolve_func_key(loc: dict, functions: list[dict]) -> str:
    """Return 'file:funcname' as cache grouping key.

    Finds the innermost enclosing function for a given location.
    Falls back to 'file:line' when no function is found.
    """
    if not loc or not functions:
        return f"{loc.get('file', '')}:{loc.get('line', 0)}"
    file_path = loc.get("file", "")
    line = int(loc.get("line", 0))
    candidates = [
        f for f in functions
        if f.get("file") == file_path
        and f.get("start_line", "0").isdigit()
        and f.get("end_line", "0").isdigit()
        and int(f["start_line"]) <= line <= int(f["end_line"])
    ]
    if candidates:
        closest = max(candidates, key=lambda f: int(f["start_line"]))
        return f"{file_path}:{closest['name']}"
    return f"{file_path}:{line}"


    return f"{file_path}:{line}"


def _is_contiguous_subseq(shorter: list[str], longer: list[str]) -> bool:
    """Return True if 'shorter' appears as a contiguous sub-list inside 'longer'.

    Both lists contain collapsed function-level step keys (from
    _resolve_func_start_line).  The shorter list must appear as a
    consecutive run inside the longer list, preserving element order.
    Example:  ['b','c'] is a contiguous subseq of ['a','b','c','d'].
              ['b','d'] is NOT a contiguous subseq of ['a','b','c','d'].
    Returns False when shorter is empty or not strictly shorter.
    """
    n, m = len(shorter), len(longer)
    if n == 0 or n >= m:
        return False
    for i in range(m - n + 1):
        if longer[i:i + n] == shorter:
            return True
    return False


def _resolve_func_start_line(loc: dict, functions: list[dict]) -> str:
    """Return 'file:start_line' as dedup key.

    Uses the enclosing function's start line so the same function
    always produces the same key regardless of exact node line.
    Falls back to 'file:line' when no function is found.
    """
    if not loc or not functions:
        return f"{loc.get('file', '')}:{loc.get('line', 0)}"
    file_path = loc.get("file", "")
    line = int(loc.get("line", 0))
    candidates = [
        f for f in functions
        if f.get("file") == file_path
        and f.get("start_line", "0").isdigit()
        and f.get("end_line", "0").isdigit()
        and int(f["start_line"]) <= line <= int(f["end_line"])
    ]
    if candidates:
        closest = max(candidates, key=lambda f: int(f["start_line"]))
        return f"{file_path}:{closest['start_line']}"
    return f"{file_path}:{line}"


class LlmAnalysisStage(PipelineStage):
    """Analyze chains via LLM, score harm, and produce PoC drafts."""

    @property
    def stage_number(self) -> int:
        return 4

    @classmethod
    def description(cls) -> str:
        return "LLM Chain Analysis — evaluate chains and produce PoC drafts"

    def __init__(self, config: Config, logger: Logger, state: StateStore):
        super().__init__(config, logger, state)
        self._llm: LlmBase = self._build_llm(config)

    @staticmethod
    def _build_llm(config: Config) -> LlmBase:
        """Build the LLM provider for Stage 4."""
        from sapilot.llm._config import build_provider_llm
        return build_provider_llm(config, stage_name="Stage 4")

    def run(self, top_n: int | None = None) -> None:
        chains = self.state.load_chains()
        if not chains:
            self.log.info("No chains to analyze", phase="Stage4")
            return

        # Always re-analyze all chains from scratch
        for c in chains:
            c.status = "modeled"
            c.is_vulnerable = None
            c.matches_target_cwe = None
            c.observed_weakness = None
            c.harm_score = None
            c.poc_draft = None
            c.poc_plan = None
        self.log.info(
            f"Resetting {len(chains)} chains for re-analysis",
            phase="Stage4",
        )

        decls = self.state.load_enclosing_decls()
        self._decls = decls

        # Phase 1: Compute collapsed function-level path for each chain
        _functions = decls.get("functions", [])
        chain_entries: list[tuple[ChainRecord, list[str]]] = []
        for c in chains:
            _path = c.path or [c.source, c.sink]
            steps: list[str] = []
            _prev_key = None
            for n in _path:
                _k = _resolve_func_start_line(n, _functions)
                if _k != _prev_key:
                    steps.append(_k)
                _prev_key = _k
            chain_entries.append((c, steps))

        # Phase 2: Exact-match dedup (same path hash)
        seen_exact: set[str] = set()
        dedup_count = 0
        for c, steps in chain_entries:
            sig = hashlib.sha256(json.dumps(steps, sort_keys=True).encode()).hexdigest()
            if sig in seen_exact:
                c.status = "duplicated"
                dedup_count += 1
            else:
                seen_exact.add(sig)

        # Phase 3: Contiguous-subsequence dedup — keep longer paths, drop sub-chains
        modeled = [(c, s) for c, s in chain_entries if c.status == "modeled"]
        modeled.sort(key=lambda x: len(x[1]), reverse=True)  # longest first
        sub_dedup_count = 0
        kept: list[tuple[ChainRecord, list[str]]] = []
        for c, steps in modeled:
            is_sub = any(_is_contiguous_subseq(steps, ksteps) for _, ksteps in kept)
            if is_sub:
                c.status = "duplicated"
                sub_dedup_count += 1
            else:
                kept.append((c, steps))

        dedup_count += sub_dedup_count
        if dedup_count:
            self.log.info(
                f"Deduplicated {dedup_count} chains "
                f"({sub_dedup_count} via contiguous subseq, "
                f"{dedup_count - sub_dedup_count} exact match)",
                phase="Stage4",
            )
            self.state.save_chains(chains)

        # Filter to only unanalyzed chains
        pending = [c for c in chains if c.status == "modeled"]
        if not pending:
            self.log.info("All chains already analyzed; regenerating output artifacts", phase="Stage4")
            # Regenerate per-chain reports for all analyzed chains
            for c in chains:
                if c.status == "analyzed":
                    self._write_single_chain_report(
                        c, project_path=self.config.project_path,
                        enclosing_decls=self._decls,
                    )
            self._write_all_outputs(chains, {})
            return

        if top_n is not None and top_n >= 0 and len(pending) > top_n:
            self.log.info(
                f"Analysis limited to top {top_n} of {len(pending)} pending chains",
                phase="Stage4",
            )
            pending = pending[:top_n]

        cwe_info = CweRegistry().get(self.config.cwe_id).to_dict()
        decls = self.state.load_enclosing_decls()

        grouped_path_cache: dict[str, dict] = {}
        chain_results: dict[str, dict] = {}

        self.log.info(f"Analyzing {len(pending)} chains via LLM...", phase="Stage4")

        for chain in pending:
            chain_data = chain.to_dict()

            # Build a context-rich prompt from source code when available
            prompt = None
            if self.config.project_path:
                prompt = ChainPromptBuilder.build_prompt(
                    chain_data, self.config.project_path, cwe_info,
                    enclosing_decls=decls,
                )

            # Function-level path signature for cache key (consecutive duplicates collapsed)
            _functions = decls.get("functions", [])
            _nodes = chain_data.get("path", []) or [chain_data.get("source", {}), chain_data.get("sink", {})]
            _func_steps = []
            _prev_k = None
            for n in _nodes:
                _k = _resolve_func_start_line(n, _functions)
                if _k != _prev_k:
                    _func_steps.append(_k)
                _prev_k = _k
            cache_key = "funcpath:" + hashlib.sha256(json.dumps(_func_steps, sort_keys=True).encode()).hexdigest()

            if cache_key in grouped_path_cache:
                result = grouped_path_cache[cache_key]
                self.log.info(
                    f"Chain {chain.id}: cache hit — path previously analyzed",
                    phase="Stage4",
                )
            else:
                # Call LLM via ReAct Agent (self-guided, tool-driven analysis)
                result = self._llm.analyze_chain(
                    chain_data, cwe_info, prompt=prompt,
                    max_turns=self.config.max_analysis_turns,
                    project_path=str(self.config.project_path) if self.config.project_path else None,
                    enclosing_decls=decls,
                    on_round=lambda budget, res: self.log.info(
                        f"Chain {chain.id}: agent session completed "
                        f"(budget={budget} turns) — "
                        f"vulnerable={res.get('is_vulnerable', False)}, "
                        f"harm_score={res.get('harm_score', 0.0)}",
                        phase="Stage4",
                    ),
                )
                grouped_path_cache[cache_key] = result

            chain.is_vulnerable = result.get("is_vulnerable", False)
            chain.matches_target_cwe = result.get("matches_target_cwe")
            chain.observed_weakness = result.get("observed_weakness")
            chain.harm_score = result.get("harm_score", 0.0)
            chain.poc_draft = result.get("poc_draft")
            chain.poc_plan = result.get("poc_plan")
            chain.node_annotations = result.get("node_annotations", [])
            chain.explanation = result.get("explanation")
            chain.evidence_items = result.get("evidence_items", [])
            chain.defenses_identified = result.get("defenses_identified", [])
            chain.bypass_analysis = result.get("bypass_analysis")
            chain.chain_summary = result.get("chain_summary")
            chain.confidence_level = result.get("confidence_level")
            chain.status = "analyzed"
            chain.exploitation_prerequisites = result.get("exploitation_prerequisites")
            chain.poc_steps = result.get("poc_steps")

            chain_results[chain.id] = result

            # Write per-chain report immediately after analysis
            self._write_single_chain_report(
                chain, result,
                project_path=self.config.project_path,
                enclosing_decls=decls,
            )

            self.log.info(
                f"Chain {chain.id}: "
                f"harm_score={chain.harm_score}, "
                f"vulnerable={result.get('is_vulnerable', False)}"
                + (f", cached={cache_key in grouped_path_cache}" if cache_key in grouped_path_cache else ""),
                phase="Stage4",
            )

        chains.sort(key=lambda c: c.harm_score or 0.0, reverse=True)
        self.state.save_chains(chains)

        self._write_all_outputs(chains, chain_results)

        self.log.info(
            f"Analysis complete: {len(pending)} chains analyzed",
            phase="Stage4",
        )

    # Output Artifact Generation

    def _write_all_outputs(self, chains: list[ChainRecord],
                           chain_results: dict[str, dict]) -> None:
        """Generate and persist all Stage 4 output artifacts.

        Per-chain reports are written immediately after each analysis
        (see ``_write_single_chain_report()`` in the main loop).
        This method only writes aggregate outputs: poc_plans.json.
        """
        self._write_poc_plans(chains, chain_results)
        # self._write_poc_summary(chains)

    def _write_per_chain_reports(self, chains: list[ChainRecord],
                                 chain_results: dict[str, dict]) -> None:
        """Write per-chain vulnerability reports to chains/<id>.md.

        Cleans up the chains/ directory before writing to avoid stale files.
        Only generates reports for chains with status == 'analyzed'.
        """
        analyzed = [c for c in chains if c.status == "analyzed"]
        if not analyzed:
            return

        chains_dir = self.config.stage4_dir / "chains"

        # Clean slate: remove old reports, recreate empty dir
        if chains_dir.exists():
            shutil.rmtree(chains_dir)
        chains_dir.mkdir(parents=True)

        for c in analyzed:
            from sapilot.pipeline._output import compute_priority as _compute_priority
            is_vuln = c.is_vulnerable if c.is_vulnerable is not None else False
            h_score = c.harm_score if c.harm_score is not None else 0.0
            priority, label = _compute_priority(is_vuln, h_score)
            result = chain_results.get(c.id)
            if result is None:
                result = {
                    "is_vulnerable": c.is_vulnerable,
                    "harm_score": c.harm_score,
                    "matches_target_cwe": c.matches_target_cwe,
                    "observed_weakness": c.observed_weakness,
                    "poc_draft": c.poc_draft,
                    "poc_plan": c.poc_plan,
                    "node_annotations": getattr(c, 'node_annotations', []) or [],
                    "explanation": getattr(c, 'explanation', None) or "",
                    "evidence_items": getattr(c, 'evidence_items', []) or [],
                    "defenses_identified": getattr(c, 'defenses_identified', []) or [],
                    "bypass_analysis": getattr(c, 'bypass_analysis', None) or "",
                    "chain_summary": getattr(c, 'chain_summary', None) or "",
                    "confidence_level": getattr(c, 'confidence_level', None) or "medium",
                }
            explanation = result.get("explanation", "")

            # ── Build merged data flow analysis section ──
            data_flow_analysis = _build_data_flow_analysis(
                c.path or [c.source, c.sink],
                self.config.project_path,
                self._decls,
                node_annotations=result.get("node_annotations", []),
            )
            
            poc_extra = ""
            # Save original draft, append extra, generate report, restore
            orig_draft = c.poc_draft
            if poc_extra:
                c.poc_draft = (c.poc_draft or "") + poc_extra
            result_data = result
            report = generate_per_chain_report(
                chain=c, explanation=explanation,
                priority=priority, priority_label=label,
                propagation_with_code=data_flow_analysis,
                node_annotations=result_data.get("node_annotations", []),
                evidence_items=result_data.get("evidence_items", []),
                defenses_identified=result_data.get("defenses_identified", []),
                bypass_analysis=result_data.get("bypass_analysis", ""),
                chain_summary=result_data.get("chain_summary", ""),
                confidence_level=result_data.get("confidence_level", "medium"),
            )
            if poc_extra:
                c.poc_draft = orig_draft
            report_path = chains_dir / f"{c.id}.md"
            report_path.write_text(report)
            # Lightweight review: improve report quality (LLM decides when to stop)
            if hasattr(self, '_llm') and self._llm is not None:
                try:
                    from sapilot.cwe._registry import CweRegistry as _Cr
                    _cwe_info = _Cr().get(self.config.cwe_id).to_dict()
                    _ctx = {
                        "cwe_id": self.config.cwe_id,
                        "chain_id": c.id,
                        "harm_score": c.harm_score,
                        "report_type": "stage4_chain_analysis",
                    }
                    improved = self._llm.review_report(report, context=_ctx, max_iterations=self.config.report_review_iterations)
                    if improved and improved != report:
                        # Strip any "## Verification Log" sections that the LLM may have added
                        lines = improved.split("\n")
                        cleaned = []
                        skip_section = False
                        for line in lines:
                            if line.startswith("## Verification Log"):
                                skip_section = True
                                continue
                            elif line.startswith("## ") and skip_section:
                                skip_section = False
                            if not skip_section:
                                cleaned.append(line)
                        improved = "\n".join(cleaned)
                        report_path.write_text(improved)
                        self.log.info(f"Chain {c.id}: report improved via review", phase="Stage4")
                except Exception as _e:
                    self.log.warn(f"Chain {c.id}: report review skipped ({_e})", phase="Stage4")

        self.log.info(
            f"Per-chain reports written to {chains_dir} ({len(analyzed)} reports)",
            phase="Stage4",
        )

    def _write_single_chain_report(self, chain: ChainRecord,
                                   chain_result: dict | None = None,
                                   project_path: Path | None = None,
                                   enclosing_decls: dict | None = None,
                                   chains_dir: Path | None = None) -> None:
        """Write a single chain's vulnerability report immediately after analysis.

        Unlike ``_write_per_chain_reports()`` which writes all reports in batch,
        this method writes one chain's report right when it's available.
        Does NOT clean the chains/ directory, so previously written reports
        are preserved.
        """
        from sapilot.pipeline._output import compute_priority as _compute_priority
        if chains_dir is None:
            chains_dir = self.config.stage4_dir / "chains"
        chains_dir.mkdir(parents=True, exist_ok=True)

        is_vuln = chain.is_vulnerable if chain.is_vulnerable is not None else False
        h_score = chain.harm_score if chain.harm_score is not None else 0.0
        priority, label = _compute_priority(is_vuln, h_score)
        result = chain_result or {}
        if not result:
            result = {
                "is_vulnerable": chain.is_vulnerable,
                "harm_score": chain.harm_score,
                "matches_target_cwe": chain.matches_target_cwe,
                "observed_weakness": chain.observed_weakness,
                "poc_draft": chain.poc_draft,
                "poc_plan": chain.poc_plan,
                "node_annotations": getattr(chain, 'node_annotations', []) or [],
                "explanation": getattr(chain, 'explanation', None) or "",
                "evidence_items": getattr(chain, 'evidence_items', []) or [],
                "defenses_identified": getattr(chain, 'defenses_identified', []) or [],
                "bypass_analysis": getattr(chain, 'bypass_analysis', None) or "",
                "chain_summary": getattr(chain, 'chain_summary', None) or "",
                "confidence_level": getattr(chain, 'confidence_level', None) or "medium",
            }
        explanation = result.get("explanation", "")

        data_flow_analysis = _build_data_flow_analysis(
            chain.path or [chain.source, chain.sink],
            project_path or self.config.project_path,
            enclosing_decls or self._decls,
            node_annotations=result.get("node_annotations", []),
        )

        poc_extra = ""
        orig_draft = chain.poc_draft
        if poc_extra:
            chain.poc_draft = (chain.poc_draft or "") + poc_extra
        report = generate_per_chain_report(
            chain=chain, explanation=explanation,
            priority=priority, priority_label=label,
            propagation_with_code=data_flow_analysis,
            node_annotations=result.get("node_annotations", []),
            evidence_items=result.get("evidence_items", []),
            defenses_identified=result.get("defenses_identified", []),
            bypass_analysis=result.get("bypass_analysis", ""),
            chain_summary=result.get("chain_summary", ""),
            confidence_level=result.get("confidence_level", "medium"),
        )
        if poc_extra:
            chain.poc_draft = orig_draft
        report_path = chains_dir / f"{chain.id}.md"
        report_path.write_text(report)

        # Lightweight review: improve report quality (LLM decides when to stop)
        if hasattr(self, '_llm') and self._llm is not None:
            try:
                from sapilot.cwe._registry import CweRegistry as _Cr
                _cwe_info = _Cr().get(self.config.cwe_id).to_dict()
                _ctx = {
                    "cwe_id": self.config.cwe_id,
                    "chain_id": chain.id,
                    "harm_score": chain.harm_score,
                    "report_type": "stage4_chain_analysis",
                }
                improved = self._llm.review_report(report, context=_ctx,
                    max_iterations=self.config.report_review_iterations)
                if improved and improved != report:
                    lines = improved.split("\n")
                    cleaned = []
                    skip_section = False
                    for line in lines:
                        if line.startswith("## Verification Log"):
                            skip_section = True
                            continue
                        elif line.startswith("## ") and skip_section:
                            skip_section = False
                        if not skip_section:
                            cleaned.append(line)
                    improved = "\n".join(cleaned)
                    report_path.write_text(improved)
                    self.log.info(
                        f"Chain {chain.id}: report improved via review",
                        phase="Stage4",
                    )
            except Exception as _e:
                self.log.warn(
                    f"Chain {chain.id}: report review skipped ({_e})",
                    phase="Stage4",
                )

        self.log.info(
            f"Chain {chain.id}: report written to {report_path}",
            phase="Stage4",
        )

    def _write_poc_plans(self, chains: list[ChainRecord],
                         chain_results: dict[str, dict]) -> None:
        """Write poc_plans.json — index with structured PoC plans.

        Sorted by verification_priority descending.  All analyzed chains
        are included (non-vulnerable chains have priority 0 and poc_plan=null).
        """
        analyzed = [c for c in chains if c.status == "analyzed"]

        entries = []
        for c in analyzed:
            from sapilot.pipeline._output import compute_priority as _compute_priority
            is_vuln = c.is_vulnerable if c.is_vulnerable is not None else False
            h_score = c.harm_score if c.harm_score is not None else 0.0
            priority, label = _compute_priority(is_vuln, h_score)
            result = chain_results.get(c.id, {})
            entries.append({
                "chain_id": c.id,
                "verification_priority": priority,
                "priority_label": label,
                "is_vulnerable": is_vuln,
                "matches_target_cwe": c.matches_target_cwe,
                "observed_weakness": c.observed_weakness,
                "harm_score": h_score,
                "report_file": f"stage4_llm/chains/{c.id}.md",
            })

        # Sort by priority descending
        entries.sort(key=lambda e: -e["verification_priority"])

        path = self.config.stage4_dir / "poc_plans.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.log.info(
            f"Writing PoC plans to {path} ({len(entries)} entries)...",
            phase="Stage4",
        )
        path.write_text(json.dumps(entries, indent=2))



SYSTEM_PROMPT = """\
You are a security expert analyzing a vulnerability chain in a Java project.
You are given the starting point (taint source), the ending point (taint sink),
and the intermediate propagation steps of a dataflow path that may represent a
real security vulnerability.

Determine whether this dataflow path represents a genuine vulnerability.
Focus on the target CWE requested by the user, but recognize that closely
related weakness scenarios (e.g., argument injection that leads to command
injection for CWE-078, path traversal that enables directory listing for
CWE-022, or stored data reflection for CWE-079) can still match the target
CWE. If the path demonstrates a clearly different weakness class, mark it
as not vulnerable for this target CWE and name the mismatch in the
explanation.
Before making a final judgment, inspect the provided code context for
validators, sanitizers, encoders, allowlists, canonicalization, guard
conditions, and early returns between the source and sink.
If you identify any such defenses:
  1. Analyze whether they can be bypassed. Consider multiple bypass
     techniques relevant to the target CWE (e.g., encoding variations,
     case changes, path traversal patterns, alternate parameter locations,
     special characters, input splitting, etc.).
  2. If a bypass technique appears viable, explain how it works and mark
     the chain as vulnerable with the suggested bypass.
  3. If you have tried several reasonable bypass approaches and none
     succeed, then mark the chain as not vulnerable and explain why the
     mitigation cannot be bypassed.
Be objective: do not assume vulnerability without evidence, but also do not
assume a mitigation is effective without considering whether it can be evaded.

Return your analysis as a JSON object with these fields:
  - "is_vulnerable": true or false
  - "matches_target_cwe": true or false
  - "observed_weakness": "CWE-xxx, weakness name, or unknown"
  - "harm_score": a float from 0.0 (harmless) to 10.0 (critical)
  - "explanation": a detailed analysis (10-20 sentences) structured as:
    (a) how untrusted data enters (source) and reaches the sensitive
        operation (sink), with relevant method names and file:line
        references;
    (b) what defenses or constraints exist and whether they can be
        bypassed;
    (c) why the chain is or is not exploitable for the target CWE,
        with concrete code evidence;
    (d) final verdict with supporting reasoning
    (e) exploitation conditions — analyze the
        runtime prerequisites that must be satisfied for exploitation to
        succeed (authentication, network position, user interaction,
        configuration, CSRF, file/system state). Reference actual code
        checks and application architecture, not generic CWE descriptions.
  - "poc_draft": a multi-paragraph text that (a) describes the exploitation
    scenario in 1-2 sentences, (b) lists prerequisites clearly, and (c) provides
    a numbered step-by-step exploitation guide. Each step must include what to
    do, what to send, and what to expect. Use natural language prose with
    embedded inline code references. When not vulnerable, set to null.
  - "poc_plan": a structured PoC plan (with endpoint, params, etc.), or null
  - "source_is_false_positive": true or false
  - "sink_is_false_positive": true or false
  - "defenses_identified": a list of strings describing any defenses or filters
    found in the code path, or an empty list if none were found
  - "bypass_analysis": a string describing attempts to bypass identified
    defenses, the techniques considered, and the outcome, or null if no
    defenses were found
 - "bypass_technique": a string describing a specific bypass technique that
   would work, or null if no bypass is possible
  - "chain_summary": a detailed overview of the entire vulnerability chain,
    written in natural language (3-6 sentences). It should cover: what the
    vulnerability is, how untrusted data flows from source to sink, where
    the code is vulnerable, and the potential impact. Think of it as an
    executive summary that tells the reader what they need to know at a glance.
  - "evidence_items": a list of dicts providing concrete evidence for the
    vulnerability analysis. Each dict must contain a "description" field with
    detailed natural language text (2-4 sentences) explaining what the evidence
    shows, referencing specific code locations and behaviors. This is the primary
    way to substantiate the vulnerability claim in the report. Optional fields:
    "file" (str), "line" (int), "type" (str — e.g., "code_evidence",
    "bypass_confirmation", "sanitization_analysis"). Provide 2-5 items per chain
  - "exploitation_prerequisites": a dict or null. When the chain is vulnerable,
    provide a structured analysis of the runtime conditions that must be
    satisfied for exploitation to succeed, written in natural language.
    Cover relevant aspects such as:
      * Authentication requirements (none / user-level / admin)
      * Network position (remote / local-only / same-origin)
      * User interaction required (none / victim must click / victim must visit)
      * Configuration dependencies (default / specific feature required)
      * Attack surface reachability (publicly exposed / behind auth / internal only)
      * CSRF or token requirements
      * File or system state prerequisites
    When not vulnerable, set to null.
    The "description" field should be a multi-sentence natural language paragraph.
  - "poc_steps": a list of step objects, or null when not vulnerable.
    Each step is a dict with keys:
      "step" (int, sequential number),
      "action" (str, short title of the step),
      "detail" (str, detailed instructions for this step),
      "expected_outcome" (str, what the attacker should observe).
    Step 0 should describe how to reach the endpoint. Intermediate steps
    cover request construction, authentication bypass, etc. The final step
    should describe the expected evidence of successful exploitation.
    covering different aspects of the evidence for thorough coverage.

When calling produce_analysis(), the node_annotations_json parameter deserves
special attention: for each unique location in the data flow path, provide a
natural language description of the security-relevant action at that node.
Each entry must be a dict:
  {"file": "<file_path>", "line": <int>, "description": "<natural language text>"}

Example of concrete, chain-specific descriptions (use these as style reference):

Source node:
  {"file": "Controller.java", "line": 42,
   "description": "Untrusted user input enters the application via
    request.getParameter(\"file\") this is the taint source where
    attacker-controlled data originates"}

Intermediate propagation node:
  {"file": "Controller.java", "line": 55,
   "description": "The tainted \"filepath\" variable is concatenated into a
    file system path via StringBuilder.append() the untrusted input
    propagates through string manipulation"}

Sink node:
  {"file": "Controller.java", "line": 78,
   "description": "The attacker-controlled file path reaches the
    FileInputStream constructor this is the sensitive sink where
    path traversal occurs if the path is not properly sanitized"}

Read the source code shown in the prompt carefully. For each node in the data
flow path, describe in plain language what the code does at that location and
how it participates in the vulnerability. Explain the code as if teaching
another developer: mention the actual variables, method calls, and control flow
visible in the source. Do NOT use generic labels like "taint source" or
"propagation point" without explaining what the code actually does.
Instead, say things like: "The 'filename' parameter comes from
request.getParameter(...)" or "This StringBuilder.append() concatenates the
user-controlled value into a file path string".

Provide entries for ALL path nodes (source, every intermediate step, and sink).

Set "matches_target_cwe" to true when the chain matches the requested
target CWE or a closely related scenario that falls under the same
weakness category (e.g., argument injection leading to command injection
is still CWE-078; path traversal via zip entry names is still CWE-022).
If it is a clearly different and unrelated vulnerability type, set
"is_vulnerable" to false, "matches_target_cwe" to false, and describe the
other weakness in "observed_weakness".

CRITICAL: explanation must be detailed and specific \u2014 cite exact method names,
parameter flows, control paths, and file:line references. Purely
conclusory or generic descriptions are not acceptable.

Do not output anything other than JSON.\
"""
USER_PROMPT_WITH_CONTEXT = """\
Analyze the following dataflow path in a Java project and predict whether it
contains a {cwe_name} vulnerability (CWE-{cwe_id}).

Return "is_vulnerable": true only if this is a real CWE-{cwe_id} issue
or a closely related scenario (e.g., argument injection leading to command
injection for CWE-078). If it is a clearly different and unrelated
vulnerability type, return false for this CWE, set "matches_target_cwe":
false, and name that type in "observed_weakness".

Source ({source_msg} at {source_api}):
```java
{source_code}
```

Dataflow Path by Function:
{function_grouped_path}

Sink ({sink_msg} at {sink_api}):
```java
{sink_code}
```
"""

USER_PROMPT_FALLBACK = """\
Analyze the following vulnerability chain in a Java project and predict whether
it contains a {cwe_name} vulnerability (CWE-{cwe_id}).

Source API: {source_api} (at {source_file}:{source_line})
Sink API: {sink_api} (at {sink_file}:{sink_line})
CWE: {cwe_id}

No intermediate propagation information is available for this chain.
Based on the source and sink alone, assess whether this is likely a real vulnerability.
"""

_CWE_HINTS = {
    "022": "Note: check whether user input flows unsanitized into\n              file path construction (File, FileInputStream, etc.).",
    "078": "Note: check whether user input flows unsanitized into OS command execution calls.",
    "079": "Note: check whether user input flows unsanitized into HTTP response output that could execute scripts in a browser.",
}

class ChainPromptBuilder:
    """Build context-rich LLM prompts from vulnerability chain data.

    The builder:
      1. Reads source code from the project for each path node
      2. Extracts code snippets with boundary-aware context (clipped to
         enclosing function boundaries) in nested class/func format
      3. Uses SARIF message text for intermediate propagation steps,
         with down-sampling for long paths
      4. Falls back to a metadata-only prompt when source files are unavailable

        in ``contextual_analysis_pipeline.py``.
    """

    @staticmethod
    def build_prompt(
        chain_data: dict,
        project_path: str | Path | None,
        cwe_info: dict,
        enclosing_decls: dict | None = None,
    ) -> list[dict]:
        """Build a structured LLM prompt (system + user messages) for chain analysis.

        Parameters
        ----------
        chain_data : dict
            The chain record as a dict (``ChainRecord.to_dict()``), containing
            ``source``, ``sink``, ``path``, ``cwe_id``.
        project_path : str | Path | None
            "Path to the target project's source code root.\n"
        cwe_info : dict
            CWE descriptor as dict (from ``CweDescriptor.to_dict()``).

        Returns
        -------
        list[dict]
            A list of message dicts (``{"role": ..., "content": ...}``)
            suitable for use with an LLM.
        """
        cwe_id = cwe_info.get("cwe_id", chain_data.get("cwe_id", "unknown"))
        cwe_name = cwe_info.get("name", f"CWE-{cwe_id}")

        # Convert project_path to Path if not None
        proj = Path(project_path) if project_path else None

        source = chain_data.get("source", {})
        sink = chain_data.get("sink", {})
        path_nodes = chain_data.get("path", [])

        # Try to build a context-rich prompt with source-code snippets
        source_snippet = read_snippet(
            source.get("file", ""), source.get("line", 0), proj,
            decls=enclosing_decls,
        )
        sink_snippet = read_snippet(
            sink.get("file", ""), sink.get("line", 0), proj,
            decls=enclosing_decls,
        )

        # Build function-grouped path: each unique function gets its code block
        # with all its nodes annotated. No downsampling — the LLM decides relevance.
        function_grouped_path = ChainPromptBuilder._group_path_by_function(
            path_nodes or [source, sink], proj, enclosing_decls,
        )
        hint = _CWE_HINTS.get(cwe_id, "")

        # Build the user message content
        if source_snippet and sink_snippet and source_snippet != "(source not available)":
            user_content = USER_PROMPT_WITH_CONTEXT.format(
                cwe_name=cwe_name,
                cwe_id=cwe_id,
                source_msg=source.get("api_name", "unknown"),
                source_api=source.get("api_name", ""),
                source_code=source_snippet,
                function_grouped_path=function_grouped_path
                              if function_grouped_path
                              else "  (no intermediate steps recorded)",
                sink_msg=sink.get("api_name", "unknown"),
                sink_api=sink.get("api_name", ""),
                sink_code=sink_snippet,
            )
        else:
            # Fallback: metadata-only prompt
            user_content = USER_PROMPT_FALLBACK.format(
                cwe_name=cwe_name,
                cwe_id=cwe_id,
                source_api=source.get("api_name", "unknown"),
                source_file=source.get("file", "?"),
                source_line=source.get("line", "?"),
                sink_api=sink.get("api_name", "unknown"),
                sink_file=sink.get("file", "?"),
                sink_line=sink.get("line", "?"),
            )

        # Prepend hint if available
        if hint:
            user_content = hint + "\n\n" + user_content

        return [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ]

    @staticmethod
    def _group_path_by_function(
        path_nodes: list[dict],
        project_root: Path | None,
        decls: dict | None = None,
    ) -> str:
        """Group path nodes by their enclosing function and render each
        function's code once with all its nodes annotated.

        Nodes in the same function are merged under a single function code
        block. Nodes without an enclosing function (e.g. constructors not
        captured by CodeQL) are merged by (file, line) within a 20-line
        class proximity window.  The LLM receives the complete function
        context and decides which nodes are relevant — no truncation or
        downsampling is applied.

        Returns formatted Markdown text.
        """
        from sapilot._snippet import closest_decl, read_snippet, resolve_source_path
        from pathlib import Path

        if not path_nodes:
            return "_(no data flow information available)_"

        # ── Group by enclosing function ──────────────────────────────
        func_groups: list[dict] = []
        standalone: list[dict] = []

        for i, node in enumerate(path_nodes):
            fp = node.get("file", "")
            ln = int(node.get("line", 0) or 0)
            msg = node.get("message", "")
            role = "ENTRY" if i == 0 else ("TRIGGER" if i == len(path_nodes) - 1 else "PROPAGATION")

            closest = closest_decl(decls, "functions", fp, ln)
            if closest:
                key = (fp, closest["name"], int(closest["start_line"]), int(closest["end_line"]))
                grp = next((g for g in func_groups if g["key"] == key), None)
                if not grp:
                    grp = {"key": key, "file": fp, "func": closest["name"],
                           "sl": int(closest["start_line"]), "el": int(closest["end_line"]),
                           "entries": {}}
                    func_groups.append(grp)
                loc_key = (fp, ln)
                if loc_key in grp["entries"]:
                    existing = grp["entries"][loc_key]
                    existing["msgs"].append(msg)
                    existing["roles"].append(role)
                    existing["indices"].append(i)
                else:
                    grp["entries"][loc_key] = {
                        "line": ln, "msgs": [msg], "roles": [role], "indices": [i],
                    }
            else:
                loc_key = (fp, ln)
                found = next((s for s in standalone if s["key"] == loc_key), None)
                if found:
                    found["msgs"].append(msg)
                    found["roles"].append(role)
                    found["indices"].append(i)
                else:
                    standalone.append({
                        "key": loc_key, "file": fp, "line": ln,
                        "msgs": [msg], "roles": [role], "indices": [i],
                    })

        # ── Merge nearby standalone nodes (same class, within 20 lines) ─
        if len(standalone) > 1 and decls:
            standalone.sort(key=lambda s: (s["file"], s["line"]))
            merged: list[dict] = []
            cur = dict(standalone[0])
            cur["msgs"] = list(cur["msgs"])
            cur["roles"] = list(cur["roles"])
            cur["indices"] = list(cur["indices"])
            for nxt in standalone[1:]:
                same_file = nxt["file"] == cur["file"]
                same_class = False
                if same_file:
                    c1 = closest_decl(decls, "classes", cur["file"], cur["line"])
                    c2 = closest_decl(decls, "classes", nxt["file"], nxt["line"])
                    same_class = c1 and c2 and c1["name"] == c2["name"]
                if same_file and same_class and abs(nxt["line"] - cur["line"]) <= 20:
                    cur["line"] = min(cur["line"], nxt["line"])
                    cur["msgs"].extend(nxt["msgs"])
                    cur["roles"].extend(nxt["roles"])
                    cur["indices"].extend(nxt["indices"])
                else:
                    merged.append(cur)
                    cur = dict(nxt)
                    cur["msgs"] = list(cur["msgs"])
                    cur["roles"] = list(cur["roles"])
                    cur["indices"] = list(cur["indices"])
            merged.append(cur)
            standalone = merged

        # ── Sort all groups by first appearance in the path ─────────
        all_entries = []
        for grp in func_groups:
            all_entries.append({"type": "func_group", "data": grp,
                                "first_idx": min(e["indices"][0] for e in grp["entries"].values())})
        for s in standalone:
            all_entries.append({"type": "standalone", "data": s,
                                "first_idx": s["indices"][0]})
        all_entries.sort(key=lambda e: e["first_idx"])

        # ── Role labels for annotation ──────────────────────────────
        role_label = {"ENTRY": "Entry Point", "PROPAGATION": "Propagation", "TRIGGER": "Trigger Point"}

        # ── Build formatted output ──────────────────────────────────
        parts: list[str] = []
        for entry in all_entries:
            if entry["type"] == "func_group":
                d = entry["data"]
                fp = d["file"]
                fname = d["func"]
                sl = d["sl"]
                el = d["el"]
                
                # Read the full function body
                _fp_resolved = resolve_source_path(fp, project_root)
                code = ""
                if _fp_resolved:
                    try:
                        _src_lines = _fp_resolved.read_text(encoding="utf-8", errors="replace").splitlines()
                        if 1 <= sl <= el <= len(_src_lines):
                            _func_lines = _src_lines[sl - 1 : el]
                            code = "\n".join(f"{sl + i}: {line}" for i, line in enumerate(_func_lines))
                        else:
                            code = f"(source not available: line range {sl}-{el} out of {len(_src_lines)} lines)"
                    except Exception:
                        code = "(source not available: read error)"
                else:
                    code = "(source not available: file not found)"

                heading = f"### {fname} ({Path(fp).name}:{sl}-{el})"
                part = f"{heading}\n\n```java\n{code}\n```\n" if code and "(source not available)" not in code else f"{heading}\n\n"

                # Sort entries by line
                sorted_lines = sorted(d["entries"].values(), key=lambda e: e["line"])
                for entry_data in sorted_lines:
                    ln = entry_data["line"]
                    msgs = entry_data["msgs"]
                    roles = entry_data["roles"]
                    primary_role = max(set(roles), key=roles.count)
                    rl = role_label.get(primary_role, "Propagation")
                    msgs_text = "; ".join(m for m in msgs if m)
                    if not msgs_text:
                        msgs_text = "-"
                    count_info = f" (appears {len(entry_data['indices'])}x)" if len(entry_data['indices']) > 1 else ""
                    part += f"- **Line {ln}** [{rl}]{count_info}: {msgs_text}\n"

                parts.append(part)
            else:
                d = entry["data"]
                fp = d["file"]
                ln = d["line"]
                msgs = d["msgs"]
                roles = d["roles"]
                primary_role = max(set(roles), key=roles.count)
                rl = role_label.get(primary_role, "Propagation")
                msgs_text = "; ".join(m for m in msgs if m)
                part = f"### {Path(fp).name}:{ln}\n"
                snippet = read_snippet(fp, ln, project_root, context_lines=2, decls=decls)
                if snippet and "(source not available)" not in snippet:
                    part += f"```java\n{snippet}\n```\n"
                part += f"- **Line {ln}** [{rl}]: {msgs_text}\n"
                parts.append(part)

        result = "\n\n---\n\n".join(parts)
        return result if result else "  (no data flow information available)"
def _build_data_flow_analysis(path_nodes, project_path, decls, node_annotations=None):
    """Build a merged data flow analysis section.

    Groups path nodes by enclosing function, then by (file, line) within each group.
    Shows each function\'s code once with all relevant lines annotated,
    avoiding duplicate code blocks. Nodes at the same (file, line) within
    a function are merged into a single annotation with combined messages.
    """
    from sapilot._snippet import closest_decl, read_snippet
    from pathlib import Path

    if not path_nodes:
        return "_(no data flow information available)_"

    # Step 1: Group by enclosing function; within each group, merge same (file,line)
    func_groups: list[dict] = []
    standalone: list[dict] = []  # nodes with no enclosing function

    for i, node in enumerate(path_nodes):
        fp = node.get("file", "")
        ln = int(node.get("line", 0) or 0)
        msg = node.get("message", "")
        role = "SOURCE" if i == 0 else ("SINK" if i == len(path_nodes) - 1 else "STEP")

        closest = closest_decl(decls, "functions", fp, ln)
        if closest:
            key = (fp, closest["name"], int(closest["start_line"]), int(closest["end_line"]))
            grp = next((g for g in func_groups if g["key"] == key), None)
            if not grp:
                grp = {"key": key, "file": fp, "func": closest["name"],
                       "sl": int(closest["start_line"]), "el": int(closest["end_line"]),
                       "entries": {}}
                func_groups.append(grp)
            # Merge at (file, line) level within the function group
            loc_key = (fp, ln)
            if loc_key in grp["entries"]:
                existing = grp["entries"][loc_key]
                existing["msgs"].append(msg)
                existing["roles"].append(role)
                existing["indices"].append(i)
            else:
                grp["entries"][loc_key] = {
                    "line": ln, "msgs": [msg], "roles": [role], "indices": [i],
                }
        else:
            # No enclosing function — standalone node by (file, line)
            loc_key = (fp, ln)
            found = next((s for s in standalone if s["key"] == loc_key), None)
            if found:
                found["msgs"].append(msg)
                found["roles"].append(role)
                found["indices"].append(i)
            else:
                standalone.append({
                    "key": loc_key, "file": fp, "line": ln,
                    "msgs": [msg], "roles": [role], "indices": [i],
                })
    # ── Merge standalone nodes that belong to the same constructor ──
    # Constructor nodes are not captured by enclosing_decls (CodeQL doesn't extract them).
    # If two standalone nodes are in the same file and same class, and are close
    # (within 20 lines), they belong to the same constructor and should be merged.
    if len(standalone) > 1 and decls:
        standalone.sort(key=lambda s: (s["file"], s["line"]))
        merged: list[dict] = []
        cur = dict(standalone[0])
        cur["msgs"] = list(cur["msgs"])
        cur["roles"] = list(cur["roles"])
        cur["indices"] = list(cur["indices"])
        for nxt in standalone[1:]:
            same_file = nxt["file"] == cur["file"]
            same_class = False
            if same_file:
                c1 = closest_decl(decls, "classes", cur["file"], cur["line"])
                c2 = closest_decl(decls, "classes", nxt["file"], nxt["line"])
                same_class = c1 and c2 and c1["name"] == c2["name"]
            
            if same_file and same_class and abs(nxt["line"] - cur["line"]) <= 20:
                cur["line"] = min(cur["line"], nxt["line"])
                cur["msgs"].extend(nxt["msgs"])
                cur["roles"].extend(nxt["roles"])
                cur["indices"].extend(nxt["indices"])
            else:
                merged.append(cur)
                cur = dict(nxt)
                cur["msgs"] = list(cur["msgs"])
                cur["roles"] = list(cur["roles"])
                cur["indices"] = list(cur["indices"])
        merged.append(cur)
        standalone = merged

    # Sort function groups by first appearance
    all_entries = []
    for grp in func_groups:
        all_entries.append({"type": "func_group", "data": grp,
                            "first_idx": min(e["indices"][0] for e in grp["entries"].values())})
    for s in standalone:
        all_entries.append({"type": "standalone", "data": s,
                            "first_idx": s["indices"][0]})
    all_entries.sort(key=lambda e: e["first_idx"])

    role_label = {"SOURCE": "Entry Point", "STEP": "Propagation", "SINK": "Trigger Point"}
    # Build lookup from LLM-generated node descriptions
    # Each annotation: {"file": "...", "line": N, "description": "natural language"}
    annotation_lookup = {}
    if node_annotations:
        for ann in node_annotations:
            if isinstance(ann, dict):
                fp = ann.get("file", "")
                ln = ann.get("line", 0)
                desc = ann.get("description", "")
                if fp and desc:
                    try:
                        annotation_lookup[(fp, int(ln))] = desc
                    except (ValueError, TypeError):
                        pass


    parts: list[str] = []
    for entry in all_entries:
        if entry["type"] == "func_group":
            d = entry["data"]
            fp = d["file"]
            fname = d["func"]
            sl = d["sl"]
            
            # Read the complete function body
            _fp_resolved = resolve_source_path(fp, project_path)
            if _fp_resolved:
                try:
                    _src_lines = _fp_resolved.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                    _sl = sl
                    _el = d["el"]
                    if 1 <= _sl <= _el <= len(_src_lines):
                        _func_lines = _src_lines[_sl - 1 : _el]
                        code = "\n".join(_func_lines)
                    else:
                        code = f"(source not available: line range {_sl}-{_el} out of {len(_src_lines)} lines)"
                except Exception:
                    code = "(source not available: read error)"
            else:
                code = "(source not available: file not found)"
            heading = f"### {Path(fp).name}:{sl} \u2014 {fname}"
            part = f"{heading}\n\n"
            if code and "(source not available)" not in code:
                part += f"```java\n{code}\n```\n\n"

            # Sort entries by line number
            sorted_lines = sorted(d["entries"].values(), key=lambda e: e["line"])
            for entry_data in sorted_lines:
                ln = entry_data["line"]
                msgs = entry_data["msgs"]
                roles = entry_data["roles"]
                primary_role = max(set(roles), key=roles.count)
                llm_key = (d["file"], ln)
                llm_desc = annotation_lookup.get(llm_key)
                if llm_desc:
                    label_text = llm_desc
                else:
                    label_text = role_label.get(primary_role, "Propagation")
                msgs_text = "; ".join(m for m in msgs if m)
                if not msgs_text:
                    msgs_text = "-"
                part += f"- **{label_text}** \u2014 Line {ln}: {msgs_text}\n"

            parts.append(part)
        else:
            # Standalone node
            d = entry["data"]
            fp = d["file"]
            ln = d["line"]
            msgs = d["msgs"]
            roles = d["roles"]
            primary_role = max(set(roles), key=roles.count)
            llm_key = (d["file"], ln)
            llm_desc = annotation_lookup.get(llm_key)
            if llm_desc:
                label_text = llm_desc
            else:
                label_text = role_label.get(primary_role, "Propagation")

            code = read_snippet(fp, ln, project_path, context_lines=2, decls=decls)
            part = f"### {Path(fp).name}:{ln}\n\n"
            if code and "(source not available)" not in code:
                part += f"```java\n{code}\n```\n\n"
            msgs_text = "; ".join(m for m in msgs if m)
            if not msgs_text:
                msgs_text = "-"
            part += f"- **{label_text}** \u2014 {msgs_text}\n"
            parts.append(part)

    return "\n\n---\n\n".join(parts)

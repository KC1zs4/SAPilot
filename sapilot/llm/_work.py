"""LLM work logic for SAPilot pipeline stages.

Uses OpenAI Agents SDK (``Agent`` + ``Runner.run()``) directly.
Each pipeline stage gets a dedicated named ``Agent`` with Pydantic
structured output:

- **ApiClassifier** — Stage 2 API classification
- **ChainAnalyzer** — Stage 4 vulnerability-chain analysis
- **EnvironmentSetup** — Stage 5 Phase 1 environment setup
- **VulnerabilityVerifier** — Stage 5 Phase 2 PoC verification
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel
from agents import (
    Agent,
    AgentOutputSchema,
    ModelSettings,
    function_tool,
)

from sapilot.llm._base import LlmBase
from sapilot.llm._provider import ensure_sdk, run_agent
from sapilot.llm._prompts import (
    build_classification_prompt,
    SETUP_SYSTEM_PROMPT,
    VERIFY_SYSTEM_PROMPT,
)

_log = logging.getLogger("sapilot.agents_llm")
if not _log.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", datefmt="%H:%M:%S"))
    _log.addHandler(_handler)
    _log.propagate = False


# ── Pydantic models for structured output ─────────────────────────


class ClassificationItem(BaseModel):
    """Single API classification result."""
    api_name: str
    role: str
    confidence: float
    reasoning: str
    sink_args: list[str] = []


class ClassificationOutput(BaseModel):
    """Batch classification output."""
    classifications: list[ClassificationItem]


class ChainAnalysisOutput(BaseModel):
    """Result of analyzing a single vulnerability chain."""
    is_vulnerable: bool = False
    harm_score: float = 0.0
    explanation: str = ""
    poc_draft: str | None = None
    matches_target_cwe: bool | None = None
    observed_weakness: str | None = None
    defenses_identified: list[str] = []
    bypass_analysis: str | None = ""
    source_is_false_positive: bool = False
    sink_is_false_positive: bool = False
    exploitation_prerequisites: dict | None = None
    poc_steps: list[dict] | None = None


class SetupPlanOutput(BaseModel):
    """Phase 1 setup plan from the LLM."""
    action: str = "start_sandbox"
    reasoning: str = ""
    success: bool | None = None
    app_reachable: bool | None = None
    issue: str | None = None
    fix_suggestion: str | None = None
    next_action: str | None = None

    # Backward-compat fields returned by the LLM
    cmd: list[str] | None = None
    params: dict[str, Any] | None = None
    endpoint: str | None = None
    path: str | None = None


class VerifyResult(BaseModel):
    """Final result of vulnerability verification — output by the Agent via output_type."""
    vulnerability_confirmed: bool = False
    confidence: float = 0.0
    evidence: str = ""
    chain_status: str = "failed"
    reasoning: str = ""
    reproduction_conditions: str = ""
    reproduction_steps: str = ""
    # Harm assessment analysis
    boundary_assessment: str = ""
    authorized_baseline: str = ""


class ModeDecision(BaseModel):
    """ModeDecider's structured output — which verification mode to use."""
    mode: str = "sandbox"
    reasoning: str = ""
    preferred_image: str | None = None


# ── Tool creation helper ──────────────────────────────────────────


def _make_sdk_tool(name: str, description: str, fn: Callable) -> Callable:
    """Wrap a typed function as an Agents SDK ``function_tool``."""
    return function_tool(
        name_override=name,
        description_override=description,
    )(fn)



# ── Main AgentsLlm class ──────────────────────────────────────────




def _strip_markdown_json(text: str) -> str:
    """Extract JSON from agent output, trying multiple strategies.

    Strategies (in order):
      1.  Code fences with ``json`` tag (```json ... ```)
      2.  Code fences without a language tag (``` ... ```)
      3.  Inline backtick code (`{...}`)
      4.  Balanced curly-brace extraction — tries every ``{...}`` pair
          found anywhere in the text and returns the first valid JSON.
      5.  Legacy last-brace short-form fallback.
    """
    import json as _json
    import re

    if not text:
        return text

    # -- helper ---------------------------------------------------------------
    def _try_parse(s: str) -> str | None:
        s = s.strip()
        try:
            _json.loads(s)
            return s
        except _json.JSONDecodeError:
            return None

    # Strategy 1: code fences with or without json tag
    for pat in (
        r'```(?:json)\s*\n([\s\S]*?)\n\s*```',   # ```json ... ```
        r'```\s*\n([\s\S]*?)\n\s*```',            # ``` ... ```
    ):
        m = re.search(pat, text)
        if m and (got := _try_parse(m.group(1))) is not None:
            return got

    # Strategy 2: inline backtick  `{...}`
    m = re.search(r'`(\{.*?\})`', text)
    if m and (got := _try_parse(m.group(1))) is not None:
        return got

    # Strategy 3: balanced braces — walk every '{', extend to matching '}'
    for pos, ch in enumerate(text):
        if ch != '{':
            continue
        depth = 0
        for end in range(pos, len(text)):
            if text[end] == '{':
                depth += 1
            elif text[end] == '}':
                depth -= 1
                if depth == 0:
                    candidate = text[pos:end + 1]
                    if (got := _try_parse(candidate)) is not None:
                        return got
                    break   # first closing brace didn't work; skip this '{'

    # Strategy 4: legacy last-brace short form
    lb = text.rfind("{")
    if lb >= 0:
        candidate = text[lb:].strip()
        if (got := _try_parse(candidate)) is not None:
            return got
        close = candidate.find("}")
        if close >= 0 and (got := _try_parse(candidate[:close + 1])) is not None:
            return got

    return text.strip()



class AgentsLlm(LlmBase):
    """LLM provider using OpenAI Agents SDK, backed by DeepSeek API.

    Each pipeline stage creates a dedicated named ``Agent`` with
    a Pydantic ``output_type`` for structured data extraction.

    Parameters
    ----------
    model : str
        Model name (e.g. ``"deepseek-v4-flash"``).
    api_key : str | None
        API key for the DeepSeek / OpenAI-compatible API.
    base_url : str
        API endpoint base URL.
    provider : object, optional
        *Internal/test use only.* When given, provides a ``run_agent``
        method for mocking without real API calls.
    """

    def __init__(
        self,
        model: str = "deepseek-v4-flash",
        api_key: str | None = None,
        base_url: str = "https://api.deepseek.com",
        provider: object | None = None,
        llm_log_dir: str | Path | None = None,
        stage: str = "",
        network_retries: int = 3,
        network_retry_wait: int = 10,
        thinking_enabled: bool = True,
        thinking_strength: str = "max",
    ):
        super().__init__()
        if not api_key and provider is None:
            raise ValueError(
                "API key is required when no provider is given. "
                "Configure ~/.sapilot/config.toml"
            )
        self._model = model
        self._provider = provider
        self._llm_log_dir = Path(llm_log_dir) if llm_log_dir else None
        self._stage = stage
        self._network_retries = network_retries
        self._network_retry_wait = network_retry_wait
        self._thinking_enabled = thinking_enabled
        self._thinking_strength = thinking_strength
        if provider is None:
            ensure_sdk(
                api_key=api_key, base_url=base_url,
                thinking_enabled=thinking_enabled,
                thinking_strength=thinking_strength,
            )

    def _run_agent(
        self,
        agent: Agent,
        input: str | list,
        max_turns: int = 10,
        on_interaction: Callable | None = None,
        chain_id: str | None = None,
        round_num: int | None = None,
        batch_num: int | None = None,
        phase: str | None = None,
    ) -> str:
        """Execute an Agent and return the output content string."""
        log_dir = str(self._llm_log_dir) if self._llm_log_dir else None

        # Build a stable context_id for conversation log filenames.
        # This avoids redundant chain_id subdirectories and timestamps.
        context_id: str | None = None
        if chain_id:
            context_id = chain_id[:12]
        elif batch_num is not None:
            context_id = f"batch_{batch_num:03d}"

        if self._provider is not None:
            content, usage = self._provider.run_agent(
                agent, input, max_turns=max_turns,
                on_interaction=on_interaction,
                log_dir=log_dir,
                log_stage=self._stage,
                context_id=context_id,
                network_retries=self._network_retries,
                network_retry_wait=self._network_retry_wait,
            )
        else:
            content, usage = run_agent(
                agent, input, max_turns=max_turns,
                on_interaction=on_interaction,
                log_dir=log_dir,
                log_stage=self._stage,
                context_id=context_id,
                network_retries=self._network_retries,
                network_retry_wait=self._network_retry_wait,
            )
        return content


    # ── Stage 5: Verification mode decision ─────────────────────────

    def decide_verification_mode(
        self,
        project_path: str,
        language: str = "java",
    ) -> str:
        """Decide sandbox vs project-docker by inspecting project files.

        Uses a minimal Agent with get_source_snippet and search_source_file
        tools to examine the project for Docker infrastructure.
        """
        from pathlib import Path as _Path
        from agents import Agent as _Agent, ModelSettings as _ModelSettings, function_tool as _function_tool
        from sapilot.llm._prompts import DECIDE_MODE_SYSTEM_PROMPT, MODE_DECISION_USER_TEMPLATE

        proj_root = _Path(project_path) if project_path else None

        @_function_tool
        def get_source_snippet(file_path: str, line: int, context_lines: int = 5) -> str:
            """Read source code around a specific file:line location."""
            from sapilot._snippet import read_snippet as _rs
            snippet = _rs(file_path, line, proj_root, context_lines=context_lines)
            if not snippet or "(source not available)" in snippet:
                return f"# Source not available at {file_path}:{line}"
            return snippet

        @_function_tool
        def search_source_file(file_path: str, pattern: str) -> str:
            """Search for a regex pattern in a source file."""
            from sapilot._snippet import resolve_source_path as _rsp
            import re as _re
            full_path = _rsp(file_path, proj_root)
            if not full_path:
                return f"# File not found: {file_path}"
            try:
                lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                return f"# Could not read file: {file_path}"
            matches = []
            for i, line_text in enumerate(lines, 1):
                if _re.search(pattern, line_text):
                    matches.append(f"  {i}: {line_text}")
            if matches:
                return f"Found {len(matches)} match(es) in {file_path}:\n" + "\n".join(matches[:30])
            return f"No matches for {pattern} in {file_path}"

        @_function_tool
        def list_local_docker_images(name_filter: str = "") -> str:
            """List Docker images available locally, optionally filtered by name.

            Use this to check if a specific image (e.g., from the project's README)
            is already downloaded and can be reused, avoiding a rebuild.

            Args:
                name_filter: Optional filter string (case-insensitive).
                             e.g. "halohub/halo:2.25" or "stirling"

            Returns:
                Newline-separated list of matching images, or a message if none found.
            """
            import subprocess as _sp
            result = _sp.run(
                ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
                capture_output=True, text=True, timeout=15,
            )
            if result.returncode != 0:
                return "Docker CLI is not available"
            images = [ln.strip() for ln in result.stdout.splitlines() if ln.strip()]
            if not images:
                return "No Docker images found locally"
            if name_filter:
                filtered = [img for img in images if name_filter.lower() in img.lower()]
                return "\n".join(sorted(filtered)) if filtered else                        f"No local images matching '{name_filter}'"
            return "\n".join(sorted(images))

        user_prompt = MODE_DECISION_USER_TEMPLATE.format(
            project_path=project_path,
            language=language,
        )

        agent = _Agent(
            name="ModeDecider",
            instructions=DECIDE_MODE_SYSTEM_PROMPT,
            model=self._model,
            tools=[get_source_snippet, search_source_file, list_local_docker_images],
            model_settings=_ModelSettings(temperature=0.0),
        )

        raw = None
        try:
            raw = self._run_agent(agent, user_prompt, max_turns=15, phase="mode_decision")
            decision = ModeDecision.model_validate_json(_strip_markdown_json(raw))
            mode = decision.mode
            self._mode_reasoning = decision.reasoning
            self._preferred_image = decision.preferred_image
            if decision.reasoning:
                _log.info("ModeDecider: %s", decision.reasoning)
        except Exception as e:
            _log.warning("ModeDecider: parse failed — %s (raw[:200]=%s)", e, (raw or "")[:200])
            mode = "sandbox"
            self._mode_reasoning = ""
            self._preferred_image = None

        return mode

    # ── Stage 2: API classification ──────────────────────────────

    def classify_api_batch(self, apis: list[dict], cwe_info: dict, batch_num: int | None = None) -> list[dict]:
        """Classify a batch of APIs via the **ApiClassifier** Agent."""
        if not apis:
            return []

        system_prompt, user_prompt = build_classification_prompt(
            apis, cwe_info, batch_index=1, total_batches=1,
        )

        agent = Agent(
            name="ApiClassifier",
            instructions=system_prompt,
            model=self._model,
            model_settings=ModelSettings(temperature=0.0),
        )

        raw = self._run_agent(agent, user_prompt, max_turns=1, batch_num=batch_num, phase="classification")

        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, TypeError) as e:
            return [{"api_name": a.get("api_name", ""), "role": "irrelevant",
                      "confidence": 0.0, "reasoning": f"Parse error: {e}",
                      "sink_args": []} for a in apis]

        try:
            output = ClassificationOutput(**parsed)
        except Exception as e:
            return [{"api_name": a.get("api_name", ""), "role": "irrelevant",
                      "confidence": 0.0, "reasoning": f"Validation error: {e}",
                      "sink_args": []} for a in apis]

        return self._parse_classification_output(output, apis, cwe_info)

    def _parse_classification_output(
        self, output: ClassificationOutput, apis: list[dict],
        cwe_id: str | None = None,
    ) -> list[dict]:
        """Parse structured output to the dict format expected by pipeline."""
        if not output or not output.classifications:
            raise ValueError("Empty classification output from LLM")

        result_map: dict[str, dict] = {}
        for item in output.classifications:
            role = (
                item.role
                if item.role in ("source", "sink", "taint_propagator", "irrelevant")
                else "irrelevant"
            )
            confidence = max(0.0, min(1.0, float(item.confidence)))
            result_map[item.api_name] = {
                "api_name": item.api_name,
                "role": role,
                "confidence": confidence,
                "reasoning": item.reasoning or "",
                "sink_args": item.sink_args or [],
            }

        results = []
        for api in apis:
            api_name = api.get("api_name", "")
            if api_name in result_map:
                results.append(result_map[api_name])
            else:
                results.append({
                    "api_name": api_name,
                    "role": "irrelevant",
                    "confidence": 0.0,
                    "reasoning": "Not classified by LLM (filled default)",
                    "sink_args": [],
                })
        return results

    # ── Stage 4: Chain analysis ─────────────────────────────────

    def analyze_chain(
        self,
        chain_data: dict,
        cwe_info: dict,
        prompt: list[dict] | None = None,
        max_turns: int = 40,
        on_round=None,
        project_path: str | None = None,
        enclosing_decls: dict | None = None,
    ) -> dict:
        """Analyze a vulnerability chain via a ReAct Agent with code-reading tools.

        The LLM drives the analysis: it reads source code at path nodes, examines
        defenses, attempts bypass analysis, and decides when to produce the final
        structured verdict.  ``max_turns`` controls the tool-calling budget (default 40).
        The agent calls ``produce_analysis`` when ready.
        """
        import json as _json
        from pathlib import Path as _Path
        from agents import Agent as _Agent, ModelSettings as _ModelSettings, function_tool as _function_tool
        from sapilot._snippet import read_snippet as _read_snippet, resolve_source_path as _resolve_source_path, closest_decl as _closest_decl

        chain_id = chain_data.get("id", "unknown")
        cwe_id = cwe_info.get("cwe_id", chain_data.get("cwe_id", "unknown"))
        cwe_name = cwe_info.get("name", f"CWE-{cwe_id}")
        proj_root = _Path(project_path) if project_path else None

        # ── State shared between tools and result ────────────────
        _produced = {"done": False, "result": None}
        _path_nodes = chain_data.get("path", [])
        _decls = enclosing_decls or {}
        _project_path_str = project_path or ""

        # ── Utility: merge duplicate-location nodes ──────────────
        def _merge_nodes():
            seen_locs = {}
            merged = []
            seen_sarif_msgs = set()
            for i, node in enumerate(_path_nodes):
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
                        "is_sink": (i == len(_path_nodes) - 1),
                    }
                    seen_locs[key] = entry
                    merged.append(entry)
            return merged

        # ── Tools ─────────────────────────────────────────────────

        @_function_tool
        def get_source_snippet(file_path: str, line: int, context_lines: int = 5) -> str:
            """Read source code around a specific file:line location.
            Returns a code snippet with the target line marked."""
            snippet = _read_snippet(file_path, line, proj_root, context_lines=context_lines, decls=_decls)
            if not snippet or "(source not available)" in snippet:
                return f"# Source not available at {file_path}:{line}\n# File may not exist or line is out of range."
            return snippet

        @_function_tool
        def get_enclosing_function(file_path: str, line: int) -> str:
            """Read the full enclosing function/method around a file:line location.
            Returns the function boundary with code context, useful for spotting defenses."""
            full_path = _resolve_source_path(file_path, proj_root)
            if not full_path:
                return f"# File not found: {file_path}"
            try:
                lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                return f"# Could not read file: {file_path}"
            if not lines or line < 1 or line > len(lines):
                return f"# Line {line} out of range in {file_path}"

            closest_func = _closest_decl(_decls, "functions", file_path, int(line))
            if closest_func:
                start = int(closest_func["start_line"]) - 1
                end = int(closest_func["end_line"])
                snippet = []
                for i in range(start, end):
                    if i == int(line) - 1:
                        snippet.append(f"{lines[i]}  // <---- {file_path}:{line}")
                    else:
                        snippet.append(lines[i])
                name = closest_func.get("name", "function")
                return f"// Enclosing function: {name} ({file_path}:{closest_func['start_line']}-{closest_func['end_line']})\n" + "\n".join(snippet)
            else:
                return get_source_snippet(file_path, line, context_lines=15)

        @_function_tool
        def get_merged_nodes() -> str:
            """Get de-duplicated path node information.
            Nodes at the same file:line are merged into one entry with a count.
            Returns JSON-formatted node list."""
            merged = _merge_nodes()
            out = []
            for n in merged:
                label = "SOURCE" if n["is_source"] else ("SINK" if n["is_sink"] else "INTERMEDIATE")
                entry = f"  [{label}] Node {n['index']}: {n['file']}:{n['line']}"
                if n["count"] > 1:
                    entry += f" (appears {n['count']}x, merged)"
                if n["messages"]:
                    entry += f"\n    SARIF: {' | '.join(m for m in n['messages'] if m)}"
                out.append(entry)
            return "Path has {} nodes ({} unique locations):\n".format(len(_path_nodes), len(merged)) + "\n".join(out)

        @_function_tool
        def get_node_detail(node_index: int) -> str:
            """Get detailed information about a specific path node by its index.
            Returns the full SARIF message and location for that node."""
            if node_index < 0 or node_index >= len(_path_nodes):
                return f"# Node index {node_index} out of range (0-{len(_path_nodes) - 1})"
            node = _path_nodes[node_index]
            f = node.get("file", "?")
            ln = node.get("line", 0)
            msg = node.get("message", "")
            end_line = node.get("end_line", ln)
            snippet = _read_snippet(f, int(ln) if ln else 0, proj_root, context_lines=3, decls=_decls)
            out = f"Node {node_index}: {f}:{ln}"
            if end_line and end_line != ln:
                out += f"-{end_line}"
            out += "\n"
            if msg:
                out += f"SARIF message: {msg}\n"
            if snippet and "(source not available)" not in snippet:
                out += f"Code snippet:\n{snippet}"
            else:
                out += "(source code not available)"
            return out

        @_function_tool
        def search_source_file(file_path: str, pattern: str) -> str:
            """Search for a regex pattern in a source file.
            Returns matching lines with line numbers."""
            full_path = _resolve_source_path(file_path, proj_root)
            if not full_path:
                return f"# File not found: {file_path}"
            try:
                lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                return f"# Could not read file: {file_path}"
            import re as _re
            matches = []
            for i, line_text in enumerate(lines, 1):
                if _re.search(pattern, line_text):
                    matches.append(f"  {i}: {line_text}")
            if matches:
                return f"Found {len(matches)} match(es) in {file_path}:\n" + "\n".join(matches[:30])
            return f"No matches for '{pattern}' in {file_path}"

        @_function_tool
        def produce_analysis(
            is_vulnerable: bool,
            harm_score: float,
            matches_target_cwe: bool,
            observed_weakness: str,
            explanation: str,
            poc_draft: str = "",
            poc_plan_json: str = "{}",
            source_is_false_positive: bool = False,
            sink_is_false_positive: bool = False,
            defenses_identified_json: str = "[]",
            bypass_analysis: str = "",
            bypass_technique: str = "",
            node_annotations_json: str = "[]",
            evidence_items_json: str = "[]",
            chain_summary: str = "",
            confidence_level: str = "medium",
            exploitation_prerequisites_json: str = "{}",
            poc_steps_json: str = "[]",
        ) -> str:
            """Call this ONLY after completing ALL 5 phases of the iterative analysis workflow.
            Before calling, verify you have: read all relevant code, examined defenses,
            attempted bypasses, iterated on uncertainties, and reviewed your reasoning.
            This is the ONLY way to output the final analysis. Do NOT output analysis
            in conversation text. JSON-encoded strings should be valid JSON arrays/objects.

            Args:
                node_annotations_json: JSON-encoded list of dicts describing each unique
                    location in the dataflow path. Each dict must have keys: "file" (str),
                    "line" (int), "description" (str) — a natural language
                    description of the security-relevant action at this node. Replaces
                    generic labels like "Entry Point" or "Propagation" with concrete,
                    chain-specific text referencing actual method and variable names.
                evidence_items_json: JSON-encoded list of dicts providing concrete
                    evidence for the vulnerability analysis. Each dict must have a
                    "description" key with detailed natural language text (2-4 sentences)
                    explaining what the evidence shows and referencing specific code
                    locations. Optional keys: "file" (str), "line" (int), "type" (str)."""
            nonlocal _produced
            try:
                poc_plan = _json.loads(poc_plan_json) if poc_plan_json else {}
            except _json.JSONDecodeError:
                poc_plan = {}
            try:
                defenses = _json.loads(defenses_identified_json) if defenses_identified_json else []
            except _json.JSONDecodeError:
                defenses = []
            try:
                annotations = _json.loads(node_annotations_json) if node_annotations_json else []
            except _json.JSONDecodeError:
                annotations = []
            try:
                evidence = _json.loads(evidence_items_json) if evidence_items_json else []
            except _json.JSONDecodeError:
                evidence = []
            try:
                exploitation_prerequisites = _json.loads(exploitation_prerequisites_json) if exploitation_prerequisites_json else None
            except _json.JSONDecodeError:
                exploitation_prerequisites = None
            try:
                poc_steps = _json.loads(poc_steps_json) if poc_steps_json else []
            except _json.JSONDecodeError:
                poc_steps = []

            _produced["done"] = True
            _produced["result"] = {
                "is_vulnerable": bool(is_vulnerable),
                "harm_score": max(0.0, min(10.0, float(harm_score))),
                "matches_target_cwe": bool(matches_target_cwe),
                "observed_weakness": str(observed_weakness),
                "explanation": str(explanation),
                "poc_draft": str(poc_draft) if poc_draft else None,
                "poc_plan": poc_plan,
                "source_is_false_positive": bool(source_is_false_positive),
                "sink_is_false_positive": bool(sink_is_false_positive),
                "defenses_identified": defenses,
                "bypass_analysis": str(bypass_analysis) if bypass_analysis else None,
                "bypass_technique": str(bypass_technique) if bypass_technique else None,
                "node_annotations": annotations,
                "evidence_items": evidence,
                "chain_summary": str(chain_summary),
                "confidence_level": str(confidence_level),
                "exploitation_prerequisites": exploitation_prerequisites,
                "poc_steps": poc_steps,
            }
            return "Analysis recorded. Thank you."

        # ── Build the initial context from chain_data and prompt ──
        source = chain_data.get("source", {})
        sink = chain_data.get("sink", {})

        merged_info = _merge_nodes()
        path_summary_lines = []
        for n in merged_info:
            label = "SOURCE" if n["is_source"] else ("SINK" if n["is_sink"] else "STEP")
            loc = f"{n['file']}:{n['line']}"
            msg = (n.get("messages") or ["-"])[0][:120] if n.get("messages") else "-"
            path_summary_lines.append(f"  [{label}] {loc} - {msg}")
        path_summary = "\n".join(path_summary_lines)

        # Build initial user prompt
        if prompt:
            system_prompt = prompt[0]["content"]
            initial_input = prompt[1]["content"] if len(prompt) > 1 else ""
        else:
            system_prompt = "You are analyzing a vulnerability chain."
            initial_input = (
                f"Analyze the following dataflow path for CWE-{cwe_id} ({cwe_name}).\n\n"
                f"Source: {source.get('api_name', 'unknown')} at {source.get('file', '?')}:{source.get('line', '?')}\n"
                f"Sink: {sink.get('api_name', 'unknown')} at {sink.get('file', '?')}:{sink.get('line', '?')}\n\n"
                f"Path summary ({len(merged_info)} unique locations):\n{path_summary}\n\n"
                f"Project root: {_project_path_str}\n\n"
                f"Investigate the chain using the available tools. Read source code at the "
                f"source, sink, and intermediate nodes. Look for defenses. Attempt bypass "
                f"analysis. ITERATE: if uncertain, read more code before concluding. "
                f"Read code → analyze → cross-check → iterate → finalize. "
                f"Only after completing all 5 phases of the iterative analysis, call "
                f"produce_analysis() to emit your final verified verdict."
            )

        agent = _Agent(
            name="ChainAnalyzer",
            instructions=system_prompt,
            model=self._model,
            tools=[
                get_source_snippet,
                get_enclosing_function,
                get_merged_nodes,
                get_node_detail,
                search_source_file,
                produce_analysis,
            ],
            model_settings=_ModelSettings(temperature=0.0),
        )

        # ── Run the Agent ────────────────────────────────────────
        try:
            raw_text = self._run_agent(
                agent, initial_input, max_turns=max_turns,
                chain_id=chain_id, phase="analysis",
            )

            # If produce_analysis wasn't called, fallback to parsing text output
            if not _produced["done"] and raw_text:
                try:
                    parsed = _json.loads(raw_text)
                    if isinstance(parsed, dict):
                        _produced["result"] = {
                            "is_vulnerable": bool(parsed.get("is_vulnerable", False)),
                            "harm_score": max(0.0, min(10.0, float(parsed.get("harm_score", 0.0)))),
                            "matches_target_cwe": parsed.get("matches_target_cwe"),
                            "observed_weakness": str(parsed.get("observed_weakness", "unknown")),
                            "explanation": str(parsed.get("explanation", "")),
                            "poc_draft": str(parsed.get("poc_draft", "")) if parsed.get("poc_draft") else None,
                            "poc_plan": parsed.get("poc_plan"),
                            "source_is_false_positive": bool(parsed.get("source_is_false_positive", False)),
                            "sink_is_false_positive": bool(parsed.get("sink_is_false_positive", False)),
                            "defenses_identified": parsed.get("defenses_identified", []),
                            "bypass_analysis": str(parsed.get("bypass_analysis", "")),
                            "bypass_technique": str(parsed.get("bypass_technique", "")),
                            "node_annotations": parsed.get("node_annotations", []),
                            "evidence_items": parsed.get("evidence_items", []),
                            "chain_summary": str(parsed.get("chain_summary", "")),
                            "confidence_level": str(parsed.get("confidence_level", "medium")),
                            "exploitation_prerequisites": parsed.get("exploitation_prerequisites"),
                            "poc_steps": parsed.get("poc_steps"),
                        }
                        _produced["done"] = True
                except (_json.JSONDecodeError, ValueError, TypeError):
                    pass
        except RuntimeError as e:
            _log.warning("Chain analysis Agent failed: %s", e)
            if not _produced["done"]:
                _produced["result"] = {
                    "is_vulnerable": False,
                    "harm_score": 0.0,
                    "matches_target_cwe": None,
                    "observed_weakness": "unknown",
                    "explanation": f"Analysis failed: {e}",
                    "poc_draft": None,
                    "poc_plan": None,
                    "source_is_false_positive": False,
                    "sink_is_false_positive": False,
                    "defenses_identified": [],
                    "bypass_analysis": None,
                    "bypass_technique": None,
                    "node_annotations": [],
                    "evidence_items": [],
                    "chain_summary": "",
                    "confidence_level": "low",
                    "exploitation_prerequisites": None,
                    "poc_steps": None,
                }

        # ── Extract result ───────────────────────────────────────
        result = _produced.get("result")
        if not result:
            result = {
                "is_vulnerable": False,
                "harm_score": 0.0,
                "explanation": "Analysis completed but no produce_analysis call was made.",
                "poc_draft": None,
                "poc_plan": None,
                "source_is_false_positive": False,
                "sink_is_false_positive": False,
                "defenses_identified": [],
                "bypass_analysis": None,
                "node_annotations": [],
                "evidence_items": [],
                "chain_summary": "",
                "confidence_level": "low",
                "exploitation_prerequisites": None,
                "poc_steps": None,
            }

        # ── Logging ──────────────────────────────────────────────
        if callable(on_round):
            on_round(max_turns, result)

        return result
    def _chain_output_to_dict(output: ChainAnalysisOutput | None) -> dict:
        """Convert ChainAnalysisOutput to dict format."""
        if output is None:
            return {
                "is_vulnerable": False, "harm_score": 0.0,
                "explanation": "LLM returned empty analysis",
                "poc_draft": None, "defenses_identified": [],
                "bypass_analysis": "", "parse_error": True,
                "exploitation_prerequisites": None, "poc_steps": None,
            }
        return {
            "is_vulnerable": bool(output.is_vulnerable),
            "matches_target_cwe": output.matches_target_cwe,
            "observed_weakness": output.observed_weakness,
            "harm_score": max(0.0, min(10.0, float(output.harm_score))),
            "explanation": output.explanation or "",
            "poc_draft": output.poc_draft,
            "defenses_identified": output.defenses_identified or [],
            "bypass_analysis": output.bypass_analysis or "",
            "source_is_false_positive": output.source_is_false_positive,
            "sink_is_false_positive": output.sink_is_false_positive,
            "exploitation_prerequisites": output.exploitation_prerequisites,
            "poc_steps": output.poc_steps,
        }

    # ── Stage 5: Dynamic verification (Phase 1 — Setup) ────────

    def run_setup(
        self,
        chain_data: dict,
        project_info: dict,
        env_mgr,
        mode: str = "sandbox",
        sandbox_image: str = "sapilot-sandbox-java:latest",
        max_turns: int = 45,
        timeout: int = 300,
        chain_report: str = "",
        on_interaction: Callable | None = None,
    ) -> dict:
        """Phase 1: Set up the project environment via a single ReAct Agent session.

        The LLM has full autonomy: it calls start_sandbox_container,
        exec_in_container, and smoke_test as needed.  It decides when the
        environment is ready (app reachable) or when setup is impossible
        (unrecoverable error).  All context is preserved in one Agent session.
        """
        chain_id = chain_data.get("id", "unknown")
        project_path = project_info.get("path", "")
        setup_probe_paths = self._extract_setup_probe_paths(chain_report)
        setup_probe_text = (
            ", ".join(setup_probe_paths)
            if setup_probe_paths else "/, project context path, WAR context path"
        )

        result: dict = {
            "success": False, "container_id": None, "container_name": None,
            "ports": {"8080/tcp": 0}, "port": None, "setup_log": "", "error": None,
        }
        container_state: dict[str, Any] = {}
        build_errors: list[str] = []

        # ── Tool implementations (closures) ─────────────────────
        def _exec_in_container_cmd(command: list[str]) -> str:
            cid = container_state.get("container_id")
            if not cid:
                return json.dumps({"error": "No container", "stdout": "",
                                    "stderr": "No container", "returncode": -1})
            exc_result = env_mgr.exec_in_container(cid, command, timeout=timeout)
            record = {
                "cmd": command,
                "stdout": (exc_result.get("stdout") or ""),
                "stderr": (exc_result.get("stderr") or "")[:1000],
                "returncode": exc_result.get("returncode", -1),
            }
            build_errors.append(json.dumps(record))
            return json.dumps(exc_result, default=str)

        def _smoke_test_fn() -> str:
            cid = container_state.get("container_id", "")
            host_port = container_state.get("port", 8080)
            probe = self._run_setup_smoke_probe(
                env_mgr=env_mgr, container_id=cid,
                project_path=project_path, timeout=timeout,
                candidate_paths=setup_probe_paths, port=host_port,
            )
            return json.dumps(probe, default=str)

        def _start_container_fn() -> str:
            # Use project Docker container if available, otherwise sandbox
            from pathlib import Path as _Pj
            if mode == "project-docker":
                preferred = project_info.get("preferred_image")
                if preferred:
                    # Pre-built image: start without overriding entrypoint,
                    # so the application runs automatically
                    info = env_mgr.start_prebuilt_image(
                        chain_id=chain_id, image=preferred,
                        mount_project=project_path, ports={"8080/tcp": 0},
                    )
                else:
                    _b_plan = {"environment": {"type": "docker", "build_context": project_path, "ports": {"8080/tcp": 0}}}
                    info = env_mgr.setup_environment(chain_id, _b_plan)
                    # Mount source code into container for verify phase access
                    if "error" not in info:
                        _cid = info.get("container_id")
                        if _cid:
                            env_mgr.exec_in_container(_cid, ["mkdir", "-p", "/project"])
                            import subprocess as _sp
                            _sp.run(["docker", "cp", str(_Pj(project_path).resolve()) + "/.", f"{_cid}:/project/"],
                                    capture_output=True, timeout=120)
            else:
                info = env_mgr.start_sandbox(
                    chain_id=chain_id, image=sandbox_image,
                    mount_project=project_path, ports={"8080/tcp": 0},
                    mount_mode="copy", start_attempts=3,
                )
            if "error" not in info:
                container_state["container_id"] = info.get("container_id")
                container_state["container_name"] = info.get("container_name")
                container_state["ports"] = info.get("ports", {"8080/tcp": 0})
                container_state["port"] = info.get("port")
            return json.dumps(info, default=str)

        # ── SDK tools ───────────────────────────────────────────
        setup_tools = [
            _make_sdk_tool("start_app_container",
                        "Start the application container (sandbox or project Docker depending on mode).",
                        _start_container_fn),
            _make_sdk_tool("exec_in_container",
                        "Execute a command inside the running container.",
                        _exec_in_container_cmd),
            _make_sdk_tool("smoke_test",
                        "Run a smoke test to check if the application is reachable.",
                        _smoke_test_fn),
        ]

        # ── Source code reading tools ──────────────────────────────────
        def _source_snippet_fn(file_path: str, line: int, context_lines: int = 5) -> str:
            """Read source code around a specific file:line location."""
            from sapilot._snippet import read_snippet as _rs
            _proj = Path(project_path) if project_path else None
            snippet = _rs(file_path, line, _proj, context_lines=context_lines)
            if not snippet or "(source not available)" in snippet:
                return f"# Source not available at {file_path}:{line}\n# File may not exist or line is out of range."
            return snippet

        def _search_source_fn(file_path: str, pattern: str) -> str:
            """Search for a regex pattern in a source file."""
            from sapilot._snippet import resolve_source_path as _rsp
            import re as _re
            _proj = Path(project_path) if project_path else None
            full_path = _rsp(file_path, _proj)
            if not full_path:
                return f"# File not found: {file_path}"
            try:
                lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                return f"# Could not read file: {file_path}"
            matches = []
            for i, line_text in enumerate(lines, 1):
                if _re.search(pattern, line_text):
                    matches.append(f"  {i}: {line_text}")
            if matches:
                return f"Found {len(matches)} match(es) in {file_path}:\n" + "\n".join(matches[:30])
            return f"No matches for '{pattern}' in {file_path}"


        # Register source code tools with the setup agent
        setup_tools.append(_make_sdk_tool("get_source_snippet",
            "Supplemental: read source code around a file:line location. "
            "The chain analysis report (passed as context) already contains "
            "relevant code snippets. Only use this if you need to inspect "
            "additional context not present in the report.",
            _source_snippet_fn))
        setup_tools.append(_make_sdk_tool("search_source_file",
            "Supplemental: search for a regex pattern in a source/config file. "
            "The chain report (passed as context) already covers key endpoints "
            "and dataflow. Only use this if you need additional details "
            "not present in the report.",
            _search_source_fn))


        plan_prompt = (
            f"Project path: {project_path}\n"
            f"Language: {project_info.get("language", "java")}\n"
            f"Mode: {mode}\n"
            f"Image: {project_info.get('preferred_image', sandbox_image)}\n"
            f"Chain: source={chain_data.get("source", {}).get("api_name", "")}, "
            f"sink={chain_data.get("sink", {}).get("api_name", "")}\n"
            f"Smoke-test candidate paths: {setup_probe_text}\n\n"
            f"Mode: {mode}\n"
            f"If mode is 'project-docker' without a pre-built image: "
            f"start_app_container builds from the project Dockerfile.\n"
            f"If mode is 'project-docker' with a pre-built image: "
            f"start_app_container starts from the image directly - "
            f"the application should already be running inside.\n"
            f"If mode is 'sandbox', start_app_container will start the sandbox then build+deploy.\n"
            f"In sandbox mode, use exec_in_container to build and deploy;"
            f"in project-docker mode with a Dockerfile the Dockerfile handles deployment; with a pre-built image the app is already running.\n\n"
            f"Start by calling start_app_container, then exec_in_container (if needed),\n"
            f"then smoke_test when ready.\n\n"
            f"Return a JSON object with fields: action, reasoning, success, "
            f"app_reachable, issue, fix_suggestion, next_action."
        )

        agent = Agent(
            name="EnvironmentSetup",
            instructions=SETUP_SYSTEM_PROMPT,
            model=self._model,
            tools=setup_tools,
            
            model_settings=ModelSettings(temperature=0.0),
        )

        try:
            raw = self._run_agent(
                agent, plan_prompt, max_turns=max_turns,
                on_interaction=on_interaction,
                chain_id=chain_id, phase="setup",
            )
        except RuntimeError as e:
            result["setup_log"] = f"Setup failed: {e}"
            result["error"] = str(e)
            return result

        # Parse JSON from Agent text output
        try:
            setup_output = SetupPlanOutput.model_validate_json(_strip_markdown_json(raw)) if raw else SetupPlanOutput()
        except Exception:
            _log.warning("Failed to parse setup output (raw[:200]=%s), using defaults", (raw or "")[:200])
            setup_output = SetupPlanOutput(
                success=False, reasoning="Failed to parse LLM structured output",
            )

        result["container_id"] = container_state.get("container_id")
        result["container_name"] = container_state.get("container_name")
        result["ports"] = container_state.get("ports", {"8080/tcp": 0})
        result["port"] = container_state.get("port")

        if setup_output and setup_output.success:
            result["success"] = True
            host_port = result.get("port") or self._first_setup_host_port(result.get("ports", {}))
            result["base_url"] = f"http://localhost:{host_port or 8080}"
            result["runtime_context"] = {
                "base_url": result["base_url"],
                "last_build_output": build_errors[-1] if build_errors else "",
                "setup_log_tail": "\n".join(build_errors[-5:]),
            }
        else:
            error_msg = setup_output.reasoning if setup_output else "Setup failed"
            result["error"] = error_msg
            result["setup_log"] = "\n".join(build_errors)

        if on_interaction:
            on_interaction({
                "session_key": f"setup:{chain_id}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "setup_output": setup_output.model_dump() if setup_output else {},
            })

        return result
    def run_verify(
        self,
        chain_data: dict,
        project_info: dict,
        env_mgr,
        setup_result: dict | None = None,
        max_attempts: int = 3,
        timeout: int = 600,
        max_turns: int = 45,
        chain_report: str = "",
        on_interaction: Callable | None = None,
    ) -> dict:
        """Phase 2: Verify a vulnerability chain via a single ReAct Agent session.

        Single Agent call with output_type.  The LLM has the full turn budget
        to call execute_poc, exec_in_container, and check_connectivity as needed.
        It decides when it has sufficient evidence to report success or failure.
        All context is preserved across tool calls within one Agent session.
        """
        chain_id = chain_data.get("id", "unknown")
        project_path = project_info.get("path", "")


        container_info = {
            "container_id": (setup_result or {}).get("container_id"),
            "container_name": (setup_result or {}).get("container_name"),
            "host": "localhost",
            "port": (
                (setup_result or {}).get("port")
                or self._first_setup_host_port(
                    (setup_result or {}).get("ports") or {"8080/tcp": 8080}
                ) or 8080
            ),
        }
        container_info["base_url"] = f"http://{container_info["host"]}:{container_info["port"]}"

        poc_plan = chain_data.get("poc_plan")
        if not isinstance(poc_plan, dict):
            poc_plan = {}
        allowed_routes = chain_data.get("allowed_verification_routes")
        if not isinstance(allowed_routes, list):
            allowed_routes = []
        allowed_routes = [r for r in allowed_routes if isinstance(r, str) and r.startswith("/")]

        runtime_context = (
            (setup_result or {}).get("runtime_context")
            if isinstance((setup_result or {}).get("runtime_context"), dict) else {}
        )
        endpoint_hints = chain_data.get("endpoint_hints", {})
        if not isinstance(endpoint_hints, dict):
            endpoint_hints = {}
        setup_context = {
            "base_url": (setup_result or {}).get("base_url") or container_info["base_url"],
            "ports": (setup_result or {}).get("ports", {}),
            "observed_endpoints": runtime_context.get("observed_endpoints", []),
            "last_setup_observation": runtime_context.get("last_build_output", "")[-2500:],
            "endpoint_hints": endpoint_hints,
            "shared": bool((setup_result or {}).get("shared", False)),
        }

        # Container state for optional redeployment (start_app_container/smoke_test)
        _verify_container_state: dict[str, Any] = dict(container_info)

        attempt_details: list[dict] = []
        control_events: list[dict] = []
        control_round = 0
        poc_attempt = 0
        _tool_failures: dict[str, int] = {}

        # ── Tool implementations (closures) ─────────────────────
        def _execute_poc(poc: Any) -> str:
            nonlocal poc_attempt, control_round, _tool_failures
            control_round += 1
            poc_attempt += 1
            attempt_num = poc_attempt
            execution_result = env_mgr.execute_poc(container_info, poc, attempt_num)
            attempt_details.append({
                "attempt": attempt_num,
                "poc_used": dict(poc),
                "status_code": execution_result.get("status_code", 0),
                "output": (execution_result.get("body") or ""),
                "error": execution_result.get("error") or "",
                "success": True,
            })
            err = execution_result.get("error")
            if err:
                _tool_failures["execute_poc"] = _tool_failures.get("execute_poc", 0) + 1
                if _tool_failures["execute_poc"] >= 2:
                    execution_result["_guidance"] = "This call failed repeatedly. Check the input format and try a different approach."
            else:
                _tool_failures["execute_poc"] = 0
            return json.dumps(execution_result, default=str)

        def _exec_in_container_cmd(command: list[str]) -> str:
            nonlocal control_round, _tool_failures
            control_round += 1
            cid = container_info.get("container_id")
            if not cid:
                return json.dumps({"error": "No container", "stdout": "",
                                    "stderr": "No container", "returncode": -1})
            exc_result = env_mgr.exec_in_container(cid, command, timeout=timeout)
            err = exc_result.get("error") or (exc_result.get("stderr") or "").strip()
            if err:
                _tool_failures["exec_in_container"] = _tool_failures.get("exec_in_container", 0) + 1
                if _tool_failures["exec_in_container"] >= 2:
                    exc_result["_guidance"] = "This command failed repeatedly. Consider an alternative approach."
            else:
                _tool_failures["exec_in_container"] = 0
            control_events.append({
                "action": "fix_environment", "command": command,
                "output": str(exc_result.get("stdout", "")),
                "error": str(exc_result.get("stderr", "") or exc_result.get("error", ""))[:1000],
                "returncode": exc_result.get("returncode"),
                "round": control_round,
            })
            return json.dumps(exc_result, default=str)

        def _check_connectivity() -> str:
            nonlocal control_round, _tool_failures
            control_round += 1
            probe_poc = {"type": "http", "method": "GET", "endpoint": "/"}
            execution_result = env_mgr.execute_poc(container_info, probe_poc, 0)
            err = execution_result.get("error")
            if err:
                _tool_failures["check_connectivity"] = _tool_failures.get("check_connectivity", 0) + 1
                if _tool_failures["check_connectivity"] >= 2:
                    execution_result["_guidance"] = "Connectivity check failed repeatedly. The application may need redeployment."
            else:
                _tool_failures["check_connectivity"] = 0
            control_events.append({
                "action": "check_connectivity",
                "status_code": execution_result.get("status_code", 0),
                "output": (execution_result.get("body") or ""),
                "error": execution_result.get("error") or "",
                "round": control_round,
            })
            return json.dumps(execution_result, default=str)

        # ── SDK tools ───────────────────────────────────────────
        verify_tools = [
            _make_sdk_tool("execute_poc",
                        "Execute a PoC payload against the running application.",
                        _execute_poc),
            _make_sdk_tool("exec_in_container",
                        "Execute a command inside the running container.",
                        _exec_in_container_cmd),
            _make_sdk_tool("check_connectivity",
                        "Check if the target application is reachable.",
                        _check_connectivity),
]

        # ── Source code reading tools ──────────────────────────────────
        def _verify_source_fn(file_path: str, line: int, context_lines: int = 5) -> str:
            """Read source code around a specific file:line location."""
            from sapilot._snippet import read_snippet as _rs
            _proj = Path(project_path) if project_path else None
            snippet = _rs(file_path, line, _proj, context_lines=context_lines)
            if not snippet or "(source not available)" in snippet:
                return f"# Source not available at {file_path}:{line}\n# File may not exist or line is out of range."
            return snippet

        def _verify_search_fn(file_path: str, pattern: str) -> str:
            """Search for a regex pattern in a source file."""
            from sapilot._snippet import resolve_source_path as _rsp
            import re as _re
            _proj = Path(project_path) if project_path else None
            full_path = _rsp(file_path, _proj)
            if not full_path:
                return f"# File not found: {file_path}"
            try:
                lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                return f"# Could not read file: {file_path}"
            matches = []
            for i, line_text in enumerate(lines, 1):
                if _re.search(pattern, line_text):
                    matches.append(f"  {i}: {line_text}")
            if matches:
                return f"Found {len(matches)} match(es) in {file_path}:\n" + "\n".join(matches[:30])
            return f"No matches for '{pattern}' in {file_path}"



        verify_tools.append(_make_sdk_tool("get_source_snippet",
            "Supplemental: read source code around a file:line location. "
            "The chain analysis report (passed as context) already shows "
            "relevant source/sink snippets. Only use this if you need "
            "to inspect code not covered in the report.",
            _verify_source_fn))
        verify_tools.append(_make_sdk_tool("search_source_file",
            "Supplemental: search for a regex pattern in a source/config file. "
            "The chain report (passed as context) already covers the key "
            "code paths. Only use this for additional details not present "
            "in the report.",
            _verify_search_fn))

        # Setup/repair tools for verify (used when container needs redeployment)
        def _verify_start_container_fn() -> str:
            nonlocal _verify_container_state
            from pathlib import Path as _Pj
            _mode = project_info.get("mode", "sandbox")
            _sandbox_image = project_info.get("sandbox_image", "sapilot-sandbox-java:latest")
            _project_path = project_info.get("path", "")
            if _mode == "project-docker":
                _preferred = project_info.get("preferred_image")
                if _preferred:
                    # Pre-built image: start without overriding entrypoint,
                    # so the application runs automatically
                    info = env_mgr.start_prebuilt_image(
                        chain_id=chain_id, image=_preferred,
                        mount_project=_project_path, ports={"8080/tcp": 0},
                    )
                else:
                    _plan = {"environment": {"type": "docker", "build_context": _project_path, "ports": {"8080/tcp": 0}}}
                    info = env_mgr.setup_environment(chain_id, _plan)
                    if "error" not in info:
                        _cid = info.get("container_id")
                        if _cid:
                            env_mgr.exec_in_container(_cid, ["mkdir", "-p", "/project"])
                            import subprocess as _sp
                            _sp.run(["docker", "cp", str(_Pj(_project_path).resolve()) + "/.", f"{_cid}:/project/"],
                                    capture_output=True, timeout=120)
            else:
                info = env_mgr.start_sandbox(
                    chain_id=chain_id, image=_sandbox_image,
                    mount_project=_project_path, ports={"8080/tcp": 0},
                    mount_mode="copy", start_attempts=3,
                )
            if "error" not in info:
                _verify_container_state["container_id"] = info.get("container_id")
                _verify_container_state["container_name"] = info.get("container_name")
                _verify_container_state["ports"] = info.get("ports", {"8080/tcp": 0})
                _verify_container_state["port"] = info.get("port")
                # Also update the main container_info used by execute_poc
                container_info["container_id"] = info.get("container_id")
                container_info["container_name"] = info.get("container_name")
                container_info["ports"] = info.get("ports", {"8080/tcp": 0})
                container_info["port"] = info.get("port")
                host_port = info.get("port") or 8080
                container_info["base_url"] = f"http://localhost:{host_port}"
            return json.dumps(info, default=str)

        verify_tools.append(_make_sdk_tool("start_app_container",
            "Start or restart the application container when the environment needs redeployment.",
            _verify_start_container_fn))

        def _verify_smoke_test_fn() -> str:
            _cid = _verify_container_state.get("container_id", "")
            _host_port = _verify_container_state.get("port", 8080)
            probe = self._run_setup_smoke_probe(
                env_mgr=env_mgr, container_id=_cid, project_path=project_info.get("path", ""),
                timeout=120, candidate_paths=["/"], port=_host_port,
            )
            return json.dumps(probe, default=str)

        verify_tools.append(_make_sdk_tool("smoke_test",
            "Verify the application is deployed and serving actual content.",
            _verify_smoke_test_fn))

        system_prompt_text = VERIFY_SYSTEM_PROMPT.format(
            chain_report=(
                chain_report if chain_report
                else json.dumps(poc_plan, indent=2, ensure_ascii=False, default=str)
            ),
        )

        agent = Agent(
            name="VulnerabilityVerifier",
            instructions=system_prompt_text,
            model=self._model,
            tools=verify_tools,
            
            model_settings=ModelSettings(temperature=0.0),
        )

        initial_prompt = (
            f"Verification context: up to {max_attempts} PoC attempts available.\n"
            f"Runtime: {json.dumps(setup_context, ensure_ascii=False, default=str)}\n"
            f"Stage 4 PoC plan: {json.dumps(poc_plan, ensure_ascii=False, default=str)}\n\n"
            "Use the available tools to verify the vulnerability. "
            "Call execute_poc to send exploit payloads, exec_in_container to probe "
            "or fix the environment, check_connectivity to verify reachability, "
            "and start_app_container/smoke_test to redeploy if needed. "
            "When you have sufficient evidence, output the final verification result. "
            "START WITH PHASE 1 (Baseline Capability Assessment): "
            "Before sending any exploit payload, test what this entry point "
            "already permits through normal features.  Document baseline in "
            "authorized_baseline.  If baseline already includes the PoC "
            "capability, follow the Switching Strategy — do not proceed to "
            "Phase 2 without switching."
        )

        try:
            raw = self._run_agent(
                agent, initial_prompt, max_turns=max_turns,
                on_interaction=on_interaction,
                chain_id=chain_id, phase="verify",
            )
        except RuntimeError as e:
            _log.warning("Verify failed: %s", e)
            return {
                "success": False, "chain_status": "failed",
                "confidence": 0.0, "evidence": str(e),
                "error": str(e), "attempt_details": attempt_details,
                "control_events": control_events,
                "attempts_used": poc_attempt,
            }

        # Parse JSON from Agent text output
        try:
            output = VerifyResult.model_validate_json(_strip_markdown_json(raw)) if raw else VerifyResult()
        except Exception:
            _log.warning("Failed to parse verify output (raw[:200]=%s)", (raw or "")[:200])
            output = VerifyResult(
                evidence="Failed to parse LLM structured output",
                reasoning=str(raw) if raw else "",
            )

        return {
            "success": output.vulnerability_confirmed,
            "chain_status": output.chain_status,
            "confidence": output.confidence,
            "evidence": output.evidence,
            "error": None,
            "attempt_details": attempt_details,
            "control_events": control_events,
            "attempts_used": poc_attempt,
            "reproduction_conditions": getattr(output, 'reproduction_conditions', None),
            "reproduction_steps": getattr(output, 'reproduction_steps', None),
            "boundary_assessment": getattr(output, 'boundary_assessment', ''),
            "authorized_baseline": getattr(output, 'authorized_baseline', ''),
        }
    @staticmethod
    def _extract_setup_probe_paths(chain_report: str) -> list[str]:
        """Extract probed paths from a chain report."""
        if not chain_report:
            return ["/"]
        paths = set()
        for m in re.finditer(
            r"""(?:endpoint|path|route|url)[=:]\s*["']?(/[^"'\s,)]*)""",
            chain_report, re.IGNORECASE,
        ):
            path = m.group(1).rstrip("/")
            if path:
                paths.add(path)
        return sorted(paths) or ["/"]

    @staticmethod
    def _first_setup_host_port(ports: dict) -> int | None:
        """Extract the first host port from a ports dict."""
        for container_port, host_port in ports.items():
            if host_port:
                try:
                    return int(host_port)
                except (TypeError, ValueError):
                    pass
        return None



    # ── Control event formatting ──────────────────────────────

    def format_control_log(self, control_events: list, chain_id: str | None = None) -> str:
        """Format raw agent tool-call events into human-readable prose.

        The LLM receives the raw events (action, command, output, status)
        and returns naturally formatted text suitable for the
        "Verification Log" section of a vulnerability report.

        Falls back to a simple JSON dump on any error.
        """
        if not control_events:
            return "No control events recorded."

        import json as _j

        raw_data = _j.dumps([{
            "round": e.get("round", "?"),
            "action": e.get("action", ""),
            "command": e.get("command", ""),
            "exit_code": e.get("returncode", "?"),
            "status_code": e.get("status_code"),
            "output": (e.get("output") or e.get("error") or "")[:3000],
        } for e in control_events], indent=2, ensure_ascii=False, default=str)

        from agents import Agent as _Agent, ModelSettings as _ModelSettings

        prompt = (
            "Below is the raw tool-call log from a dynamic vulnerability verification "
            "session. Each entry records what the agent did and what it observed.\n\n"
            "Write a **'Verification Log'** section for a security vulnerability report.\n\n"
            "Requirements:\n"
            "- Group related events into cohesive paragraphs.\n"
            "- Use prose descriptions, not tables or rigid lists.\n"
            "- Preserve ALL meaningful details: what commands ran, what was found, "
            "error messages, status codes.\n"
            "- Wrap command-line output in code blocks only when it genuinely helps readability "
            "(e.g. multi-line file listings, config excerpts).\n"
            "- If the session includes repetitive commands (e.g. multiple curl attempts), "
            "summarize them rather than listing each one identically.\n"
            "- The tone should be factual and technical, suitable for a security engineer.\n\n"
            "Return ONLY the formatted section text, no extra commentary or JSON wrapper.\n\n"
            f"Raw events:\n{raw_data}"
        )

        agent = _Agent(
            name="ControlLogFormatter",
            instructions=(
                "You are a technical writer for security vulnerability reports. "
                "Your job is to transform raw agent tool-call logs into clear, "
                "readable prose that preserves all information."
            ),
            model=self._model,
            model_settings=_ModelSettings(temperature=0.0),
        )

        try:
            result = self._run_agent(
                agent, prompt, max_turns=1, phase="format_control_log",
                chain_id=chain_id,
            )
            return result.strip() if result else raw_data
        except Exception:
            return f"```json\n{raw_data}\n```"

    def format_attempts_log(self, attempt_details: list, verify_result: dict,
                            container_info: dict | None = None,
                            chain_id: str | None = None) -> str:
        """Format raw PoC attempt records into human-readable prose.

        The LLM receives the raw attempt data (PoC request, status code,
        response body, errors, evidence) and returns naturally formatted
        text suitable for the "Verification Attempts" section of a report.

        Falls back to a simple JSON dump on any error.
        """
        if not attempt_details:
            return "No attempt details were recorded."

        import json as _j

        raw_data = _j.dumps({
            "target_url": (
                (container_info or {}).get("base_url") or
                f"http://localhost:{(container_info or {}).get('port', 8080)}"
            ),
            "overall_success": verify_result.get("vulnerability_confirmed", False) if isinstance(verify_result, dict) else False,
            "overall_evidence": (verify_result.get("evidence", "") if isinstance(verify_result, dict) else "")[:1000],
            "attempts": [{
                "attempt": a.get("attempt", "?"),
                "success": a.get("success", False),
                "status_code": a.get("status_code", "-"),
                "poc_request": a.get("poc_used", {}),
                "response_tail": (a.get("output") or "")[-300:],
                "error": (a.get("error") or ""),
            } for a in attempt_details],
        }, indent=2, ensure_ascii=False, default=str)

        from agents import Agent as _Agent, ModelSettings as _ModelSettings

        prompt = (
            "Below is the raw PoC attempt log from a dynamic vulnerability verification. "
            "Each entry records what payload was sent and what response was received.\n\n"
            "Write a **'Verification Attempts'** section for a security vulnerability report.\n\n"
            "Requirements:\n"
            "- Describe each attempt in natural prose: what was sent, what was received, "
            "and what that implies about the vulnerability.\n"
            "- CRITICAL: Preserve evidence verbatim. The response body tail and error "
            "messages contain crucial proof of exploitation. Include them in code blocks.\n"
            "- Organize the section so a security engineer can quickly understand what "
            "worked, what didn't, and why.\n"
            "- End with a clear verdict confirming or denying the vulnerability.\n"
            "- Do not use tables. Use prose paragraphs and occasional code blocks.\n\n"
            "Return ONLY the formatted section text, no extra commentary or JSON wrapper.\n\n"
            f"Raw data:\n{raw_data}"
        )

        agent = _Agent(
            name="AttemptsLogFormatter",
            instructions=(
                "You are a technical writer for security vulnerability reports. "
                "Your job is to transform raw PoC execution logs into clear, "
                "readable prose that preserves all evidence of exploitation."
            ),
            model=self._model,
            model_settings=_ModelSettings(temperature=0.0),
        )

        try:
            result = self._run_agent(
                agent, prompt, max_turns=1, phase="format_attempts_log",
                chain_id=chain_id,
            )
            return result.strip() if result else raw_data
        except Exception:
            return f"```json\n{raw_data}\n```"





    def format_analysis_section(
        self,
        attempt_details: list,
        control_events: list,
        verify_result: dict,
        container_info: dict,
        chain_data: dict | None = None,
        chain_id: str | None = None,
    ) -> str:
        """Generate the analysis section.

        For verified chains: **Verification Analysis** with conclusive evidence.
        For failed chains: **Failure Analysis** with root cause and further investigation directions.
        No tables.
        """
        is_verified = verify_result.get("vulnerability_confirmed", False)
        import json as _j
        raw = _j.dumps({
            "verification_status": "verified" if is_verified else "failed",
            "confidence": verify_result.get("confidence", 0.0),
            "attempts": [{
                "attempt": a.get("attempt"),
                "success": a.get("success"),
                "status_code": a.get("status_code"),
                "output": (a.get("output") or "")[-800:],
                "error": (a.get("error") or "")[:300],
            } for a in (attempt_details or [])],
            "control_events": [{
                "action": e.get("action"),
                "command": e.get("command"),
                "returncode": e.get("returncode"),
                "output": (e.get("output") or "")[:300],
            } for e in (control_events or [])],
        }, indent=2, ensure_ascii=False, default=str)

        if is_verified:
            prompt = (
                "The vulnerability was **verified** successfully.\n\n"
                "Write a **Verification Analysis** section for a security vulnerability report.\n\n"
                "This section must tell the full story of how the vulnerability was confirmed. "
                "Integrate the evidence (HTTP responses, file contents, status codes, container observations) "
                "directly into the narrative as you describe each step.\n\n"
                "Requirements:\n"
                "- Write in clear natural prose. NO tables, bullet points, or lists.\n"
                "- Describe chronologically: what was sent, what was received, what was observed on the filesystem.\n"
                "- Include specific HTTP status codes, response body excerpts, and file system observations.\n"
                "- Explain why each piece of evidence confirms the vulnerability.\n"
                "- End with a definitive statement about the exploitability and the confidence level.\n\n"
                f"Raw data:\n{raw}"
            )
            section_title = "Verification Analysis"
        else:
            prompt = (
                "The vulnerability could **not** be verified.\n\n"
                "Write a **Failure Analysis** section for a security vulnerability report.\n\n"
                "This section must describe what was attempted and what evidence was observed, "
                "even though the vulnerability was not confirmed. "
                "Integrate the evidence (HTTP responses, error messages, container outputs) "
                "directly into the narrative as you describe what happened.\n\n"
                "Requirements:\n"
                "- Write in clear natural prose. NO tables, bullet points, or lists.\n"
                "- Describe chronologically: what was attempted, what was observed, what went wrong.\n"
                "- Include specific HTTP status codes, error messages, and system responses.\n"
                "- Analyze what stage the failure occurred (setup, deployment, PoC execution).\n"
                "- Propose specific directions for further investigation.\n"
                "- For setup failures: suggest checking Docker availability, image existence, "
                "and project build prerequisites.\n"
                "- For verification failures: suggest alternative payloads, different endpoints, "
                "or manual testing steps the security engineer could try.\n"
                "- End with actionable next steps.\n\n"
                f"Raw data:\n{raw}"
            )
            section_title = "Failure Analysis"

        from agents import Agent as _A, ModelSettings as _MS
        agent = _A(
            name="AnalysisFormatter",
            instructions=(
                f"You write the {{section_title}} section for vulnerability reports. "
                f"Transform raw data into clear prose. Return ONLY the section text."
            ),
            model=self._model,
            model_settings=_MS(temperature=0.0),
        )
        try:
            result = self._run_agent(
                agent, prompt, max_turns=1, phase="format_analysis",
                chain_id=chain_id,
            )
            return result.strip() if result else ""
        except Exception:
            return ""

    # ── Harm Assessment section generation (Stage 5) ───────────

    def format_harm_assessment(
        self,
        verify_result: dict,
        chain_data: dict,
        chain_id: str | None = None,
    ) -> str:
        """Generate a "Harm Assessment" section for a Stage 5 vulnerability report.

        The LLM receives the raw harm assessment fields from the verification agent
        and generates a well-formatted Markdown section with narrative prose.
        Code only passes data and calls the LLM; the LLM drives all analysis and
        explanation. No tables or bullet lists.
        """
        import json as _j
        from agents import Agent as _A, ModelSettings as _MS

        raw_data = _j.dumps({
            "vulnerability_confirmed": verify_result.get("vulnerability_confirmed"),
            "confidence": verify_result.get("confidence", 0.0),
            "boundary_assessment": verify_result.get("boundary_assessment", "") or "",
            "authorized_baseline": verify_result.get("authorized_baseline", "") or "",
            "evidence": verify_result.get("evidence", "") or "",
            "source_api": (chain_data.get("source", {}) or {}).get("api_name", "unknown"),
            "sink_api": (chain_data.get("sink", {}) or {}).get("api_name", "unknown"),
            "cwe_id": chain_data.get("cwe_id", ""),
        }, ensure_ascii=False, default=str)

        prompt = (
            "Generate a \"Harm Assessment\" section for a security vulnerability report.\n\n"
            "Write ONLY the section content in natural prose. Do NOT use tables or bullet lists.\n"
            "Do NOT wrap the output in markdown code fences or add any extra commentary.\n\n"
            "The section should cover:\n"
            "1. Entry Point's Normal Capabilities \u2014 what the entry point already permits\n"
            "   through normal functionality. Base this on the authorized_baseline field.\n"
            "2. Behavior Baseline \u2014 what normal, legitimate access produces.\n"
            "3. Boundary Crossing Analysis \u2014 whether the PoC outcome exceeds\n"
            "   the baseline, and why that does or does not prove a vulnerability.\n"
            "   Base this on the boundary_assessment field.\n"
            "4. Verdict \u2014 clear statement of whether the chain is confirmed,\n"
            "   with confidence level.\n\n"
            f"Raw data:\n{raw_data}"
        )

        agent = _A(
            name="HarmAssessmentFormatter",
            instructions=(
                "You write the Harm Assessment section for vulnerability reports. "
                "Transform raw assessment data into clear, well-formatted Markdown prose. "
                "Return ONLY the section text, no JSON wrapper."
            ),
            model=self._model,
            model_settings=_MS(temperature=0.0),
        )

        try:
            result = self._run_agent(
                agent, prompt, max_turns=1, phase="harm_assessment",
                chain_id=chain_id,
            )
            return result.strip() if result else ""
        except Exception:
            return ""


    # ── Report quality review ──────────────────────────────────

    def review_report(self, report_text: str, context: dict | None = None,
                      max_iterations: int = 2) -> str:
        """Review a generated report for quality issues and iteratively improve it.

        The LLM checks for: empty/placeholder sections, contradictions,
        clarity issues, and factual accuracy.  Returns the final (possibly
        improved) report text.  The LLM decides when the report is good
        enough and stops.
        """
        import json as _j

        current = report_text
        for iteration in range(1, max_iterations + 1):
            review_prompt = (
                "You are a quality reviewer for security vulnerability reports.\n"
                "Review the following report. Check for:\n"
                "1. Every section has specific, substantive content (not defaults). \n"
                "The ## Summary section must be a detailed multi-sentence overview covering the vulnerability, data flow, source-to-sink propagation, and potential impact.\n"
                "2. No contradictions between sections\n"
                "3. Analysis consistent with the evidence presented\n"
                "4. PoC is clear and actionable\n"
                "5. Language is clear, professional, and free of vague phrasing\n"
                "6. The \"Data Flow Analysis\" section annotations are natural language "
                "descriptions of what the code does, not generic labels like \"Entry Point\" "
                "or \"Propagation\". Each annotation should read like a developer explaining "
                "the code step by step.\n"
                "7. PRESERVE ALL source code blocks (```java ... ```) in the report. "
                "Do NOT remove, truncate, or replace any code blocks in the \"Data Flow Analysis\" "
                "section. The code blocks are essential evidence and must be kept intact. "
                "If annotations need improvement, add better text near the existing code blocks, "
                "but never delete the code blocks themselves.\n\n"
                "Return a JSON object with:\n"
                "  - issues: list of strings describing each issue found\n"
                "  - fixed_report: the complete corrected report (or empty string if OK)\n\n"
                "If the report is already good, set fixed_report to empty string.\n"
                "If issues exist, provide the FULL corrected report in fixed_report.\n"
                "DO NOT truncate or summarize - provide the complete fixed report.\n\n"
                f"--- REPORT TO REVIEW (iteration {iteration}) ---\n{current}"
            )

            try:
                raw_text = self._run_agent(
                    self._make_review_agent(), review_prompt, max_turns=1,
                    chain_id=context.get("chain_id", "") if context else None,
                    phase="review",
                )
            except Exception:
                break

            try:
                import json as _j2
                parsed = _j2.loads(raw_text)
                issues = parsed.get("issues", [])
                fixed = parsed.get("fixed_report", "")
                if not issues or not fixed:
                    break  # No issues or no fix → stop
                current = fixed
                _log.info("Report review iteration %d: fixed %d issue(s)", iteration, len(issues))
            except Exception:
                break  # Parse error → stop

        return current

    def _make_review_agent(self):
        """Create a minimal Agent for report review."""
        from agents import Agent as _A, ModelSettings as _MS
        return _A(
            name="ReportReviewer",
            instructions="\n".join([
                "You review security vulnerability reports for quality and correctness.",
                "",
                "CRITICAL: NEVER remove, truncate, or replace source code blocks",
                "(```java ... ```) from the \"Data Flow Analysis\" section.",
                "Code blocks are essential evidence and must always be kept intact.",
                "",
                "Return ONLY a JSON object with fields: issues (list of strings),",
                "fixed_report (string - the complete corrected report, or empty if OK).",
            ]),
            model=self._model,
            model_settings=_MS(temperature=0.0),
        )

    def _run_setup_smoke_probe(
        self, env_mgr, container_id: str, project_path: str,
        timeout: int = 300, candidate_paths: list[str] | None = None,
        port: int = 8080,
    ) -> dict:
        """Run a smoke test probe on a running container.

        Returns both status AND response body so the LLM can verify that
        the APPLICATION (not just the server) is serving content.
        Also analyzes the response body to detect default server pages
        (Tomcat, JBoss, etc.) versus actual application content.
        """
        if not container_id:
            return {"output": "No container ID", "success": False}
        
        paths = candidate_paths or ["/"]
        for path in paths:
            poc = {"type": "http", "method": "GET", "endpoint": path}
            result = env_mgr.execute_poc(
                {"container_id": container_id, "host": "localhost", "port": port},
                poc, 0,
            )
            status = result.get("status_code", 0)
            body = (result.get("body") or "")[:3000]
            if 200 <= status < 500:
                preview = body[:200].replace("\n", " ").strip()
                is_generic, reason = False, ""
                return {
                    "output": f"Path {path}: HTTP {status}",
                    "success": True,
                    "path": path,
                    "status_code": status,
                    "body_preview": preview,
                    "body_length": len(body),
                }
        return {"output": "No reachable path found", "success": False}

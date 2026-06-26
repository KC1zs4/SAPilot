"""Stage 5: Dynamic verification — LLM-run environment management and PoC validation.

The pipeline stage is deliberately structured around two independent phases:

  1. **Phase 1 (Setup)**: Sets up the project environment (Docker or sandbox),
     runs a smoke test, and retries independently.  Session-isolated.

  2. **Phase 2 (Verify)**: Executes PoC payloads against the running environment,
     analyses responses, and adjusts on failure.  Can fix environment issues
     directly without going back to Phase 1.  Session-isolated.

The two phases do NOT share LLM context.  All state is passed through
structured dictionaries (``setup_result``, ``verify_result``).
"""

import json
import re
import shutil
from pathlib import Path

from sapilot._config import Config
from sapilot._environment import EnvironmentManager
from sapilot.llm._base import LlmBase
from sapilot._logging import Logger
from sapilot.pipeline._base import PipelineStage
from sapilot._state import (
    ChainRecord,
    StateStore,
    VerificationRecord,
    VerificationEnvironmentRecord,
)
from sapilot.pipeline._verification_mode import detect_verification_mode
from sapilot.pipeline._verification_report import (
    write_chain_artifacts,
    build_final_report,
)

def _read_code_window(
    project_path: Path | None,
    rel_file: str,
    line: int,
    radius: int = 4,
    max_chars: int = 1200,
) -> str:
    """Read a small source window around a chain location."""
    if not project_path or not rel_file or not line:
        return ""

    full_path = project_path / rel_file
    if not full_path.exists():
        alt = project_path / "src/main/java" / rel_file
        if not alt.exists():
            return ""
        full_path = alt

    try:
        lines = full_path.read_text(
            encoding="utf-8", errors="replace",
        ).splitlines()
    except OSError:
        return ""

    try:
        line_no = int(line)
    except (TypeError, ValueError):
        return ""
    if line_no < 1 or line_no > len(lines):
        return ""

    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    snippet = "\n".join(
        f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1)
    )
    if len(snippet) > max_chars:
        snippet = snippet[:max_chars].rstrip() + "\n..."
    return f"{rel_file}:{line_no}\n```java\n{snippet}\n```"

def _select_context_locations(
    chain: ChainRecord,
    limit: int = 5,
) -> list[tuple[str, int]]:
    """Pick a few source locations that explain how to exercise the chain."""
    locations: list[tuple[str, int]] = []
    seen_files: set[str] = set()

    def add(file_name: str, line: int) -> None:
        if not file_name or not line:
            return
        item = (file_name, int(line))
        if item in locations:
            return
        locations.append(item)
        seen_files.add(file_name)

    source_file = chain.source.get("file", "")
    sink_file = chain.sink.get("file", "")
    add(source_file, chain.source.get("line", 0))

    for step in chain.path:
        file_name = step.get("file", "")
        if not file_name or file_name in seen_files or file_name == sink_file:
            continue
        add(file_name, step.get("line", 0))
        if len(locations) >= max(1, limit - 1):
            break

    add(sink_file, chain.sink.get("line", 0))
    return locations[:limit]

def _extract_route_hints(project_path: Path | None, chain: ChainRecord) -> str:
    """Infer compact Spring route/form hints from the source file."""
    if not project_path:
        return ""

    rel_file = chain.source.get("file", "")
    line_no = chain.source.get("line", 0)
    if not rel_file or not line_no:
        return ""

    path = project_path / rel_file
    if not path.exists():
        return ""

    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""

    try:
        target_idx = max(0, int(line_no) - 1)
    except (TypeError, ValueError):
        return ""

    class_mapping, method_mapping, method_http = _find_enclosing_spring_route(
        lines, target_idx,
    )

    window = "\n".join(lines[max(0, target_idx - 120) : min(len(lines), target_idx + 15)])
    request_params = re.findall(r'@RequestParam\("([^"]+)"\)', window)
    multipart_params = []
    signature_lines = "\n".join(lines[max(0, target_idx - 120) : target_idx + 1])
    for match in re.finditer(
        r'@RequestParam\("([^"]+)"\)\s+MultipartFile\s+(\w+)',
        signature_lines,
    ):
        multipart_params.append(f'{match.group(1)} (variable {match.group(2)})')

    route = (class_mapping.rstrip("/") + "/" + method_mapping.lstrip("/")).rstrip("/")
    if not route.startswith("/"):
        route = "/" + route if route else ""

    hints = []
    if route:
        hints.append(f"Likely HTTP route: {method_http or 'HTTP'} {route}")
        if method_http:
            hints.append(
                "Use this method and route for the exploit request; use "
                "related GET pages only for reachability, forms, login, or CSRF."
            )
    related_routes = _extract_related_get_routes(lines, target_idx, class_mapping)
    if related_routes:
        hints.append("Related GET/form routes: " + ", ".join(related_routes))
    if request_params:
        hints.append("Request parameter names: " + ", ".join(sorted(set(request_params))))
    if multipart_params:
        hints.append("Multipart file fields: " + ", ".join(sorted(set(multipart_params))))
    if hints:
        hints.append("Use runtime context path from setup before this route.")
    return "\n".join(hints)

def _make_endpoint_hints(chain: ChainRecord, project_path: Path | None) -> dict:
    """Build structured endpoint hints from source analysis.

    Provides discovered URL mappings (from web.xml/annotations) as a dict
    that the verify phase can use directly, without LLM discovery.
    """
    hints: dict = {}
    route_hints = _extract_route_hints(project_path, chain)
    hints["route_hints"] = route_hints
    
    allowed = _extract_allowed_verification_routes(project_path, chain)
    hints["allowed_routes"] = allowed
    
    source_file = chain.source.get("file", "")
    source_line = chain.source.get("line", 0)
    hints["source_location"] = {"file": source_file, "line": source_line}
    
    sink_file = chain.sink.get("file", "")
    sink_line = chain.sink.get("line", 0)
    hints["sink_location"] = {"file": sink_file, "line": sink_line}
    
    return hints


def _extract_allowed_verification_routes(
    project_path: Path | None,
    chain: ChainRecord,
) -> list[str]:
    """Return source-backed routes that may count as exploit success."""
    route_hints = _extract_route_hints(project_path, chain)
    routes: list[str] = []
    for _method, route in re.findall(
        r"Likely HTTP route:\s*(GET|POST|PUT|DELETE|PATCH|HTTP)\s+(/[^\s\n]+)",
        route_hints,
        flags=re.IGNORECASE,
    ):
        clean = route.strip().split("?", 1)[0].rstrip("/")
        if clean and clean not in routes:
            routes.append(clean)
    return routes

def _find_enclosing_spring_route(
    lines: list[str],
    target_idx: int,
) -> tuple[str, str, str]:
    """Find class-level and enclosing method-level Spring mappings."""
    class_mapping = ""
    method_mapping = ""
    method_http = ""
    pending_annotations: list[str] = []

    for idx in range(0, min(target_idx + 1, len(lines))):
        line = lines[idx].strip()
        if not line:
            continue

        if re.match(r"@\w*Mapping\b", line):
            pending_annotations.append(line)
            continue

        if re.search(r"\b(class|interface|record)\s+\w+", line):
            for annotation in pending_annotations:
                if "@RequestMapping" in annotation:
                    class_mapping = _extract_mapping_path(annotation) or class_mapping
            pending_annotations = []
            continue

        if pending_annotations and _looks_like_java_method_declaration(line):
            for annotation in pending_annotations:
                mapping = _extract_mapping_path(annotation)
                if "@PostMapping" in annotation:
                    method_mapping = mapping or method_mapping
                    method_http = "POST"
                elif "@GetMapping" in annotation:
                    method_mapping = mapping or method_mapping
                    method_http = "GET"
                elif "@PutMapping" in annotation:
                    method_mapping = mapping or method_mapping
                    method_http = "PUT"
                elif "@DeleteMapping" in annotation:
                    method_mapping = mapping or method_mapping
                    method_http = "DELETE"
                elif "@PatchMapping" in annotation:
                    method_mapping = mapping or method_mapping
                    method_http = "PATCH"
                elif "@RequestMapping" in annotation:
                    method_mapping = mapping or method_mapping
                    method_http = _extract_request_mapping_method(annotation) or method_http
            pending_annotations = []
            continue

        if not line.startswith("@"):
            pending_annotations = []

    return class_mapping, method_mapping, method_http

def _looks_like_java_method_declaration(line: str) -> bool:
    """Return true for ordinary Java method signatures."""
    if "(" not in line or ")" not in line:
        return False
    if re.match(r"(if|for|while|switch|catch|return|new)\b", line):
        return False
    return bool(re.search(r"\b(public|private|protected|static|final|synchronized|\w+)\b.*\w+\s*\(", line))

def _extract_request_mapping_method(annotation: str) -> str:
    match = re.search(r"method\s*=\s*RequestMethod\.([A-Z]+)", annotation)
    return match.group(1) if match else ""

def _extract_related_get_routes(
    lines: list[str],
    target_idx: int,
    class_mapping: str,
    limit: int = 4,
) -> list[str]:
    """Find nearby GET mappings that likely serve forms or token pages."""
    routes: list[str] = []
    window_start = max(0, target_idx - 100)
    for idx in range(window_start, target_idx + 1):
        line = lines[idx]
        if "@GetMapping" not in line:
            continue
        mapping = _extract_mapping_path(line)
        route = (class_mapping.rstrip("/") + "/" + mapping.lstrip("/")).rstrip("/")
        if not route.startswith("/"):
            route = "/" + route if route else ""
        if not route:
            continue
        following = "\n".join(lines[idx:min(len(lines), idx + 8)])
        label = route
        view_match = re.search(r'return\s+"([^"]+)"', following)
        if view_match:
            label = f"{route} (returns {view_match.group(1)})"
        if label not in routes:
            routes.append(label)
        if len(routes) >= limit:
            break
    return routes

def _extract_verification_constraints(
    project_path: Path | None,
    chain: ChainRecord,
) -> str:
    """Infer concise runtime constraints for Stage 5 PoC generation.

    This is intentionally heuristic and generic: it does not decide whether a
    chain is vulnerable, it only highlights constraints already visible in the
    code that the dynamic verifier must satisfy.
    """
    source = _read_chain_source_lines(project_path, chain)
    if not source:
        return ""

    rel_file, lines, start_idx, end_idx = source
    window = "\n".join(lines[start_idx:end_idx])
    all_text = "\n".join(lines)
    constraints: list[str] = []

    route_hints = _extract_route_hints(project_path, chain)
    if route_hints:
        constraints.extend(route_hints.splitlines())

    runtime_hints = _extract_runtime_access_hints(project_path)
    if runtime_hints:
        constraints.extend(runtime_hints)

    if "MultipartFile" in window:
        constraints.append("Payload shape: multipart/form-data upload.")

    multipart_fields = sorted(set(
        match.group(1)
        for match in re.finditer(
            r'@RequestParam\("([^"]+)"\)\s+MultipartFile',
            window,
        )
    ))
    if multipart_fields:
        constraints.append("Multipart field names: " + ", ".join(multipart_fields))

    if "getOriginalFilename()" in window:
        constraints.append(
            "Filename attack surface: MultipartFile.getOriginalFilename()."
        )

    base_path = _extract_write_base_path(all_text, window)
    if base_path:
        constraints.append(f"Expected write base/path prefix: {base_path}")

    extensions = _extract_allowed_extensions(window)
    if extensions:
        constraints.append("Allowed filename extensions observed: " + ", ".join(extensions))

    mime_types = _extract_mime_types(window)
    if mime_types:
        constraints.append("MIME/content-type checks observed: " + ", ".join(mime_types))

    if re.search(r"\bisImage\s*\(|ImageIO\s*\.\s*read", window):
        constraints.append(
            "Content constraint: uploaded bytes must be a real image; use a "
            "valid 1x1 PNG/JPEG, not an empty file or arbitrary text."
        )

    if re.search(r"\.isEmpty\s*\(", window):
        constraints.append("Content constraint: uploaded file must be non-empty.")

    if re.search(r"deleteFile\s*\(", window):
        constraints.append(
            "Failure behavior: invalid temporary uploads may be deleted before verification."
        )

    if base_path and "getOriginalFilename()" in window:
        constraints.append(
            "Expected artifact: choose a traversal filename and verify the "
            "resulting file on the container filesystem, not just the HTTP status."
        )

    if not constraints:
        return ""
    body = "\n".join(f"- {item}" for item in _dedupe_preserve_order(constraints))
    return f"Source window: {rel_file}:{start_idx + 1}-{end_idx}\n{body}"

def _extract_runtime_access_hints(project_path: Path | None) -> list[str]:
    """Infer concise auth/CSRF hints from common project config files.

    These hints are intentionally generic and source-backed. They do not decide
    vulnerability existence; they only help Stage 5 reach protected endpoints.
    """
    if not project_path:
        return []

    hints: list[str] = []
    texts = _read_project_hint_files(project_path)
    combined = "\n".join(texts)
    combined_lower = combined.lower()

    if re.search(r"csrf\.[\w.-]*enabled\s*[:=]\s*true", combined_lower):
        method_match = re.search(r"csrf\.[\w.-]*method\s*[:=]\s*([A-Z, ]+)", combined)
        method_text = method_match.group(1).strip() if method_match else "protected methods"
        hints.append(
            "CSRF protection appears enabled; for POST/PUT/DELETE, fetch a "
            f"fresh token from the rendered page, send it with cookies, and "
            f"target method(s): {method_text}."
        )

    exclude_match = re.search(
        r"csrf\.[\w.-]*exclude\.[\w.-]*url\s*[:=]\s*([^\n\r]+)",
        combined,
        flags=re.IGNORECASE,
    )
    if exclude_match:
        hints.append(f"CSRF excluded URL patterns: {exclude_match.group(1).strip()}")

    credentials = _extract_seed_credentials(combined)
    if credentials:
        rendered = ", ".join(f"{user}/{password}" for user, password in credentials[:3])
        hints.append(f"Candidate seed credentials found in project data: {rendered}")
        hints.append(
            "If a route returns a login page, authenticate first and preserve "
            "session cookies before sending the exploit request."
        )

    return hints

def _read_project_hint_files(project_path: Path) -> list[str]:
    """Read a small set of config/data files that affect dynamic reachability."""
    names = {
        "application.properties",
        "application.yml",
        "application.yaml",
        "create_db.sql",
        "data.sql",
        "schema.sql",
        "login.html",
    }
    texts: list[str] = []
    for path in project_path.rglob("*"):
        if len(texts) >= 12:
            break
        if not path.is_file() or path.name not in names:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        texts.append(text[:6000])
    return texts

def _extract_seed_credentials(text: str) -> list[tuple[str, str]]:
    """Extract obvious username/password seed pairs from SQL-like fixtures."""
    credentials: list[tuple[str, str]] = []
    for match in re.finditer(
        r"\(\s*\d+\s*,\s*'([^']+)'\s*,\s*'([^']+)'\s*\)",
        text,
    ):
        user = match.group(1).strip()
        password = match.group(2).strip()
        if user and password and (user, password) not in credentials:
            credentials.append((user, password))
    return credentials[:5]

def _read_chain_source_lines(
    project_path: Path | None,
    chain: ChainRecord,
) -> tuple[str, list[str], int, int] | None:
    """Read a source window spanning relevant source/sink/path locations."""
    if not project_path:
        return None

    rel_file = chain.source.get("file") or chain.sink.get("file") or ""
    if not rel_file:
        return None
    path = project_path / rel_file
    if not path.exists():
        return None

    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    line_numbers: list[int] = []
    for point in [chain.source, chain.sink, *chain.path]:
        if point.get("file") != rel_file:
            continue
        try:
            line_no = int(point.get("line", 0))
        except (TypeError, ValueError):
            continue
        if line_no > 0:
            line_numbers.append(line_no)

    if not line_numbers:
        return None
    start_idx = max(0, min(line_numbers) - 80)
    end_idx = min(len(lines), max(line_numbers) + 45)
    return rel_file, lines, start_idx, end_idx

def _extract_write_base_path(all_text: str, window: str) -> str:
    """Extract a likely file write base path from Java constants or Paths.get."""
    const_pattern = re.compile(
        r'\b(?:private|public|protected)?\s*(?:static\s+)?(?:final\s+)?'
        r'String\s+(\w+)\s*=\s*"([^"]+)"'
    )
    for const_match in const_pattern.finditer(all_text):
        if const_match.group(1) in window:
            return const_match.group(2)

    path_match = re.search(r'Paths\.get\s*\(\s*"([^"]+)"\s*\+', window)
    if path_match:
        return path_match.group(1)

    file_match = re.search(r'new\s+File\s*\(\s*"([^"]+)"\s*\+', window)
    if file_match:
        return file_match.group(1)
    return ""

def _extract_allowed_extensions(window: str) -> list[str]:
    """Find extension literals such as .jpg from nearby validation code."""
    extensions = sorted(set(re.findall(r'"(\.[A-Za-z0-9]{1,8})"', window)))
    return extensions[:12]

def _extract_mime_types(window: str) -> list[str]:
    """Find MIME type literals from nearby validation code."""
    mime_types = sorted(set(re.findall(r'"([a-z]+/[A-Za-z0-9.+_-]+)"', window)))
    return mime_types[:12]

def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for item in items:
        if item in seen:
            continue
        deduped.append(item)
        seen.add(item)
    return deduped

def _extract_mapping_path(line: str) -> str:
    match = re.search(r'@\w*Mapping\s*\(\s*"([^"]*)"', line)
    if match:
        return match.group(1)
    match = re.search(r'(?:path|value)\s*=\s*"([^"]*)"', line)
    if match:
        return match.group(1)
    return ""

def build_compact_stage5_context(
    chain: ChainRecord,
    plan: dict,
    stage4_report: str,
    project_path: Path | None,
) -> str:
    """Build Stage 5 verification context — pass through the full Stage 4 report
    unchanged, and append route hints and source code snippets as enrichment.

    No compression or extraction is performed; the LLM receives the complete
    Stage 4 chain analysis and decides for itself which information is relevant.
    """
    route_hints = _extract_route_hints(project_path, chain)
    verification_constraints = _extract_verification_constraints(project_path, chain)

    snippets = []
    for file_name, line in _select_context_locations(chain):
        snippet = _read_code_window(project_path, file_name, line)
        if snippet:
            snippets.append(snippet)

    parts = []
    if stage4_report:
        parts.append(stage4_report)
    else:
        parts.append(f"# Chain {chain.id}\nCWE: CWE-{chain.cwe_id}\nSource: {chain.source.get('api_name', '?')}\nSink: {chain.sink.get('api_name', '?')}")

    if route_hints:
        parts.append(f"## Route And Form Hints\n\n{route_hints}")
    if verification_constraints:
        parts.append(f"## Verification Constraints\n\n{verification_constraints}")
    allowed_routes = _extract_allowed_verification_routes(project_path, chain)
    if allowed_routes:
        parts.append("## Allowed Success Routes\n" + "\n".join(f"- {route}" for route in allowed_routes))
    # Append concise chain metadata as enrichment (not compression — additive only)
    poc_draft = chain.poc_draft
    if poc_draft:
        parts.append(f"## PoC Intent (from Chain Record)\n\n{poc_draft}")
    poc_plan = chain.poc_plan
    if poc_plan and isinstance(poc_plan, dict):
        import json
        poc_plan_text = json.dumps(poc_plan, ensure_ascii=False, default=str)
        if poc_plan_text != str(poc_draft or ''):
            parts.append(f"## Structured PoC Plan (from Chain Record)\n\n{poc_plan_text}")
    if snippets:
        parts.append("## Key Source Snippets\n\n" + "\n\n".join(snippets))
    return "\n\n---\n\n".join(parts)

class DynamicVerificationStage(PipelineStage):
    """LLM-run dynamic verification — the LLM orchestrates everything."""

    @property
    def stage_number(self) -> int:
        return 5

    @classmethod
    def description(cls) -> str:
        return (
            "Dynamic Verification — LLM-run environment setup, PoC execution, "
            "result analysis, and retry with adjustments"
        )

    def __init__(self, config: Config, logger: Logger, state: StateStore):
        super().__init__(config, logger, state)
        self._llm: LlmBase = self._build_llm(config)
        self._env_mgr = EnvironmentManager(logger)

    @staticmethod
    def _build_llm(config: Config) -> LlmBase:
        """Build the LLM provider for Stage 5."""
        from sapilot.llm._config import build_provider_llm
        return build_provider_llm(config, stage_name="Stage 5")

    def run(self, top_n: int | None = None) -> None:
        """Execute Stage 5: dynamic verification for all pending chains."""
        # ── Handle cleanup-containers mode ─────────────────────────
        if getattr(self.config, "cleanup_containers", False):
            self._env_mgr.cleanup_preserved_containers()
            self.log.info("All preserved containers cleaned up", phase="Stage5")
            return

        # ── User-specified verification image: bypass all auto-detection ──
        verification_image = getattr(self.config, 'verification_image', None)
        if verification_image:
            mode = "project-docker"
            mode_reasoning = (
                f"User-specified verification image: {verification_image}"
            )
            preferred_image = verification_image
            reason = {"mode": mode, "reasoning": mode_reasoning, "preferred_image": preferred_image}
            self.log.info(
                f"Using user-specified verification image: {verification_image} "
                f"(overriding auto-detection, mode={mode})",
                phase="Stage5",
            )
        else:
            # Initial mode: default to sandbox, LLM may override during setup
            mode = detect_verification_mode(
                self.config.project_path,
                cli_override=self.config.verification_mode,
            )
            # Auto mode (detect_verification_mode returned None): LLM decides once
            if mode is None:
                try:
                    self.log.info("Auto mode: LLM is inspecting project to decide verification mode...", phase="Stage5")
                    mode = self._llm.decide_verification_mode(
                        project_path=str(self.config.project_path),
                        language=self.config.language,
                    )
                    self.log.info(f"Auto mode: LLM decided to use '{mode}' mode", phase="Stage5")
                except Exception as e:
                    self.log.warn(f"LLM mode decision failed, falling back to sandbox: {e}", phase="Stage5")
                    mode = "sandbox"

            # Extract LLM's reasoning and preferred_image from ModeDecider
            mode_reasoning = getattr(self._llm, '_mode_reasoning', None) or ''
            preferred_image = getattr(self._llm, '_preferred_image', None)
            reason = {"mode": mode, "reasoning": mode_reasoning, "preferred_image": preferred_image}

        if self.config.stage5_dir.exists():
            shutil.rmtree(self.config.stage5_dir)
            self.log.info("Cleaned stage5_verify/ for fresh verification", phase="Stage5")

        self._verification_mode = mode
        self._verification_reason = reason
        self.log.info(
            f"Verification mode: {mode} ({reason.get('reasoning', '')})",
            phase="Stage5",
        )


        # ── Load chains from Stage 4's index (poc_plans.json) ────
        poc_plans_path = self.config.stage4_dir / "poc_plans.json"
        if not poc_plans_path.exists():
            self.log.info("No Stage 4 poc_plans.json found; nothing to verify", phase="Stage5")
            return

        with open(poc_plans_path) as f:
            poc_plans = json.load(f)

        # Filter to vulnerable chains only, sorted by priority
        vulnerable_plans = [
            p for p in poc_plans
            if p.get("is_vulnerable") and p.get("verification_priority", 0) > 0
        ]
        vulnerable_plans.sort(key=lambda p: -p.get("verification_priority", 0))

        if not vulnerable_plans:
            self.log.info("No vulnerable chains to verify", phase="Stage5")
            return

        if top_n is not None and top_n >= 0 and len(vulnerable_plans) > top_n:
            self.log.info(
                f"Limiting verification to top {top_n} of {len(vulnerable_plans)} chains",
                phase="Stage5",
            )
            vulnerable_plans = vulnerable_plans[:top_n]

        all_chains = self.state.load_chains()
        chain_map = {c.id: c for c in all_chains}

        existing_verifications = self.state.load_verifications()
        verified_ids = {v.chain_id for v in existing_verifications if v.success}

        # Track results for report generation
        verify_results: dict[str, dict] = {}
        setup_results: dict[str, dict] = {}
        container_infos: dict[str, dict] = {}
        all_chain_records: list[ChainRecord] = []
        env_records: list[VerificationEnvironmentRecord] = []
        shared_setup_result: dict | None = None
        shared_setup_owner_id: str | None = None
        shared_setup_chain_ids: list[str] = []

        for plan in vulnerable_plans:
            chain_id = plan.get("chain_id", "")
            chain = chain_map.get(chain_id)

            if not chain:
                self.log.warn(f"Chain {chain_id} not found in chains.json", phase="Stage5")
                continue

            all_chain_records.append(chain)

            if chain_id in verified_ids:
                # ── Reconstruct verify_result from saved state for artifact generation ──
                chain_v_records = [
                    v for v in existing_verifications
                    if v.chain_id == chain_id
                ]
                attempt_details = []
                for v in chain_v_records:
                    attempt_details.append({
                        "attempt": v.attempt,
                        "success": v.success,
                        "status_code": 200 if v.success else 0,
                        "output": v.output,
                        "error": v.error,
                        "poc_used": v.poc_adjusted if v.poc_adjusted else None,
                    })
                success = any(v.success for v in chain_v_records)
                verify_results[chain_id] = {
                    "vulnerability_confirmed": success,
                    "attempt_details": attempt_details,
                    "control_events": [],
                    "confidence": 1.0 if success else 0.0,
                    "chain_status": "verified" if success else "failed",
                    "evidence": chain_v_records[-1].output if chain_v_records else "",
                }
                # Minimal setup_result to pass the post-loop check below
                setup_results[chain_id] = {"success": True}
                candidate_env = container_infos.get(chain_id)
                if not candidate_env:
                    saved_envs = self.state.load_verification_environments()
                    for env in saved_envs:
                        if env.chain_id == chain_id:
                            container_infos[chain_id] = env.to_dict()
                            break
                
                self.log.info(f"Chain {chain_id} already verified, skipping", phase="Stage5")
                continue

            # ── Read per-chain Stage 4 report for LLM context ─────
            report_file = plan.get("report_file", "")
            report_path = self.config.workspace_dir / report_file if report_file else None
            chain_report = ""
            if report_path and report_path.exists():
                chain_report = report_path.read_text(
                    encoding="utf-8", errors="replace")
            if chain_report:
                self.log.debug(f"Loaded report for chain {chain_id} ({len(chain_report)} chars)", phase="Stage5")
            verification_context = build_compact_stage5_context(
                chain=chain,
                plan=plan,
                stage4_report=chain_report,
                project_path=self.config.project_path,
            )
            self.log.info(
                f"Stage5 context for chain {chain_id}: "
                f"{len(verification_context)} chars of report + enrichments",
                phase="Stage5",
            )
            chain_data = chain.to_dict()
            chain_data["allowed_verification_routes"] = (
                _extract_allowed_verification_routes(self.config.project_path, chain)
            )
            chain_data["endpoint_hints"] = _make_endpoint_hints(
                chain, self.config.project_path,
            )

            # ── Phase 1: Setup ────────────────────────────────────
            if shared_setup_result and shared_setup_result.get("success"):
                setup_result = {
                    **shared_setup_result,
                    "shared": True,
                }
                self.log.info(
                    f"Chain {chain_id}: Reusing setup from chain "
                    f"{shared_setup_owner_id}",
                    phase="Stage5",
                )
            else:
                self.log.info(f"Chain {chain_id}: Phase 1 (Setup)...", phase="Stage5")
                try:
                    setup_result = self._llm.run_setup(
                        chain_data=chain_data,
                        project_info={
                            "path": str(self.config.project_path),
                            "language": self.config.language,
                            "mode": mode,
                            "sandbox_image": self.config.sandbox_image,
                            "preferred_image": preferred_image,
                        },
                        env_mgr=self._env_mgr,
                        mode=mode,
                        sandbox_image=self.config.sandbox_image,

                        max_turns=self.config.setup_max_turns,
                        timeout=self.config.setup_timeout,
                        chain_report=verification_context,
                    )
                except RuntimeError as e:
                    self.log.error(f"Chain {chain_id}: LLM setup failed — {e}", phase="Stage5")
                    setup_result = {"success": False, "error": str(e)}
                    setup_results[chain_id] = setup_result
                    verify_results[chain_id] = self._failure_verify_result(
                        "setup_failed", str(e),
                    )
                    self._record_failed_chain(chain, "setup_failed", str(e))
                    self.log.error(
                        f"Chain {chain_id}: Setup failure is fatal. Aborting Stage 5.",
                        phase="Stage5",
                    )
                    # Stop shared container if one exists
                    if shared_setup_owner_id and shared_setup_result:
                        try:
                            _stopped = self._env_mgr.stop_container(shared_setup_owner_id)
                        except Exception:
                            _stopped = {}
                        for _sc_id in shared_setup_chain_ids:
                            container_infos[_sc_id] = self._container_info_for_chain(
                                _stopped or shared_setup_result or {}, _sc_id,
                            )
                    # Write aggregate output with whatever was collected
                    self._write_aggregate_outputs(
                        all_chain_records, verify_results, container_infos,
                        mode, env_records,
                    )
                    return

                if setup_result.get("success"):
                    shared_setup_result = setup_result
                    shared_setup_owner_id = chain_id

            setup_results[chain_id] = setup_result

            if not setup_result.get("success"):
                error = setup_result.get("error", "Setup failed")
                self.log.warn(
                    f"Chain {chain_id}: Setup failed — {error}",
                    phase="Stage5",
                )
                verify_results[chain_id] = self._failure_verify_result(
                    "setup_failed", error,
                )
                self._record_failed_chain(chain, "setup_failed", error)
                self.log.error(
                    f"Chain {chain_id}: Setup failure is fatal. Aborting Stage 5.",
                    phase="Stage5",
                )
                # Stop shared container if one exists
                if shared_setup_owner_id and shared_setup_result:
                    try:
                        _stopped = self._env_mgr.stop_container(shared_setup_owner_id)
                    except Exception:
                        _stopped = {}
                    for _sc_id in shared_setup_chain_ids:
                        container_infos[_sc_id] = self._container_info_for_chain(
                            _stopped or shared_setup_result or {}, _sc_id,
                        )
                # Write aggregate output with whatever was collected
                self._write_aggregate_outputs(
                    all_chain_records, verify_results, container_infos,
                    mode, env_records,
                )
                return

            shared_setup_chain_ids.append(chain_id)

            # ── Phase 2: Verify ────────────────────────────────────
            self.log.info(f"Chain {chain_id}: Phase 2 (Verify)...", phase="Stage5")
            try:
                verify_result = self._llm.run_verify(
                    chain_data=chain_data,
                    project_info={
                    "path": str(self.config.project_path),
                    "language": self.config.language,
                    "mode": mode,
                    "sandbox_image": self.config.sandbox_image,
                    "preferred_image": preferred_image,
                },
                    env_mgr=self._env_mgr,
                    setup_result=setup_result,
                    max_attempts=self.config.max_verification_attempts,
                    max_turns=self.config.verify_max_turns,
                    timeout=self.config.verification_timeout,
                chain_report=verification_context,
            )
            except RuntimeError as e:
                self.log.error(f"Chain {chain_id}: LLM verify failed — {e}", phase="Stage5")
                verify_results[chain_id] = self._failure_verify_result(
                    "verify_failed", str(e),
                )
                self._record_failed_chain(chain, "verify_failed", str(e))
                continue

            verify_results[chain_id] = verify_result

            self._persist_attempts(chain, verify_result)

            chain.status = verify_result.get("chain_status", "failed")
            self.state.save_chains(all_chains)

            # Write per-chain artifacts immediately after verification
            _enclosing_decls = self.state.load_enclosing_decls()
            _ci = self._container_info_for_chain(setup_result or {}, chain_id)
            container_infos[chain_id] = _ci
            _chain_dir = self.config.stage5_dir / "chains" / chain_id
            write_chain_artifacts(
                chain_dir=_chain_dir,
                chain=chain,
                project_path=self.config.project_path,
                enclosing_decls=_enclosing_decls,
                verify_result=verify_result or {},
                setup_result=setup_result or {},
                container_info=_ci,
                llm_reviewer=self._llm,
                review_max_iterations=self.config.report_review_iterations,
            )
            _env_source = {**(setup_result or {}), **_ci}
            env_records.append(self._build_env_record(
                chain_id,
                _env_source,
                mode,
                verify_result.get("chain_status", chain.status),
            ))
            self.log.info(
                f"Chain {chain_id}: vulnerability report written "
                f"({_chain_dir})",
                phase="Stage5",
            )

            self.log.info(
                f"Chain {chain_id}: vuln_confirmed={verify_result.get('vulnerability_confirmed', False)}, chain_status={verify_result.get('chain_status', '?')}, "
                f"({len(verify_result.get('attempt_details', []))} attempts, "
                f"confidence={verify_result.get('confidence', 0.0):.2f})",
                phase="Stage5",
            )

        stopped_shared_info: dict = {}
        if shared_setup_owner_id and shared_setup_result:
            stopped_shared_info = self._env_mgr.stop_container(shared_setup_owner_id)
            if not stopped_shared_info:
                stopped_shared_info = self._env_mgr.get_container_info(shared_setup_owner_id)
            if not stopped_shared_info:
                stopped_shared_info = shared_setup_result

        for chain_id in shared_setup_chain_ids:
            container_infos[chain_id] = self._container_info_for_chain(
                stopped_shared_info or shared_setup_result or {},
                chain_id,
            )



        self._write_aggregate_outputs(
            all_chain_records, verify_results, container_infos,
            mode, env_records,
        )


    def _persist_attempts(self, chain: ChainRecord, verify_result: dict) -> None:
        """Persist verification attempt records with full evidence."""
        evidence_text = verify_result.get("evidence", "") or ""
        for att in verify_result.get("attempt_details", []):
            attempt_num = att.get("attempt", 0)
            att_success = att.get("success", False)
            output = str(att.get("output", "") or "")
            error = str(att.get("error", "") or "")
            status_code = att.get("status_code", 0)
            if att.get("source") == "control_event":
                poc_adjusted = str(att.get("command", {}))
            else:
                poc_adjusted = str(att.get("poc_used", {})) if att_success else None

            # Extract PoC method/url from poc_used for evidence
            poc_used = att.get("poc_used", {}) or {}
            if isinstance(poc_used, dict):
                poc_method = poc_used.get("method", "GET")
                poc_url = poc_used.get("url", "") or poc_used.get("endpoint", "/")
            else:
                poc_method = "GET"
                poc_url = str(poc_used)

            record = VerificationRecord(
                chain_id=chain.id,
                attempt=attempt_num,
                success=att_success,
                output=output,
                error=error,
                poc_adjusted=poc_adjusted,
                evidence=evidence_text,
                status_code=status_code,
                poc_method=poc_method,
                poc_url=poc_url,
            )
            self.state.save_verifications(
                self.state.load_verifications() + [record],
            )

            # verification_log data is consolidated into verifications.json

    def _record_failed_chain(
        self, chain: ChainRecord, status: str, error: str,
    ) -> None:
        """Mark a chain as failed without verification."""
        chain.status = status
        records = self.state.load_chains()
        for record in records:
            if record.id == chain.id:
                record.status = status
                break
        self.state.save_chains(records)

        record = VerificationRecord(
            chain_id=chain.id,
            attempt=0,
            success=False,
            output="",
            error=error,
        )
        self.state.save_verifications(
            self.state.load_verifications() + [record],
        )

    @staticmethod
    def _failure_verify_result(status: str, error: str) -> dict:
        """Build a verification-shaped result for setup/verify failures."""
        return {
            "vulnerability_confirmed": False,
            "chain_status": status,
            "confidence": 0.0,
            "evidence": error,
            "error": error,
            "attempt_details": [],
            "control_events": [],
        }

    @staticmethod
    def _container_info_for_chain(container_info: dict, chain_id: str) -> dict:
        """Copy shared container metadata while keeping per-chain commands."""
        info = dict(container_info or {})
        info["chain_id"] = chain_id
        container_name = info.get("container_name") or info.get("container_id") or ""
        if container_name and not info.get("resume_command"):
            info["resume_command"] = f"docker start {container_name}"
        info["poc_command"] = f"python3 chains/{chain_id}/poc.py"
        return info

    def _build_env_record(
        self, chain_id: str, setup_result: dict, mode: str, status: str,
    ) -> VerificationEnvironmentRecord:
        """Build an environment record for persistence."""
        container_id = setup_result.get("container_id")
        container_name = setup_result.get("container_name")
        resume_cmd = (
            f"docker start {container_name}"
            if container_name and container_id else ""
        )
        resume_cmd = setup_result.get("resume_command") or resume_cmd
        return VerificationEnvironmentRecord(
            chain_id=chain_id,
            container_id=container_id,
            container_name=container_name,
            image=setup_result.get("image", self.config.sandbox_image),
            ports=setup_result.get("ports", {}),
            volumes=setup_result.get("volumes", []),
            verification_mode=mode,
            started_at=setup_result.get("started_at", ""),
            stopped_at=setup_result.get("stopped_at", ""),
            resume_command=resume_cmd,
            poc_command=setup_result.get("poc_command", f"python3 chains/{chain_id}/poc.py"),
        )

    def _write_aggregate_outputs(
        self,
        chains: list[ChainRecord],
        verify_results: dict[str, dict],
        container_infos: dict[str, dict],
        mode: str,
        env_records: list[VerificationEnvironmentRecord],
    ) -> None:
        """Write all aggregate output artefacts."""
        stage5_dir = self.config.stage5_dir
        stage5_dir.mkdir(parents=True, exist_ok=True)

        self.state.save_verification_environments(env_records)

        _mode_info = self._verification_reason if hasattr(self, "_verification_reason") else {}
        (stage5_dir / "config.json").write_text(
            json.dumps({
                "verification_mode": mode,
                "mode_reasoning": _mode_info.get("reasoning", ""),
                "sandbox_image": self.config.sandbox_image,
                "verification_image": getattr(self.config, 'verification_image', None),
                "max_verification_attempts": self.config.max_verification_attempts,
                "setup_attempts": self.config.setup_attempts,
                "setup_timeout": self.config.setup_timeout,
                "verification_timeout": self.config.verification_timeout,
                "preserve_containers": self.config.preserve_containers,
            }, indent=2),
        )

        # ── Final Report (polished human-readable) ───────────────
        final = build_final_report(
            chains=chains,
            cwe_id=self.config.cwe_id,
            project_name=self.config.project_path.name,
            mode=mode,
            sandbox_image=(getattr(self.config, 'verification_image', None)
                          or self.config.sandbox_image),
            run_id=self.config.run_id or "",
            verify_results=verify_results,
            container_infos=container_infos,
        )
        (stage5_dir / "report_idx.md").write_text(final)
        self.log.info(
            f"Final report written to {stage5_dir / 'verification_report.md'}",
            phase="Stage5",
        )

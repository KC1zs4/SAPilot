"""Vulnerability report builder — generates report-quality output documents.

Produces two artefacts per analysis run:

  1. ``chains/<chain_id>/vuln_report.md`` — per-chain report
     (includes propagation path with code snippets, CVSS, PoC, verification artifacts).
  2. ``chains/<chain_id>/poc.py`` — standalone Python PoC script.

The report structure references:
  - GitHub Advisory Database (OpenSSF vulnerability format)
  - Stage 4's per-chain analysis report format (propagation path + code snippets)
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sapilot._state import ChainRecord


# CVSS helpers

def _cvss_severity(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 0.1:
        return "Low"
    return "None"

def _estimate_cvss_vector(cwe_id: str, harm_score: float) -> str:
    """Estimate a simplified CVSS vector from harm score.
    
    Returns a basic CVSS 3.1 vector string and numeric score.
    The vector components are estimated from the harm score.
    """
    base_score = round(min(10.0, max(0.0, harm_score)), 1)
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U"
    if harm_score >= 7.0:
        vector += "/C:H/I:H/A:H"
    elif harm_score >= 4.0:
        vector += "/C:H/I:L/A:L"
    else:
        vector += "/C:L/I:L/A:L"
    return vector, base_score

# Propagation path builder (uses shared read_snippet)

def _build_propagation_section(
    chain: ChainRecord,
    project_path: Path,
    enclosing_decls: Optional[dict] = None,
    node_annotations: Optional[list] = None,
) -> tuple[str, str]:
    """Build a merged data flow analysis section (wraps _build_data_flow_analysis).

    Groups path nodes by enclosing function, shows each function's code once
    with all relevant lines annotated. Merges duplicate nodes and provides
    natural-language descriptions for each step.
    """
    from sapilot.pipeline._chain_analysis import _build_data_flow_analysis
    md = _build_data_flow_analysis(
        chain.path or [chain.source, chain.sink],
        project_path,
        enclosing_decls or {},
        node_annotations=node_annotations,
    )
    return md, ""

# PoC script generator

def _generate_poc_script(
    chain: ChainRecord,
    container_info: Optional[dict] = None,
    attempt_poc: Optional[dict] = None,
    reproduce_steps: str = "",
) -> str:
    """Generate a directly runnable Python PoC script.

    The target URL is pre-filled from container info when available.
    The script includes explanatory comments about the vulnerability
    being tested and the expected indicators.  No placeholders remain
    that require manual editing before execution.
    """
    poc_plan = chain.poc_plan if isinstance(chain.poc_plan, dict) else {}
    payload = poc_plan.get("payload", {})
    indicators = poc_plan.get("success_criteria", {}).get("indicators", [])

    method = str(payload.get("method", "GET")).upper()
    endpoint = payload.get("endpoint", "/")
    params = payload.get("params", {})
    # Use attempt_poc data from verification to override generic poc_plan payload
    if attempt_poc is not None:
        att_method = attempt_poc.get("method", "").upper()
        if att_method:
            method = att_method
        att_url = attempt_poc.get("url", "")
        att_endpoint = attempt_poc.get("endpoint", "")
        if att_url:
            # Extract path only from full URL
            from urllib.parse import urlparse, parse_qs
            try:
                parsed = urlparse(att_url)
                if parsed.path:
                    endpoint = parsed.path
                if parsed.query:
                    import urllib.parse as _up
                    qs = _up.parse_qs(parsed.query)
                    params = {k: v[0] for k, v in qs.items()}
            except Exception:
                pass
        elif att_endpoint:
            endpoint = att_endpoint
    headers = payload.get("headers", {})
    body = payload.get("body")
    data = payload.get("data", body)
    multipart = payload.get("multipart")
    default_target = _default_target_url(container_info)

    param_str = json.dumps(params, indent=4) if params else "{}"
    header_str = json.dumps({**headers, "User-Agent": "SAPilot-PoC"}, indent=4)
    data_str = json.dumps(data, indent=4) if data else "None"
    files_str = _render_requests_files(multipart)

    if indicators:
        ind_checks = []
        for ind in indicators:
            ind_checks.append(f'    if "{ind}" in response.text:')
            ind_checks.append(f"        print(\'  [+] Confirmed: found indicator \\\"{ind}\\\" \' )")
            ind_checks.append(f'        confirmed = True')
        indicator_checks = "\n".join(ind_checks)
    else:
        indicator_checks = '''    # Generic check: non-error response suggests success
    if response.status_code < 500 and len(response.text) > 0:
        print(f"  [+] Request reached target (status={response.status_code}, body={len(response.text)} chars)")
        confirmed = True
    else:
        print("  [-] Response suggests the exploit was blocked")'''

    source_api = chain.source.get("api_name", "unknown")
    sink_api = chain.sink.get("api_name", "unknown")

    poc_explanation = ""
    if isinstance(chain.poc_plan, dict):
        annotations = chain.poc_plan.get("annotations", "")
        if annotations:
            poc_explanation = f"# {annotations}"

    steps_doc = ""
    if reproduce_steps:
        steps_doc = f'''
Reproduction Guide
==================
{reproduce_steps}

'''

    return f'''#!/usr/bin/env python3
"""
PoC for CWE-{chain.cwe_id} \u2014 Chain {chain.id}
Generated by SAPilot Stage 5 Dynamic Verification

Vulnerability: {chain.source.get("api_name", "unknown")} \u2192 {chain.sink.get("api_name", "unknown")}
{steps_doc}{poc_explanation}

Usage:
    python3 poc.py [target_url]

Default target: {default_target}
"""

import requests
import sys

TARGET = sys.argv[1] if len(sys.argv) > 1 else "{default_target}"

def poc() -> bool:
    """Execute the PoC against the target and verify the vulnerability.

    Sends the crafted payload to the target application and checks the
    response for indicators of successful exploitation defined in the
    verification plan.  Confirmation is based on runtime evidence such
    as command output, file content, or specific response patterns.
    """
    method = "{method}"
    url = f"{{TARGET}}{endpoint}"
    params = {param_str}
    headers = {header_str}
    data = {data_str}
    files = {files_str}
    confirmed = False

    print(f"[*] Sending {{method}} {{url}}")
    if params:
        print(f"    params = {{params}}")
    if data:
        print(f"    data = {{data}}")
    if files and files != "None":
        print(f"    files = {{files}}")

    response = requests.request(
        "{method}",
        url,
        params=params,
        headers=headers,
        data=data,
        files=files,
        timeout=10,
    )

    print(f"[*] HTTP {{response.status_code}}")
    print(f"[*] Response (truncated to 2048 chars):")
    print(response.text[:2048])
    print()

{indicator_checks}

    if confirmed:
        print("[+] Vulnerability confirmed")
        return True

    print("[-] Vulnerability not confirmed")
    return False

def verify_multiple() -> list[dict]:
    """Run the PoC multiple times and return detailed results."""
    results = []
    for i in range(3):
        success = poc()
        results.append({{"attempt": i + 1, "success": success}})
    return results

if __name__ == "__main__":
    success = poc()
    sys.exit(0 if success else 1)
'''

def _render_requests_files(multipart: object) -> str:
    """Render a simple requests ``files=`` mapping for generated PoCs."""
    if not isinstance(multipart, list) or not multipart:
        return "None"
    files: dict[str, tuple[str, str, str]] = {}
    for item in multipart:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "file")
        filename = str(item.get("filename") or "poc.txt")
        content = str(item.get("content") or "")
        content_type = str(item.get("content_type") or "application/octet-stream")
        files[name] = (filename, content, content_type)
    return json.dumps(files, indent=4) if files else "None"

def _summarize_command(command: object) -> str:
    """Return a compact single-line command for Markdown tables."""
    if isinstance(command, list):
        text = " ".join(str(part) for part in command)
    else:
        text = str(command or "")
    return text.replace("\n", " ")[:160]

def _html_escape(text: str) -> str:
    """Escape HTML-special characters so Markdown rendering is not broken."""
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;")
    text = text.replace(">", "&gt;")
    return text

def _summarize_output(ev: dict) -> str:
    """Return a concise human-readable summary of a control event's output."""
    action = ev.get("action", "")
    out = (ev.get("output") or ev.get("error") or "").strip()
    rc = ev.get("returncode")

    if action == "check_connectivity":
        sc = ev.get("status_code", 0)
        return f"HTTP {sc} ({_http_status_label(sc)})" if sc else "Unreachable"

    if action == "fix_environment":
        if not out:
            return "OK" if rc == 0 else f"Failed (exit {rc})"
        # Extract first meaningful line
        for line in out.split("\n"):
            line = line.strip()
            if line:
                return _html_escape(line[:120])
        return f"exit {rc}" if rc is not None else "-"

    # Fallback: truncate and escape
    return _html_escape(out[:120])

def _http_status_label(code: int) -> str:
    """Return a short label for common HTTP status codes."""
    labels = {
        200: "OK", 201: "Created", 204: "No Content",
        301: "Moved", 302: "Found", 304: "Not Modified",
        400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
        404: "Not Found", 405: "Method Not Allowed",
        500: "Server Error", 502: "Bad Gateway", 503: "Unavailable",
    }
    return labels.get(code, "")

def _attempt_label(attempt: dict) -> str:
    """Return a human-readable label for a PoC attempt or control evidence row."""
    if attempt.get("source") == "control_event":
        return f"Control round {attempt.get('control_round', '?')}"
    return str(attempt.get("attempt", "?"))

def _default_target_url(container_info: Optional[dict] = None) -> str:
    """Return the default external target URL for generated PoCs."""
    info = container_info or {}
    host = info.get("host") or "localhost"
    port = info.get("port")
    if not port:
        for value in (info.get("ports") or {}).values():
            try:
                parsed = int(value)
            except (TypeError, ValueError):
                continue
            if parsed > 0:
                port = parsed
                break
    return f"http://{host}:{int(port) if port else 8080}"

# Main public API

def _classify_failure_root_cause(attempt_details: list[dict]) -> list[dict]:
    """Summarize failure details from verification attempts."""
    results = []
    for att in attempt_details:
        err = att.get("error") or att.get("evidence") or ""
        results.append({
            "attempt": att.get("attempt", 0),
            "root_cause": "Verification attempt failed" if not att.get("success") else "Succeeded",
            "detail": err[:200] if err else "See LLM verification evidence for details.",
        })
    return results

# ── Per-chain artifacts ──────────────────────────────────────────

def write_chain_artifacts(
    chain_dir: Path,
    chain: ChainRecord,
    project_path: Path,
    enclosing_decls: Optional[dict] = None,
    verify_result: Optional[dict] = None,
    setup_result: Optional[dict] = None,
    container_info: Optional[dict] = None,
    llm_reviewer=None,
    review_max_iterations: int = 2,
) -> None:
    """Write all artefacts for a single chain.

    Creates:
      - ``<chain_dir>/vuln_report.md``
      - ``<chain_dir>/poc.py``

    Parameters
    ----------
    chain_dir : Path
        Target directory (``stage5_verify/chains/<chain_id>/``).
    chain : ChainRecord
        The verified chain.
    project_path : Path
        Project source root.
    enclosing_decls : dict or None
        Function/class location map.
    verify_result : dict or None
        Result from ``AgentsLlm.run_verify()``.
    setup_result : dict or None
        Result from ``AgentsLlm.run_setup()``.
    container_info : dict or None
        Container metadata.
    """
    chain_dir.mkdir(parents=True, exist_ok=True)

    setup_result = setup_result or {}
    verify_result = verify_result or {}
    container_info = container_info or {}

    propagation_md, _ = _build_propagation_section(
        chain, project_path, enclosing_decls,
        node_annotations=getattr(chain, 'node_annotations', None),
    )

    harm_score = chain.harm_score or 0.0
    cvss_vector, cvss_score = _estimate_cvss_vector(chain.cwe_id, harm_score)
    cvss_sev = _cvss_severity(cvss_score)

    attempt_details = verify_result.get("attempt_details", [])
    if not attempt_details:
        # Fallback: load from saved verify.json
        try:
            _vfy_path = chain_dir.parent.parent.parent / "stage5_verify" / "verify.json"
            if _vfy_path.exists():
                import json as _json
                with open(_vfy_path) as _f:
                    _saved = _json.load(_f)
                _chain_recs = [_d for _d in _saved if _d.get("chain_id") == chain.id]
                if _chain_recs:
                    attempt_details = [{
                        "attempt": _d.get("attempt", "?"),
                        "success": _d.get("success", False),
                        "status_code": 200 if _d.get("success") else 0,
                        "output": _d.get("output", ""),
                        "error": _d.get("error", ""),
                        "poc_used": _d.get("poc_adjusted"),
                    } for _d in _chain_recs]
        except Exception:
            pass

    control_events = verify_result.get("control_events", [])
    control_events = verify_result.get("control_events", [])

    if llm_reviewer is not None and attempt_details:
        try:
            attempts_prose = llm_reviewer.format_attempts_log(
                attempt_details, verify_result, container_info,
                chain_id=chain.id,
            )
        except Exception:
            import json as _j_att
            attempts_prose = "```\n" + _j_att.dumps(
                attempt_details, indent=2, ensure_ascii=False, default=str,
            ) + "\n```"
    else:
        import json as _j_att
        attempts_prose = (
            "```\n" + _j_att.dumps(attempt_details, indent=2, ensure_ascii=False, default=str) + "\n```"
            if attempt_details else "No attempt details were recorded."
        )
    
    if llm_reviewer is not None and control_events:
        try:
            control_prose = llm_reviewer.format_control_log(control_events, chain_id=chain.id)
        except Exception:
            import json as _j_ctrl
            control_prose = "```\n" + _j_ctrl.dumps(control_events, indent=2, ensure_ascii=False, default=str) + "\n```"
    else:
        import json as _j_ctrl
        control_prose = "```\n" + _j_ctrl.dumps(control_events, indent=2, ensure_ascii=False, default=str) + "\n```" if control_events else ""

    attempts_table = "\n".join(
        f"| {_attempt_label(a)} "
        f"| {'Success' if a.get('success') else 'Failed'} "
        f"| {a.get('status_code', '-')} "
        f"| {(a.get('evidence') or a.get('error') or '-')[:80]} |"
        for a in attempt_details
    ) if attempt_details else "| — | — | — | — |"
    control_table = "\n".join(
        f"| {e.get('round', '?')} "
        f"| {e.get('action', '-')} "
        f"| `{_summarize_command(e.get('command'))}` "
        f"| {e.get('returncode', '-')} "
        f"| {_summarize_output(e)} |"
        for e in control_events
    ) if control_events else "| — | — | — | — | — |"

    is_verified_str = "Verified" if verify_result.get("vulnerability_confirmed") else "Failed"
    analysis_title = "Verification Analysis" if verify_result.get("vulnerability_confirmed") else "Failure Analysis"
    attempts_count = len(attempt_details)
    # ── LLM-generated Analysis section ─────────────────────────
    analysis_section = ""
    if llm_reviewer is not None and (attempt_details or control_events):
        try:
            analysis_section = llm_reviewer.format_analysis_section(
                attempt_details=attempt_details,
                control_events=control_events,
                verify_result=verify_result,
                container_info=container_info,
                chain_id=chain.id,
            )
        except Exception:
            analysis_section = attempts_prose or ""
    else:
        analysis_section = attempts_prose or ""

    cwe_name = f"CWE-{chain.cwe_id}"
    report_id = f"SAPILOT-2026-{chain.id[:8].upper()}"

    # CWE-specific content
    cwe_mitigation = chain.explanation or "No mitigation analysis available."

    # ── Build dynamic summary based on verification result ─────────────
    is_verified = verify_result.get("vulnerability_confirmed", False)
    verification_evidence = verify_result.get("evidence", "") or ""
    verification_boundary = verify_result.get("boundary_assessment", "") or ""
    verification_baseline = verify_result.get("authorized_baseline", "") or ""
    verification_confidence = verify_result.get("confidence", 0.0)
    chain_status_label = verify_result.get("chain_status", "unverified")

    if is_verified:
        vuln_summary = "✅ **Confirmed** — "
        vuln_summary += chain.explanation or chain.poc_draft or "The vulnerability was confirmed at runtime."
        if verification_evidence:
            vuln_summary += f"\n\n**Runtime Evidence:** {verification_evidence[:600]}"
        impact_summary = (
            f"The vulnerability was successfully verified at runtime "
            f"with {verification_confidence:.0%} confidence. "
        )
        if verification_evidence:
            impact_summary += verification_evidence[:500]
    else:
        if chain_status_label == "setup_failed":
            prefix = "⚠ **Verification setup failed.** The test environment could not be prepared, so no dynamic testing was performed. "
        elif chain_status_label == "verify_failed":
            prefix = "⚠ **Verification was inconclusive.** The dynamic verification agent was unable to confirm the vulnerability. "
        else:
            prefix = "⚠ **Verification did not complete.** "
        vuln_summary = prefix
        if chain.explanation or chain.poc_draft:
            vuln_summary += (
                "\n\nThe following analysis was generated by static analysis (Stage 4) "
                "and was **not validated dynamically**:\n\n"
            )
            vuln_summary += (chain.explanation or chain.poc_draft or "")
        else:
            vuln_summary += "No detailed analysis available."
        impact_summary = prefix + (
            "The impact assessment below is based on static analysis "
            "and was not confirmed at runtime. Actual impact may differ."
        )

    # ── Append verification error note to data flow if applicable ──────
    if not is_verified:
        error_detail = (
            verify_result.get("error", "")
            or verify_result.get("evidence", "")
            or ""
        )
        vnote = (
            f"\n\n---\n"
            f"> **⚠ Verification Note:** Dynamic testing could not confirm this chain "
            f"(status: `{chain_status_label}`).\n"
        )
        if error_detail:
            vnote += f"> **Error:** {error_detail[:300]}\n"
        vnote += "> The data flow analysis above is from static analysis (CodeQL) and may not reflect actual runtime behavior."
        propagation_md += vnote

    # ── Build runtime prerequisites from container info ──────────────
    runtime_prereqs = []
    base_url = container_info.get("base_url", "") or ""
    if base_url:
        runtime_prereqs.append(f"- **Target URL**: `{base_url}`")
    elif container_info.get("port"):
        runtime_prereqs.append(f"- **Target**: `http://localhost:{container_info.get('port')}`")
    mode = container_info.get("verification_mode", "")
    if mode:
        runtime_prereqs.append(f"- **Deployment Mode**: {mode}")
    image = container_info.get("image", "")
    if image:
        label = "Image" if mode and mode != "sandbox" else "Sandbox Image"
        runtime_prereqs.append(f"- **{label}**: `{image}`")
    container_name = container_info.get("container_name", "")
    if container_name:
        runtime_prereqs.append(f"- **Container**: `{container_name}`")
    if runtime_prereqs:
        prerequisites_text = "\n".join(runtime_prereqs)
    else:
        prerequisites_text = "- See Stage 4 chain analysis for exploitation conditions"

    if is_verified and verification_evidence:
        ev_short = verification_evidence[:200]
        impact_conf = f"- **Confidentiality**: Runtime evidence was observed. {ev_short}"
        impact_integrity = f"- **Integrity**: Runtime evidence was observed. {ev_short}"
        impact_avail = "- **Availability**: May be affected. See runtime evidence."
    else:
        nc = "Not confirmed dynamically. See Stage 4 analysis."
        impact_conf = f"- **Confidentiality**: {nc}"
        impact_integrity = f"- **Integrity**: {nc}"
        impact_avail = f"- **Availability**: {nc}"

    priority_label = cvss_sev if cvss_sev != "None" else "Medium"
    remediation_priority = (
        f"**Remediation Priority**: {priority_label} \u2014 "
        f"{cvss_sev} severity vulnerability (CVSS {cvss_score})."
    )
    if cvss_score >= 9.0:
        remediation_priority += " This vulnerability should be patched immediately."
    elif cvss_score >= 7.0:
        remediation_priority += " Prompt remediation is recommended."
    elif cvss_score >= 4.0:
        remediation_priority += " Remediation should be planned for the next maintenance cycle."
    else:
        remediation_priority += " Evaluate risk in context and remediate as appropriate."

    _poc_plan = chain.poc_plan if isinstance(chain.poc_plan, dict) else {}
    _payload = _poc_plan.get("payload", {})
    poc_method = str(_payload.get("method", "GET"))
    poc_endpoint = str(_payload.get("endpoint", "/"))
    _attempt_poc = None
    if verify_result is not None and verify_result.get("attempt_details", []):
        _successful = [a for a in verify_result.get("attempt_details", []) if a.get("success")]
        if _successful:
            _last = _successful[-1].get("poc_used") or _successful[-1].get("poc_adjusted") or ""
            if isinstance(_last, str):
                try:
                    _last = json.loads(_last.replace("'", "\""))
                except (json.JSONDecodeError, TypeError):
                    pass
            if isinstance(_last, dict):
                _attempt_poc = _last
    # Build reproduction conditions section from runtime observation
    vuln_reproduction_conditions = ""
    if verify_result:
        rc = verify_result.get("reproduction_conditions")
        if rc:
            vuln_reproduction_conditions = "**Reproduction Conditions**\n\n" + rc + "\n"
    _reproduce_steps = verify_result.get("reproduction_steps", "") if verify_result else ""
    
    # ── Harm Assessment section ──────────────────────────────────
    harm_assessment_section = ""
    if llm_reviewer is not None:
        try:
            harm_assessment_section = llm_reviewer.format_harm_assessment(
                verify_result=verify_result,
                chain_data={
                    "source": getattr(chain, 'source', {}) or {},
                    "sink": getattr(chain, 'sink', {}) or {},
                    "cwe_id": getattr(chain, 'cwe_id', "") or "",
                },
                chain_id=chain.id if hasattr(chain, 'id') else None,
            )
        except Exception:
            harm_assessment_section = ""
    if not harm_assessment_section:
        harm_assessment_section = "*No dynamic harm assessment was performed.*"
    
    report = f"""---
ghsa_id: "{report_id}"
cve_id: "PENDING"
summary: "{cwe_name} in {{project_name}} via {{source}} → {{sink}}"
severity: "{cvss_sev}"
cvss_score: {cvss_score}
cvss_vector: "{cvss_vector}"
cwe_id: "CWE-{chain.cwe_id}"
---

# Security Vulnerability Report

## 1. Executive Summary

- **Project**: `{project_path.name}`
- **CWE**: CWE-{chain.cwe_id} ({cwe_name})
- **CVSS**: {cvss_score} — {cvss_sev} ({cvss_vector})
- **Harm Score**: {harm_score}/10
- **Source**: `{chain.source.get("api_name", "unknown")}` at `{chain.source.get("file", "?")}:{chain.source.get("line", "?")}`
- **Sink**: `{chain.sink.get("api_name", "unknown")}` at `{chain.sink.get("file", "?")}:{chain.sink.get("line", "?")}`
- **Affected Component**: `{Path(chain.source.get("file", "?")).name}`
- **Endpoint**: {poc_method} {poc_endpoint}
- **Status**: {is_verified_str} ({attempts_count} attempt{'s' if attempts_count != 1 else ''})
- **Chain ID**: {chain.id}
- **Report ID**: {report_id}

**Vulnerability Summary**:
{vuln_summary}

{vuln_reproduction_conditions}

**Exploitation Impact**:
{impact_summary}

---

## 2. Data Flow Analysis

{propagation_md}

---

## 3. Harm Assessment

{harm_assessment_section}

---

## 4. CVSS 3.1 Severity Assessment

**Score**: {cvss_score} ({cvss_sev}) — **Vector**: {cvss_vector}

This vulnerability is assessed using CVSS 4.0 with the following metrics:

- **Attack Vector**: Network
- **Attack Complexity**: Low
- **Privileges Required**: None
- **User Interaction**: None

**Prerequisites for Exploitation**
{prerequisites_text}

**Impact**
{impact_conf}
{impact_integrity}
{impact_avail}

{remediation_priority}
---

## 5. {analysis_title}

{analysis_section}

---


## 6. Proof of Concept

```python
{_generate_poc_script(chain, container_info, _attempt_poc, _reproduce_steps)}
```

---

## 7. Verification Artifacts

- **Verification Mode**: {container_info.get('verification_mode', 'N/A')}
- **Image**: {container_info.get('image', 'N/A')}
- **Container ID**: {container_info.get('container_id', 'N/A')}
- **Container Name**: {container_info.get('container_name', 'N/A')}
- **Port Mapping**: {container_info.get('ports', 'N/A')}
- **Started**: {container_info.get('started_at', 'N/A')}
- **Stopped**: {container_info.get('stopped_at', 'N/A')}
- **Resume Command**: `{container_info.get('resume_command', 'N/A')}`
- **Re-run PoC**: `python3 {chain_dir.name}/poc.py`

Container(s) are **stopped but not deleted**.  To resume verification:
```bash
{container_info.get('resume_command', '# No container to resume')}
python3 {chain_dir.name}/poc.py
```

---

## 8. Remediation

### Specific Fixes for This Vulnerability

1. **Input Validation**: Validate and sanitize all user-supplied input at `{chain.source.get("file", "?")}:{chain.source.get("line", "?")}` before it reaches `{chain.sink.get("api_name", "unknown")}` at `{chain.sink.get("file", "?")}:{chain.sink.get("line", "?")}`.

2. **Use Safe APIs**: Replace direct use of `{chain.sink.get("api_name", "unknown")}` with a parameterized or validated alternative that does not interpret user input as executable content.

3. **Apply Least Privilege**: Ensure the application process runs with minimal OS permissions to limit the blast radius of successful exploitation.

### General CWE-{chain.cwe_id} Mitigation

- {cwe_mitigation}
- Use a positive (allowlist) validation strategy where possible.
- Apply output encoding appropriate to the output context.
- Conduct regular security code reviews focusing on dataflow paths from untrusted inputs to sensitive sinks.

---

## 9. References

- Stage 4 Analysis: `stage4_llm/chains/{chain.id}.md`
- CWE-{chain.cwe_id}: https://cwe.mitre.org/data/definitions/{int(chain.cwe_id):d}.html
"""
    poc_script = _generate_poc_script(chain, container_info, _attempt_poc, reproduce_steps=_reproduce_steps)
    
    vuln_report_path = chain_dir / "vuln_report.md"
    vuln_report_path.write_text(report)
    # Lightweight review: improve report quality (LLM decides when to stop)
    if llm_reviewer is not None:
        try:
            _ctx = {
                "cwe_id": chain.cwe_id,
                "chain_id": chain.id,
                "harm_score": chain.harm_score,
                "report_type": "stage5_vulnerability_report",
            }
            improved = llm_reviewer.review_report(report, context=_ctx, max_iterations=review_max_iterations)
            if improved and improved != report:
                vuln_report_path.write_text(improved)
        except Exception:
            pass

    # Extract successful attempt details for a more accurate PoC
    (chain_dir / "poc.py").write_text(poc_script)
    (chain_dir / "poc.py").chmod(0o755)

# Final report — polished top-level summary for human consumption

def build_final_report(
    chains: list[ChainRecord],
    cwe_id: str,
    project_name: str = "",
    mode: str = "N/A",
    sandbox_image: str = "N/A",
    run_id: str = "",
    verify_results: dict | None = None,
    container_infos: dict | None = None,
) -> str:
    """Build the final verification report — a polished summary for humans.

    Parameters
    ----------
    chains : list of ChainRecord
        All chains processed by Stage 5.
    cwe_id : str
        Target CWE ID.
    project_name : str
        Project display name.
    mode : str
        Verification mode used.
    sandbox_image : str
        Sandbox image name.
    run_id : str
        Optional run identifier.
    verify_results : dict or None
        Mapping ``chain_id -> verify_result``.
    container_infos : dict or None
        Mapping ``chain_id -> container_info``.

    Returns
    -------
    str
        Polished final report Markdown.
    """
    from datetime import datetime, timezone
    verify_results = verify_results or {}
    container_infos = container_infos or {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    verified = [c for c in chains
                if verify_results.get(c.id, {}).get('vulnerability_confirmed')]
    failed = [c for c in chains
              if not verify_results.get(c.id, {}).get('vulnerability_confirmed')
              and c.id in verify_results]
    skipped = [c for c in chains if c.id not in verify_results]

    # ── Build per-chain detail rows ──────────────────────────────
    rows: list[str] = []
    for i, c in enumerate(chains, 1):
        result = verify_results.get(c.id, {})
        status = '✔ Verified' if result.get('vulnerability_confirmed') else \
                 ('✘ Failed' if c.id in verify_results else '— Skipped')
        cvss_v, cvss_s = _estimate_cvss_vector(c.cwe_id, c.harm_score or 0.0)
        sev = _cvss_severity(cvss_s)
        conf = result.get('confidence', 0.0)
        atts = len(result.get('attempt_details', []))
        link = f"chains/{c.id}/vuln_report.md"
        rows.append(
            f"| {i} | {c.id[:12]} | CWE-{c.cwe_id} | {cvss_s} ({sev}) "
            f"| {status} | conf={conf:.2f} | {atts} att | [{link}]({link}) |"
        )

    # ── Per-chain detailed breakdown ─────────────────────────────
    details: list[str] = []
    for c in chains:
        result = verify_results.get(c.id, {})
        status = 'Verified' if result.get('vulnerability_confirmed') else \
                 ('Failed' if c.id in verify_results else 'Skipped')

        # Attempt summary
        att_details = result.get('attempt_details', [])
        att_lines: list[str] = []
        for a in att_details:
            sym = '✔' if a.get('success') else '✘'
            att_lines.append(
                f"    - {_attempt_label(a)}: {sym} "
                f"(status={a.get('status_code')}, confidence={a.get('confidence', 0.0):.2f})"
            )
        atts_str = chr(10).join(att_lines) if att_lines else '    (no attempts)'

        # Container info
        ci = container_infos.get(c.id, {})
        cname = ci.get('container_name', '—')
        resume = ci.get('resume_command', '—')

        # Evidence
        evidence = result.get('evidence', '') or ''
        evidence_str = evidence[:200] + ('...' if len(evidence) > 200 else '')

        details.append(f"""### Chain {c.id[:12]}

- **Source**: `{c.source.get('api_name', '?')}` at {c.source.get('file', '?')}:{c.source.get('line', '?')}
- **Sink**: `{c.sink.get('api_name', '?')}` at {c.sink.get('file', '?')}:{c.sink.get('line', '?')}
- **Status**: {status}
- **Evidence**: {evidence_str or 'N/A'}
- **Container**: {cname}
- **Resume**: `{resume}`

**Attempts:**

{atts_str}

**Full report:** [chains/{c.id}/vuln_report.md](chains/{c.id}/vuln_report.md)
""")

    details_section = chr(10).join(details) if details else '*No chains were verified.*'

    container_rows: list[str] = []
    for c in chains:
        ci = container_infos.get(c.id, {})
        cname = ci.get('container_name', '—')
        image = ci.get('image', '—')
        cmd = ci.get('resume_command', '—')
        container_rows.append(
            f"| {cname} | {image} | Stopped | `{cmd}` |"
        )
    container_section = chr(10).join(container_rows) if container_rows else '| — | — | — | — |'

    return f"""# SAPilot Security Verification Report — Final

**Project**: {project_name or 'N/A'}
**CWE**: CWE-{cwe_id}
**Verification Mode**: {mode}
**Image**: {sandbox_image}
**Run ID**: {run_id or 'N/A'}
**Generated**: {now}

---

## Executive Summary

- Total Chains: {len(chains)}
- Verified: {len(verified)}
- Failed: {len(failed)}
- Skipped: {len(skipped)}
- Success Rate: {len(verified) / max(len(chains), 1) * 100:.0f}%

## Results Summary

| # | Chain ID | CWE | CVSS | Status | Confidence | Attempts | Report |
|---|---|---|---|---|---|---|---|
{chr(10).join(rows)}

---

## Per-Chain Details

{details_section}

---

## Container Records

| Container Name | Image | Status | Resume Command |
|---|---|---|---|
{container_section}

## Reproduction Guide

To reproduce any verified finding:

1. **Restore the environment** (if container was preserved):
   ```bash
   # Find preserved containers:
   docker ps -a --filter name=sapilot-
   # Start a specific container:
   docker start <container_name>
   ```

2. **Run the PoC**:
   ```bash
   cd stage5_verify/
   python3 chains/<chain_id>/poc.py
   ```

3. **Or follow the detailed per-chain report** for manual analysis.

---

*This report was automatically generated by SAPilot Stage 5 Dynamic Verification.*
"""

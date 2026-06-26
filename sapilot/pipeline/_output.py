"""PoC document generation — template-based Markdown output."""


def compute_priority(is_vulnerable, harm_score):
    """Compute verification priority from analysis result."""
    if not is_vulnerable:
        return 0, "None"
    if harm_score >= 7.0:
        return 100, "Critical"
    if harm_score >= 4.0:
        return 50, "High"
    return 25, "Medium"
_PER_CHAIN_TEMPLATE = """# Chain: {chain_id} — Vulnerability Analysis

**CWE**: CWE-{cwe_id} ({cwe_name})

**Priority**: [{priority_label}] (Score: {priority})

**Status**: Analyzed (not yet verified)

**Confidence**: {confidence_level}

---

## Summary

{chain_summary}

---

## Source

**API**: `{source_api}`

**File**: `{source_file}`, line {source_line}

## Sink

**API**: `{sink_api}`

**File**: `{sink_file}`, line {sink_line}

## Data Flow Analysis

{propagation_with_code}

## Analysis

- **Vulnerable**: {is_vulnerable_str}
- **Matches Target CWE**: {matches_target_cwe_str}
- **Observed Weakness**: {observed_weakness}
- **Harm Score**: {harm_score} / 10
- **Confidence Level**: {confidence_level}
- **Explanation**: {explanation}

{exploitation_prerequisites_section}
## Evidence Items

{evidence_items_section}

## Defenses Identified

{defenses_section}

## Bypass Analysis

{bypass_section}

## Reproducible PoC

{poc_text}

{poc_steps_section}
## Node Annotations

{node_annotations_section}
"""
def _format_natural_item(item, fallback_prefix: str = "") -> str:
    """Format a list item as natural language text.
    Handles both dict items (from LLM analysis) and plain strings.
    Dict keys vary between LLM calls, so this probes common patterns:
      - description → ``description`` (preferred for detail-rich LLM evidence)
      - file/line/description → ``file:line \u2014 description``
      - file_path/line/evidence → ``file_path:line \u2014 evidence``
      - type/location/description → ``location: description``
      - fallback: string representation
    """
    if not isinstance(item, dict):
        return str(item)

    desc = item.get("description") or item.get("evidence") or ""
    
    # If we have a rich description (multi-sentence), use it as-is
    # The LLM now generates detailed evidence text that includes code references
    if desc and len(desc) > 60:
        return desc
    
    file_or_path = item.get("file") or item.get("file_path") or ""
    line = item.get("line")
    loc = item.get("location") or ""
    
    # Evidence-style: file:line \u2014 description
    if file_or_path and line is not None and desc:
        return f"{file_or_path}:{line} \u2014 {desc}"
    # Evidence-style: file:line (without description)
    if file_or_path and line is not None:
        return f"{file_or_path}:{line}"
    # Evidence-style: file without line
    if file_or_path and desc:
        return f"{file_or_path} \u2014 {desc}"
    if file_or_path:
        return file_or_path
    # Defense-style: type/location/description  
    if loc and desc:
        return f"{loc}: {desc}"
    if desc:
        return desc
    if loc:
        return loc
    
    return str(item)
def generate_per_chain_report(chain, explanation="", priority=0, priority_label="None",
                                propagation_with_code="", 
                                node_annotations=None, evidence_items=None,
                                defenses_identified=None, bypass_analysis="",
                                chain_summary="", confidence_level="medium"):
    """Generate a per-chain vulnerability report with annotations."""
    cwe_name = "CWE-" + chain.cwe_id
    # Build path steps text from chain.path
    path_entries = []
    for j, p in enumerate(chain.path, start=1):
        msg = p.get("message", "")
        fname = p.get("file", "?")
        lnum = p.get("line", "?")
        if msg:
            path_entries.append(f"{j}. {fname}:{lnum} -- {msg}")
        else:
            path_entries.append(f"{j}. {fname}:{lnum}")
    path_steps_text = "\n".join(path_entries) if path_entries else "  (no path data)"
    if not propagation_with_code:
        propagation_with_code = path_steps_text
    # Evidence items
    evidence_items = evidence_items or []
    if evidence_items:
        evidence_section = "\n".join(f"- {_format_natural_item(item, 'evidence')}" for item in evidence_items)
    else:
        evidence_section = "_(no explicit evidence items)_"
    # Defenses
    defenses_identified = defenses_identified or []
    if defenses_identified:
        defenses_section = "\n".join(f"- {_format_natural_item(d, 'defense')}" for d in defenses_identified)
    else:
        defenses_section = "_(no defenses identified)_"
    # Bypass
    bypass_section = bypass_analysis or "_(no bypass analysis performed)_"
    # Node annotations
    node_annotations = node_annotations or []
    if node_annotations:
        ann_lines = []
        for ann in node_annotations:
            ann_fname = ann.get("file", "")
            ann_ln = ann.get("line", 0)
            node_type = ann.get("node_type", "intermediate").upper()
            ann_text = ann.get("annotation", "")
            ann_key = ann.get("is_key_node", False)
            key_mark = " [KEY NODE]" if ann_key else ""
            ann_lines.append(f"- **{node_type}** `{ann_fname}:{ann_ln}`{key_mark}: {ann_text}")
        node_ann_section = "\n".join(ann_lines)
    else:
        node_ann_section = "_(per-node annotations not available)_"
    poc_text = chain.poc_draft or "No PoC available."
    poc_plan = chain.poc_plan if isinstance(chain.poc_plan, dict) else {}
    payload = poc_plan.get("payload", {}) if poc_plan else {}
    if payload:
        poc_text += "\n\n### Structured PoC\n"
        poc_text += f"- **Method**: {payload.get(chr(109)+chr(101)+chr(116)+chr(104)+chr(111)+chr(100), chr(71)+chr(69)+chr(84))}\n"
        poc_text += f"- **Endpoint**: {payload.get(chr(101)+chr(110)+chr(100)+chr(112)+chr(111)+chr(105)+chr(110)+chr(116), chr(47))}\n"
        params = payload.get("params", {})
        if params:
            poc_text += f"- **Parameters**: `{params}`\n"
        indicators = poc_plan.get("success_criteria", {}).get("indicators", [])
        if indicators:
            poc_text += f"- **Expected Indicators**: `{" , ".join(indicators)}`\n"
    exploitation_prerequisites = getattr(chain, 'exploitation_prerequisites', None)
    exploitation_prerequisites_section = ""
    if exploitation_prerequisites and isinstance(exploitation_prerequisites, dict):
        desc = exploitation_prerequisites.get("description", "")
        if desc:
            exploitation_prerequisites_section = "**Exploitation Prerequisites**\n\n" + desc + "\n"
    poc_steps = getattr(chain, 'poc_steps', None)
    poc_steps_section = ""
    if poc_steps and isinstance(poc_steps, list):
        steps_text = "\n### Step-by-Step Exploitation Guide\n\n"
        for step in poc_steps:
            step_num = step.get("step", "?")
            action = step.get("action", "")
            detail = step.get("detail", "")
            expected = step.get("expected_outcome", "")
            if action or detail:
                steps_text += f"**Step {step_num}: {action}**\n\n"
                if detail:
                    steps_text += f"{detail}\n\n"
                if expected:
                    steps_text += f"> Expected outcome: {expected}\n\n"
        if steps_text.strip():
            poc_steps_section = steps_text
    is_vulnerable_str = "Yes" if chain.is_vulnerable else "No"
    if chain.matches_target_cwe is None:
        matches_target_cwe_str = "Unknown"
    else:
        matches_target_cwe_str = "Yes" if chain.matches_target_cwe else "No"
    observed_weakness = chain.observed_weakness or "unknown"
    # Enrich path-only summaries with the first sentence of explanation
    if chain_summary and explanation and len(chain_summary) < 200:
        path_markers = ('\\u2192', '->', '-->')
        if any(m in chain_summary for m in path_markers):
            first_sentence = explanation.split(".")[0].strip()
            if first_sentence and first_sentence not in chain_summary:
                chain_summary = first_sentence + "\n\n" + chain_summary
    
    return _PER_CHAIN_TEMPLATE.format(
        chain_id=chain.id, cwe_id=chain.cwe_id, cwe_name=cwe_name,
        priority_label=priority_label, priority=priority,
        confidence_level=confidence_level,
    
        chain_summary=chain_summary or "_(no summary provided)_",
        source_api=chain.source.get("api_name", "unknown"),
        source_file=chain.source.get("file", "?"),
        source_line=chain.source.get("line", "?"),
        sink_api=chain.sink.get("api_name", "unknown"),
        sink_file=chain.sink.get("file", "?"),
        sink_line=chain.sink.get("line", "?"),
        propagation_with_code=propagation_with_code,
        is_vulnerable_str=is_vulnerable_str,
        matches_target_cwe_str=matches_target_cwe_str,
        observed_weakness=observed_weakness,
        harm_score=chain.harm_score or 0.0,
        explanation=explanation,
        evidence_items_section=evidence_section,
        defenses_section=defenses_section,
        bypass_section=bypass_section,
        poc_text=poc_text,
        poc_steps_section=poc_steps_section or "",
        exploitation_prerequisites_section=exploitation_prerequisites_section or "",
        node_annotations_section=node_ann_section,
    )

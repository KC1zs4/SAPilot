"""Tests for prompt templates and CWE descriptions (_prompts.py)."""

from sapilot.llm._prompts import (
    SYSTEM_PROMPT,
    USER_PROMPT_TEMPLATE,
    build_classification_prompt,
    get_cwe_description,
    _CWE_DESCRIPTIONS,
    VERIFY_SYSTEM_PROMPT,
    SETUP_SYSTEM_PROMPT,
)


class TestCweDescriptions:
    """Hardcoded CWE descriptions are present and non-empty."""

    def test_builtin_cwes_have_descriptions(self):
        """All three built-in CWEs have descriptions."""
        for cwe in ("022", "078", "079"):
            desc = get_cwe_description(cwe)
            assert desc, f"CWE-{cwe} description should be non-empty"
            assert len(desc) > 50, f"CWE-{cwe} description should be detailed"
            assert "Sources are" in desc or "Sinks are" in desc

    def test_unknown_cwe_returns_fallback(self):
        """Unknown CWE IDs get a generic fallback description."""
        desc = get_cwe_description("999")
        assert "CWE-999" in desc or "CWE-999" in desc

    def test_descriptions_include_guidance(self):
        """Each description has source/sink guidance."""
        for cwe_id, text in _CWE_DESCRIPTIONS.items():
            assert "Sources are" in text, f"CWE-{cwe_id} missing Sources guidance"
            assert "Sinks are" in text, f"CWE-{cwe_id} missing Sinks guidance"

    def test_cwe_022_description_contains_path_keywords(self):
        desc = get_cwe_description("022")
        assert "path" in desc.lower() or "file" in desc.lower()

    def test_cwe_078_description_contains_command_keywords(self):
        desc = get_cwe_description("078")
        assert "command" in desc.lower() or "system" in desc.lower()


class TestSystemPrompt:
    """System prompt structure and content."""

    def test_system_prompt_defines_roles(self):
        """System prompt defines all four roles."""
        for role in ("source", "sink", "taint_propagator", "irrelevant"):
            assert role in SYSTEM_PROMPT

    def test_system_prompt_defines_sink_args(self):
        """System prompt explains sink_args semantics."""
        assert "sink_args" in SYSTEM_PROMPT

    def test_system_prompt_defines_json_schema(self):
        """System prompt includes the JSON schema."""
        assert "classifications" in SYSTEM_PROMPT
        assert "api_name" in SYSTEM_PROMPT
        assert "role" in SYSTEM_PROMPT
        assert "confidence" in SYSTEM_PROMPT


class TestUserPromptTemplate:
    """User prompt template structure."""

    def test_template_has_required_placeholders(self):
        """Template has all required format placeholders."""
        for key in ("cwe_id", "cwe_name", "cwe_description",
                     "batch_index", "total_batches", "api_rows_csv"):
            assert "{" + key + "}" in USER_PROMPT_TEMPLATE, f"Missing {{{key}}}"

    def test_template_has_no_examples_section(self):
        """Template does NOT include example patterns (avoid biasing LLM)."""
        assert "Source examples" not in USER_PROMPT_TEMPLATE
        assert "Known patterns" not in USER_PROMPT_TEMPLATE

    def test_template_is_csv_format(self):
        """Template includes CSV header row for API list."""
        assert (
            "ApiName,Kind,Location,Package,Class,Method,Signature,ReturnType,Parameters"
            in USER_PROMPT_TEMPLATE
        )


class TestBuildPrompt:
    """Prompt builder produces correct output."""

    def test_build_prompt_returns_system_and_user(self):
        """build_classification_prompt returns (system, user) tuple."""
        apis = [{
            "api_name": "test.Foo.bar",
            "package": "test",
            "class_name": "Foo",
            "method_name": "bar",
            "signature": "void bar(String x)",
            "return_type": "void",
            "parameter_types": ["String"],
        }]
        cwe_info = {"cwe_id": "078", "name": "OS Command Injection"}
        sys_prompt, user_prompt = build_classification_prompt(
            apis, cwe_info, batch_index=1, total_batches=2,
        )
        assert sys_prompt == SYSTEM_PROMPT
        assert "CWE-078" in user_prompt
        assert "OS Command Injection" in user_prompt
        assert (
            "test.Foo.bar,,"
            in user_prompt
        )
        assert "test,Foo,bar,void bar(String x),void,String" in user_prompt
        assert "batch 1/2" in user_prompt

    def test_build_prompt_no_examples(self):
        """Built user prompt does not contain examples."""
        apis = [{
            "api_name": "x.y.z",
            "package": "x",
            "class_name": "y",
            "method_name": "z",
            "signature": "",
            "return_type": "",
            "parameter_types": None,
        }]
        cwe_info = {"cwe_id": "022", "name": "Path Traversal"}
        _, user_prompt = build_classification_prompt(apis, cwe_info, 1, 1)
        assert "examples" not in user_prompt.lower()

    def test_build_prompt_with_missing_fields(self):
        """Missing optional fields produce safe output."""
        apis = [{"api_name": "x.y.z"}]
        cwe_info = {"cwe_id": "022"}
        _, user_prompt = build_classification_prompt(apis, cwe_info, 1, 1)
        assert "CWE-022" in user_prompt

    def test_build_prompt_multiple_apis(self):
        """Multiple APIs produce multiple CSV rows."""
        apis = [
            {"api_name": "a.A.f", "package": "a", "class_name": "A",
             "method_name": "f", "signature": "void f()",
             "return_type": "void", "parameter_types": None},
            {"api_name": "b.B.g", "package": "b", "class_name": "B",
             "method_name": "g", "signature": "int g()",
             "return_type": "int", "parameter_types": ["String"]},
        ]
        cwe_info = {"cwe_id": "078"}
        _, user_prompt = build_classification_prompt(apis, cwe_info, 1, 1)
        assert user_prompt.count("\n") >= 3  # context + header + 2 APIs
        assert "a,A,f" in user_prompt
        assert "b,B,g" in user_prompt

    def test_build_prompt_empty_api_list(self):
        """Empty API list produces prompt with only the CSV header."""
        cwe_info = {"cwe_id": "078"}
        _, user_prompt = build_classification_prompt([], cwe_info, 1, 1)
        assert "ApiName,Kind,Location,Package,Class,Method" in user_prompt


class TestStage5Prompts:
    """Stage 5 verification and setup prompt structure."""

    def test_verify_contains_verification_goal(self):
        """VERIFY_SYSTEM_PROMPT has the new VERIFICATION GOAL."""
        assert "=== VERIFICATION GOAL ===" in VERIFY_SYSTEM_PROMPT
        assert "exceeds the entry point's normally permitted capabilities" in VERIFY_SYSTEM_PROMPT
        assert "ALL THREE are true" in VERIFY_SYSTEM_PROMPT

    def test_verify_contains_chain_integrity_principle(self):
        """VERIFY_SYSTEM_PROMPT has the CHAIN INTEGRITY PRINCIPLE."""
        assert "=== CHAIN INTEGRITY PRINCIPLE ===" in VERIFY_SYSTEM_PROMPT
        assert "DO NOT:" in VERIFY_SYSTEM_PROMPT
        assert "Call the sink method/API directly" in VERIFY_SYSTEM_PROMPT

    def test_verify_contains_phase1_baseline(self):
        """VERIFY_SYSTEM_PROMPT has Phase 1 Baseline Capability Assessment."""
        assert "PHASE 1: BASELINE CAPABILITY ASSESSMENT" in VERIFY_SYSTEM_PROMPT
        assert "**Step A — Identify the entry point**" in VERIFY_SYSTEM_PROMPT
        assert "**Step B — Test normal capabilities relevant to the PoC**" in VERIFY_SYSTEM_PROMPT
        assert "**Step C — Compare normal capabilities vs PoC intention**" in VERIFY_SYSTEM_PROMPT

    def test_verify_contains_switching_strategy(self):
        """VERIFY_SYSTEM_PROMPT has Switching Strategy section."""
        assert "=== SWITCHING STRATEGY ===" in VERIFY_SYSTEM_PROMPT
        assert "Option A — Seek an entry point with narrower normal capabilities" in VERIFY_SYSTEM_PROMPT
        assert "Option B — Report as not verifiable" in VERIFY_SYSTEM_PROMPT
        assert "does NOT consume a PoC attempt" in VERIFY_SYSTEM_PROMPT

    def test_verify_contains_phase2_chain_verification(self):
        """VERIFY_SYSTEM_PROMPT has Phase 2 Chain Verification."""
        assert "=== PHASE 2: CHAIN VERIFICATION ===" in VERIFY_SYSTEM_PROMPT
        assert "**Step 2: Validate the Verification Path**" in VERIFY_SYSTEM_PROMPT
        assert "**Step 3: Establish a Behavior Baseline**" in VERIFY_SYSTEM_PROMPT
        assert "**Step 4: Execute the PoC and Compare**" in VERIFY_SYSTEM_PROMPT
        assert "**Step 5: Document the Boundary Crossing**" in VERIFY_SYSTEM_PROMPT

    def test_verify_contains_early_termination(self):
        """VERIFY_SYSTEM_PROMPT has the new EARLY TERMINATION section."""
        assert "=== EARLY TERMINATION (LLM Discretion) ===" in VERIFY_SYSTEM_PROMPT
        assert "You are the decision-maker" in VERIFY_SYSTEM_PROMPT
        assert "vulnerability_confirmed = true" in VERIFY_SYSTEM_PROMPT or "vulnerability_confirmed = false" in VERIFY_SYSTEM_PROMPT

    def test_verify_no_old_access_level_wording(self):
        """VERIFY_SYSTEM_PROMPT does NOT contain old 'access level' framing."""
        forbidden = [
            "the verification path's access level MUST match",
            "functioning as designed for the current access level",
            "If the verification entry point's access level already encompasses",
            "low-privilege attacker",
            "lower-privilege exploitation",
            "privileged user",
        ]
        for phrase in forbidden:
            assert phrase not in VERIFY_SYSTEM_PROMPT, f"Found forbidden phrase: {phrase}"

    def test_verify_uses_normal_capabilities_wording(self):
        """VERIFY_SYSTEM_PROMPT uses 'normal capabilities' phrasing."""
        assert "entry point's normal capabilities" in VERIFY_SYSTEM_PROMPT
        assert "normally permitted capabilities" in VERIFY_SYSTEM_PROMPT

    def test_verify_has_json_schema(self):
        """VERIFY_SYSTEM_PROMPT includes the expected JSON schema."""
        assert "Expected JSON schema" in VERIFY_SYSTEM_PROMPT
        assert "vulnerability_confirmed" in VERIFY_SYSTEM_PROMPT
        assert "chain_status" in VERIFY_SYSTEM_PROMPT
        assert "boundary_assessment" in VERIFY_SYSTEM_PROMPT
        assert "authorized_baseline" in VERIFY_SYSTEM_PROMPT

    def test_verify_has_chain_report_placeholder(self):
        """VERIFY_SYSTEM_PROMPT has the chain_report formatting placeholder."""
        assert "{chain_report}" in VERIFY_SYSTEM_PROMPT

    def test_verify_has_consistency_constraint(self):
        """VERIFY_SYSTEM_PROMPT has the Consistency Constraint."""
        assert "**Consistency Constraint:**" in VERIFY_SYSTEM_PROMPT
        assert "capability boundary" in VERIFY_SYSTEM_PROMPT

    def test_verify_has_common_pitfalls(self):
        """VERIFY_SYSTEM_PROMPT has Common Pitfalls section."""
        assert "**Common Pitfalls:**" in VERIFY_SYSTEM_PROMPT
        assert "entry point whose normal capabilities" in VERIFY_SYSTEM_PROMPT

    def test_setup_has_required_sections(self):
        """SETUP_SYSTEM_PROMPT has key structural sections (unchanged)."""
        assert "=== ROLE ===" in SETUP_SYSTEM_PROMPT
        assert "=== Tasks (IN ORDER) ===" in SETUP_SYSTEM_PROMPT
        assert "=== IMPORTANT ===" in SETUP_SYSTEM_PROMPT
        assert "=== FIX DEPLOYMENT" in SETUP_SYSTEM_PROMPT
        assert "sandbox" in SETUP_SYSTEM_PROMPT

    def test_declare_mode_functions_exist(self):
        """DECIDE_MODE_SYSTEM_PROMPT and MODE_DECISION_USER_TEMPLATE exist."""
        from sapilot.llm._prompts import DECIDE_MODE_SYSTEM_PROMPT, MODE_DECISION_USER_TEMPLATE
        assert "project-docker" in DECIDE_MODE_SYSTEM_PROMPT
        assert "sandbox" in DECIDE_MODE_SYSTEM_PROMPT
        assert "{project_path}" in MODE_DECISION_USER_TEMPLATE

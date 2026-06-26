"""Tests for AgentsLlm — structured output parsing, helper methods, no real API calls.

Uses a mocked test provider to avoid real API calls while testing the business
logic in ``AgentsLlm`` (prompt construction helpers, response parsing, static
helper methods).
"""

import json
import pytest
from unittest.mock import MagicMock, patch

from sapilot.llm._work import (
    AgentsLlm,
    ClassificationItem,
    ClassificationOutput,
    ChainAnalysisOutput,
    ModeDecision,
    SetupPlanOutput,
    VerifyResult,
    _strip_markdown_json,
)


# ── Helper to build a mock AgentsLlm ──────────────────────────────


def _make_llm(run_agent_result: tuple[str, dict] | None = None):
    """Create an AgentsLlm with a mocked provider."""
    provider = MagicMock()
    if run_agent_result is not None:
        provider.run_agent.return_value = run_agent_result
    return AgentsLlm(api_key="sk-test", provider=provider)


# ── Constructor tests ─────────────────────────────────────────────


class TestAgentsLlmInit:
    """Constructor validation."""

    def test_init_requires_api_key_or_provider(self):
        """AgentsLlm raises ValueError when no API key and no provider."""
        with pytest.raises(ValueError, match="API key is required"):
            AgentsLlm(api_key=None)

    def test_init_with_provider(self):
        """AgentsLlm accepts a pre-built provider."""
        provider = MagicMock()
        llm = AgentsLlm(provider=provider)
        assert llm._provider is provider

    def test_init_with_api_key(self):
        """AgentsLlm creates a default provider when given an API key."""
        llm = AgentsLlm(api_key="sk-test")
        # With no explicit provider, _provider is None (uses module-level run_agent)
        assert llm._provider is None
        assert llm._model == "deepseek-v4-flash"


# ── Classification helpers ────────────────────────────────────────


class TestParseClassificationOutput:
    """_parse_classification_output handles various JSON shapes."""

    def _make_apis(self, n: int) -> list[dict]:
        return [{"api_name": f"test.F{n}.method"} for n in range(n)]

    def test_valid_classifications(self):
        """Standard valid classification output is parsed correctly."""
        llm = _make_llm()
        output = ClassificationOutput(classifications=[
            ClassificationItem(api_name="test.F0.method", role="source",
                               confidence=0.9, reasoning="is source", sink_args=[]),
            ClassificationItem(api_name="test.F1.method", role="sink",
                               confidence=0.8, reasoning="is sink", sink_args=["input"]),
        ])
        apis = self._make_apis(2)
        results = llm._parse_classification_output(output, apis)
        assert len(results) == 2
        assert results[0]["role"] == "source"
        assert results[0]["confidence"] == 0.9
        assert results[1]["role"] == "sink"
        assert results[1]["sink_args"] == ["input"]

    def test_invalid_role_defaults_to_irrelevant(self):
        """Invalid role values are defaulted to 'irrelevant'."""
        llm = _make_llm()
        output = ClassificationOutput(classifications=[
            ClassificationItem(api_name="test.F0.method", role="invalid_role",
                               confidence=0.9, reasoning="", sink_args=[]),
        ])
        results = llm._parse_classification_output(output, [{"api_name": "test.F0.method"}])
        assert results[0]["role"] == "irrelevant"

    def test_confidence_clipping(self):
        """Confidence values outside [0,1] are clipped."""
        llm = _make_llm()
        output = ClassificationOutput(classifications=[
            ClassificationItem(api_name="test.F0.method", role="source",
                               confidence=1.5, reasoning="", sink_args=[]),
            ClassificationItem(api_name="test.F1.method", role="sink",
                               confidence=-0.5, reasoning="", sink_args=[]),
        ])
        apis = self._make_apis(2)
        results = llm._parse_classification_output(output, apis)
        assert results[0]["confidence"] == 1.0
        assert results[1]["confidence"] == 0.0

    def test_missing_api_fills_default(self):
        """APIs missing from the LLM output get 'irrelevant' default."""
        llm = _make_llm()
        output = ClassificationOutput(classifications=[
            ClassificationItem(api_name="test.F0.method", role="source",
                               confidence=0.9, reasoning="", sink_args=[]),
        ])
        apis = self._make_apis(3)
        results = llm._parse_classification_output(output, apis)
        assert len(results) == 3
        assert results[0]["role"] == "source"
        assert results[1]["role"] == "irrelevant"
        assert results[2]["role"] == "irrelevant"

    def test_all_roles_accepted(self):
        """All four valid roles are accepted."""
        llm = _make_llm()
        apis = [{"api_name": f"role.{r}"} for r in ("source", "sink", "taint_propagator", "irrelevant")]
        output = ClassificationOutput(classifications=[
            ClassificationItem(api_name=n["api_name"], role=n["api_name"].split(".")[1],
                               confidence=0.5, reasoning="", sink_args=[])
            for n in apis
        ])
        results = llm._parse_classification_output(output, apis)
        roles = [r["role"] for r in results]
        assert "source" in roles
        assert "sink" in roles
        assert "taint_propagator" in roles
        assert "irrelevant" in roles

    def test_empty_output_raises(self):
        """Empty classification output raises ValueError."""
        llm = _make_llm()
        with pytest.raises(ValueError, match="Empty classification"):
            llm._parse_classification_output(ClassificationOutput(classifications=[]), [])


# ── Chain analysis helpers ────────────────────────────────────────


class TestChainOutputToDict:
    """_chain_output_to_dict converts ChainAnalysisOutput to dict."""

    def test_vulnerable_result(self):
        """Vulnerable chain produces correct dict."""
        output = ChainAnalysisOutput(
            is_vulnerable=True, harm_score=7.5,
            explanation="Test vulnerability", poc_draft="poc text",
            defenses_identified=["defense1"], bypass_analysis="bypass ok",
        )
        result = AgentsLlm._chain_output_to_dict(output)
        assert result["is_vulnerable"] is True
        assert result["harm_score"] == 7.5
        assert result["explanation"] == "Test vulnerability"
        assert result["poc_draft"] == "poc text"
        assert result["defenses_identified"] == ["defense1"]
        assert result["bypass_analysis"] == "bypass ok"

    def test_non_vulnerable(self):
        """Non-vulnerable chain produces all-false result."""
        output = ChainAnalysisOutput(is_vulnerable=False, harm_score=0.0)
        result = AgentsLlm._chain_output_to_dict(output)
        assert result["is_vulnerable"] is False
        assert result["harm_score"] == 0.0

    def test_harm_score_clamped(self):
        """Harm score is clamped to [0, 10]."""
        for score, expected in [(15.0, 10.0), (-5.0, 0.0), (5.0, 5.0)]:
            output = ChainAnalysisOutput(harm_score=score)
            result = AgentsLlm._chain_output_to_dict(output)
            assert result["harm_score"] == expected, f"Score {score} -> {result['harm_score']}"

    def test_none_output(self):
        """None output returns parse_error dict."""
        result = AgentsLlm._chain_output_to_dict(None)
        assert result["is_vulnerable"] is False
        assert result["harm_score"] == 0.0
        assert result["parse_error"] is True

    def test_exploitation_prerequisites_in_output(self):
        """ChainAnalysisOutput exploitation_prerequisites appears in dict."""
        output = ChainAnalysisOutput(
            is_vulnerable=True, harm_score=7.5,
            explanation="Test", poc_draft="poc",
            exploitation_prerequisites={"description": "No auth required"},
            poc_steps=[{"step": 1, "action": "Test", "detail": "Do X", "expected_outcome": "OK"}],
        )
        result = AgentsLlm._chain_output_to_dict(output)
        assert result["exploitation_prerequisites"]["description"] == "No auth required"
        assert result["poc_steps"][0]["action"] == "Test"

    def test_exploitation_prerequisites_none(self):
        """ChainAnalysisOutput exploitation_prerequisites=None is preserved in dict."""
        output = ChainAnalysisOutput(
            is_vulnerable=False, harm_score=0.0,
            explanation="Not vulnerable",
        )
        result = AgentsLlm._chain_output_to_dict(output)
        assert result["exploitation_prerequisites"] is None
        assert result["poc_steps"] is None
        """None output returns parse_error dict."""
        result = AgentsLlm._chain_output_to_dict(None)
        assert result["is_vulnerable"] is False
        assert result["harm_score"] == 0.0
        assert result["parse_error"] is True


# ── Classify API batch (with mocked provider) ─────────────────────


class TestClassifyApiBatch:
    """classify_api_batch with mocked provider."""

    def test_empty_api_list(self):
        """Empty API list returns empty list without calling provider."""
        provider = MagicMock()
        llm = AgentsLlm(api_key="sk-test", provider=provider)
        result = llm.classify_api_batch([], {"cwe_id": "078"})
        assert result == []
        provider.run_agent.assert_not_called()

    def test_successful_classification(self):
        """Valid JSON response is parsed correctly."""
        mock_json = json.dumps({
            "classifications": [
                {"api_name": "HttpServletRequest.getParameter", "role": "source",
                 "confidence": 0.9, "reasoning": "test", "sink_args": []},
                {"api_name": "Runtime.exec", "role": "sink",
                 "confidence": 0.8, "reasoning": "test", "sink_args": ["cmd"]},
            ]
        })
        provider = MagicMock()
        provider.run_agent.return_value = (mock_json, {})
        llm = AgentsLlm(api_key="sk-test", provider=provider)

        apis = [
            {"api_name": "HttpServletRequest.getParameter"},
            {"api_name": "Runtime.exec"},
        ]
        results = llm.classify_api_batch(apis, {"cwe_id": "078"})
        assert len(results) == 2
        assert results[0]["role"] == "source"
        assert results[0]["confidence"] == 0.9
        assert results[1]["role"] == "sink"
        assert results[1]["sink_args"] == ["cmd"]
        provider.run_agent.assert_called_once()

    def test_provider_invalid_json_returns_defaults(self):
        """Invalid JSON from provider returns irrelevant classifications."""
        provider = MagicMock()
        provider.run_agent.return_value = ("not json", {})
        llm = AgentsLlm(api_key="sk-test", provider=provider)

        results = llm.classify_api_batch(
            [{"api_name": "test.method"}], {"cwe_id": "078"},
        )
        assert len(results) == 1
        assert results[0]["role"] == "irrelevant"
        assert results[0]["confidence"] == 0.0


# ── Static helper methods ─────────────────────────────────────────


class TestHelpers:
    """Test static helper methods on AgentsLlm."""

    def test_extract_setup_probe_paths(self):
        """Extract probe paths from chain report."""
        report = "Endpoint: /api/test, path=/home"
        paths = AgentsLlm._extract_setup_probe_paths(report)
        assert "/api/test" in paths
        assert "/home" in paths

    def test_extract_setup_probe_paths_empty(self):
        """Empty report returns default path."""
        paths = AgentsLlm._extract_setup_probe_paths("")
        assert paths == ["/"]

    def test_first_setup_host_port(self):
        """Extract first host port from ports dict."""
        ports = {"8080/tcp": "32768"}
        port = AgentsLlm._first_setup_host_port(ports)
        assert port == 32768

    def test_first_setup_host_port_none(self):
        """None ports return None."""
        port = AgentsLlm._first_setup_host_port({})
        assert port is None

    def test_run_setup_smoke_probe_no_container(self):
        """Smoke probe without container ID returns failure."""
        result = AgentsLlm._run_setup_smoke_probe(
            None, env_mgr=None, container_id="", project_path="/test",
        )
        assert result["success"] is False
        assert "No container ID" in result["output"]

class TestAnalyzeChain:
    """analyze_chain with mocked provider."""

    def test_single_round_vulnerable(self):
        """Single-round analysis with vulnerable result."""
        mock_json = json.dumps({
            "is_vulnerable": True, "harm_score": 8.0,
            "explanation": "Path traversal confirmed",
            "poc_draft": "GET /download?file=../../../etc/passwd",
        })
        provider = MagicMock()
        provider.run_agent.return_value = (mock_json, {})
        llm = AgentsLlm(api_key="sk-test", provider=provider)

        result = llm.analyze_chain(
            {"id": "chain1", "source": {"api_name": "getParameter"}, "sink": {"api_name": "FileInputStream"}},
            {"cwe_id": "022", "name": "Path Traversal"},
        )
        assert result["is_vulnerable"] is True
        assert result["harm_score"] == 8.0
        assert "Path traversal" in result["explanation"]

    def test_single_round_not_vulnerable(self):
        """Single-round analysis with non-vulnerable result."""
        mock_json = json.dumps({
            "is_vulnerable": False, "harm_score": 0.0,
            "explanation": "Input is sanitized",
        })
        provider = MagicMock()
        provider.run_agent.return_value = (mock_json, {})
        llm = AgentsLlm(api_key="sk-test", provider=provider)

        result = llm.analyze_chain(
            {"id": "chain2", "source": {"api_name": "getSomething"}, "sink": {"api_name": "doSomething"}},
            {"cwe_id": "078", "name": "OS Command Injection"},
        )
        assert result["is_vulnerable"] is False
        assert result["harm_score"] == 0.0

    def test_invalid_json_fallback(self):
        """Invalid JSON from provider falls back to empty output."""
        provider = MagicMock()
        provider.run_agent.return_value = ("not valid json{{{", {})
        llm = AgentsLlm(api_key="sk-test", provider=provider)

        result = llm.analyze_chain(
            {"id": "chain3"}, {"cwe_id": "022"},
        )
        # Should return a safe default
        assert result["is_vulnerable"] is False
        assert result["harm_score"] == 0.0


# ── SetupPlan / VerifyDecision / VerifyAnalysis Pydantic models ───


class TestPydanticModels:
    """Pydantic model defaults and validation."""

    def test_setup_plan_defaults(self):
        """SetupPlanOutput has sane defaults."""
        plan = SetupPlanOutput()
        assert plan.action == "start_sandbox"
        assert plan.success is None
        assert plan.next_action is None

    def test_verify_decision_defaults(self):
        """VerifyResult has sane defaults."""
        dec = VerifyResult()
        assert dec.chain_status == "failed"
        assert dec.vulnerability_confirmed is False

    def test_verify_result_defaults(self):
        """VerifyResult has default values for all fields."""
        dec = VerifyResult()
        assert dec.confidence == 0.0
        assert dec.evidence == ""
        assert dec.reasoning == ""

    def test_verify_result_reproduction_conditions(self):
        """VerifyResult reproduction_conditions field works."""
        dec = VerifyResult(
            vulnerability_confirmed=True,
            confidence=0.9,
            evidence="File was written",
            chain_status="verified",
            reasoning="Exploit succeeded",
            reproduction_conditions="App deployed at localhost:8080. No auth.",
            reproduction_steps="Step 1: POST /exploit...",
        )
        assert dec.reproduction_conditions == "App deployed at localhost:8080. No auth."
        assert dec.reproduction_steps == "Step 1: POST /exploit..."

    def test_verify_result_reproduction_defaults(self):
        """VerifyResult reproduction fields have empty defaults."""
        dec = VerifyResult()
        assert dec.reproduction_conditions == ""
        assert dec.reproduction_steps == ""

        """VerifyResult has default values for all fields."""
        dec = VerifyResult()
        assert dec.confidence == 0.0
        assert dec.evidence == ""
        assert dec.reasoning == ""


    def test_verify_result_harm_assessment_defaults(self):
        """VerifyResult harm assessment fields have empty defaults."""
        dec = VerifyResult()
        assert dec.boundary_assessment == ""
        assert dec.authorized_baseline == ""

    def test_verify_result_harm_assessment_values(self):
        """VerifyResult harm assessment fields can be set."""
        dec = VerifyResult(
            vulnerability_confirmed=True,
            evidence="File was written outside workspace",
            boundary_assessment=(
                "Boundary crossed: PoC wrote to path outside normal workspace."
            ),
            authorized_baseline=(
                "Normal user can only write to workspace/ via normal API."
            ),
        )
        assert dec.boundary_assessment == "Boundary crossed: PoC wrote to path outside normal workspace."
        assert dec.authorized_baseline == "Normal user can only write to workspace/ via normal API."

    def test_verify_result_harm_assessment_in_json(self):
        """VerifyResult harm assessment fields survive JSON round-trip."""
        text = (
            '{"vulnerability_confirmed": true, "confidence": 0.95, '
            '"chain_status": "verified", "reasoning": "test", '
            '"evidence": "proof", "reproduction_conditions": "cond", '
            '"reproduction_steps": "steps", '
            '"boundary_assessment": "Boundary crossed", '
            '"authorized_baseline": "Normal: workspace only"}'
        )
        obj = VerifyResult(**json.loads(text))
        assert obj.boundary_assessment == "Boundary crossed"
        assert obj.authorized_baseline == "Normal: workspace only"

    def test_verify_result_harm_assessment_in_return_dict(self):
        """VerifyResult harm assessment fields appear in return dict."""
        output = VerifyResult(
            vulnerability_confirmed=True,
            boundary_assessment="crossed",
            authorized_baseline="baseline",
        )
        result = {
            "boundary_assessment": getattr(output, 'boundary_assessment', ''),
            "authorized_baseline": getattr(output, 'authorized_baseline', ''),
        }
        assert result["boundary_assessment"] == "crossed"
        assert result["authorized_baseline"] == "baseline"

    def test_mode_decision_defaults(self):
        """ModeDecision has sane defaults."""
        d = ModeDecision()
        assert d.mode == "sandbox"
        assert d.reasoning == ""
        assert d.preferred_image is None

    def test_mode_decision_from_json(self):
        """ModeDecision parses from JSON correctly."""
        d = ModeDecision.model_validate_json(
            '{"mode": "project-docker", "reasoning": "test reason", "preferred_image": "myapp:1.0"}'
        )
        assert d.mode == "project-docker"
        assert d.reasoning == "test reason"
        assert d.preferred_image == "myapp:1.0"

    def test_mode_decision_from_json_defaults(self):
        """ModeDecision fills defaults for partial JSON."""
        d = ModeDecision.model_validate_json('{"mode": "sandbox"}')
        assert d.mode == "sandbox"
        assert d.reasoning == ""
        assert d.preferred_image is None

    def test_mode_decision_json_roundtrip(self):
        """ModeDecision serializes and deserializes consistently."""
        d1 = ModeDecision(mode="project-docker", reasoning="because", preferred_image="img:tag")
        d2 = ModeDecision.model_validate_json(d1.model_dump_json())
        assert d2.mode == "project-docker"
        assert d2.reasoning == "because"
        assert d2.preferred_image == "img:tag"


class TestStripMarkdownJson:
    """Tests for _strip_markdown_json — JSON extraction strategies (enhanced)."""

    def test_code_fences_with_tag(self):
        """Strategy 1: extracts JSON from ```json ... ``` blocks."""
        text = """Some analysis text.
```json
{"mode": "sandbox", "reasoning": "no docker"}
```
More text."""
        result = _strip_markdown_json(text)
        assert json.loads(result) == {"mode": "sandbox", "reasoning": "no docker"}

    def test_code_fences_no_tag(self):
        """Strategy 1: extracts JSON from ``` ... ``` (without json tag)."""
        text = "Here is the result:\n```\n{\"answer\": 42}\n```\nend."
        result = _strip_markdown_json(text)
        assert json.loads(result) == {"answer": 42}

    def test_inline_backtick_code(self):
        """Strategy 2: extracts JSON from `{...}` inline code."""
        text = "The result is `{\"key\": \"value\"}` at the end."
        result = _strip_markdown_json(text)
        assert json.loads(result) == {"key": "value"}

    def test_balanced_braces_deeply_nested(self):
        """Strategy 3: balanced braces with nested objects."""
        text = "Some text {\"a\": 1, \"b\": {\"c\": [1,2]}} trailing"
        result = _strip_markdown_json(text)
        assert json.loads(result) == {"a": 1, "b": {"c": [1, 2]}}

    def test_balanced_braces_skip_broken_first_find_good(self):
        """Strategy 3: skip invalid first brace, find valid second brace pair."""
        text = "Broken {nope} valid {\"x\": 1} end"
        result = _strip_markdown_json(text)
        assert json.loads(result) == {"x": 1}

    def test_free_text_with_trailing_json(self):
        """Strategy 3/4: extracts the last JSON object from free text."""
        text = """Based on my analysis:

1. Dockerfile exists - it's production ready.
2. README has Docker instructions.
3. Local image found.

{"mode": "project-docker", "reasoning": "ready"}
"""
        result = _strip_markdown_json(text)
        assert json.loads(result) == {"mode": "project-docker", "reasoning": "ready"}

    def test_pure_json(self):
        """No fences, no prefix — JSON is already clean."""
        text = '{"mode": "sandbox", "reasoning": ""}'
        result = _strip_markdown_json(text)
        assert json.loads(result) == {"mode": "sandbox", "reasoning": ""}

    def test_empty_string(self):
        """Empty input returns empty."""
        assert _strip_markdown_json("") == ""

    def test_only_text_no_json(self):
        """No JSON found returns text as-is."""
        result = _strip_markdown_json("Just some text without JSON")
        assert result == "Just some text without JSON"

    def test_text_with_curly_braces_not_json(self):
        """Survives { in text that isn't valid JSON."""
        text = "Found { in this text but it's not JSON at all"
        result = _strip_markdown_json(text)
        # Should not crash, returns text as-is
        assert "{" in result

    def test_complex_mode_decider_output(self):
        """End-to-end: ModeDecision via _strip_markdown_json from ModeDecider-style output."""
        text = """Based on my analysis, here's what I found:

1. **Dockerfile** ✅ - Exists at the project root.
2. **docker-compose.yml** ❌ - Does not exist.
3. **README.md** ✅ - Has explicit Docker deployment instructions.

{"mode": "project-docker", "reasoning": "Dockerfile + README + local halohub image available", "preferred_image": "halohub/halo:2.25.4"}
"""
        stripped = _strip_markdown_json(text)
        d = ModeDecision.model_validate_json(stripped)
        assert d.mode == "project-docker"
        assert d.preferred_image == "halohub/halo:2.25.4"

    def test_verify_result_json(self):
        """Correctly extract a VerifyResult-shaped JSON object."""
        text = "Summary text. {\"vulnerability_confirmed\": true, \"confidence\": 0.95, \"chain_status\": \"verified\", \"reasoning\": \"test\", \"evidence\": \"proof\", \"reproduction_conditions\": \"cond\", \"reproduction_steps\": \"steps\"} End."
        result = _strip_markdown_json(text)
        d = json.loads(result)
        assert d["vulnerability_confirmed"] is True
        assert d["confidence"] == 0.95
        assert d["chain_status"] == "verified"

    def test_verify_result_failed(self):
        """Correctly extract a failed VerifyResult JSON."""
        text = "Could not reproduce. {\"vulnerability_confirmed\": false, \"confidence\": 0.0, \"chain_status\": \"failed\", \"reasoning\": \"not observed\", \"evidence\": \"\", \"reproduction_conditions\": \"\", \"reproduction_steps\": \"\"}"
        result = _strip_markdown_json(text)
        d = json.loads(result)
        assert d["vulnerability_confirmed"] is False
        assert d["chain_status"] == "failed"


class TestFormatHarmAssessment:
    """Tests for the format_harm_assessment() method."""

    def test_exists_and_defaults(self):
        """format_harm_assessment exists and returns empty string on error."""
        from unittest.mock import MagicMock
        from sapilot.llm._work import AgentsLlm

        provider = MagicMock()
        # Mock run_agent to raise an exception
        provider.run_agent.side_effect = RuntimeError("LLM failure")
        llm = AgentsLlm(provider=provider)

        result = llm.format_harm_assessment(
            verify_result={"vulnerability_confirmed": True, "confidence": 0.9,
                           "boundary_assessment": "", "authorized_baseline": "",
                           "evidence": ""},
            chain_data={"source": {"api_name": "A.foo"}, "sink": {"api_name": "B.bar"},
                        "cwe_id": "022"},
            chain_id="test-chain",
        )
        assert result == ""

    def test_harm_assessment_with_provider(self):
        """format_harm_assessment passes data to the provider and returns its output."""
        from unittest.mock import MagicMock, ANY
        from sapilot.llm._work import AgentsLlm

        provider = MagicMock()
        provider.run_agent.return_value = ("## Harm Assessment\n\nThe attacker model...", {"total_tokens": 100})
        llm = AgentsLlm(provider=provider)

        result = llm.format_harm_assessment(
            verify_result={"vulnerability_confirmed": True, "confidence": 0.9,
                           "boundary_assessment": "Boundary crossing analysis text",
                           "authorized_baseline": "Baseline text",
                           "evidence": "Evidence text"},
            chain_data={"source": {"api_name": "A.foo"}, "sink": {"api_name": "B.bar"},
                        "cwe_id": "022"},
            chain_id="test-chain",
        )
        assert result == "## Harm Assessment\n\nThe attacker model..."
        # Verify _run_agent was called (not run_agent directly, but through _run_agent)
        assert provider.run_agent.called

    def test_harm_assessment_empty_result_ok(self):
        """format_harm_assessment handles empty verify_result gracefully."""
        from unittest.mock import MagicMock
        from sapilot.llm._work import AgentsLlm

        provider = MagicMock()
        provider.run_agent.return_value = ("", {"total_tokens": 50})
        llm = AgentsLlm(provider=provider)

        result = llm.format_harm_assessment(
            verify_result={},
            chain_data={},
            chain_id="test-chain",
        )
        # Should return empty string without error (empty output from LLM)
        assert isinstance(result, str)

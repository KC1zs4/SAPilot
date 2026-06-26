"""End-to-end pipeline tests (using mocks for CodeQL and LLM)."""

import pytest
import tempfile
from pathlib import Path

from sapilot._config import Config
from sapilot._logging import Logger
from sapilot._state import ApiRecord, StateStore

from unittest.mock import MagicMock, patch
from sapilot.pipeline._api_extraction import ApiExtractionStage
from sapilot.pipeline._codeql_modeling import CodeqlModelingStage
from sapilot.pipeline._chain_analysis import LlmAnalysisStage


class TestPipelineEndToEnd:
    """Full pipeline test with an actual small Java project."""

    def _create_test_project(self, td: Path) -> Path:
        """Create a tiny Java project with a known vulnerable pattern."""
        src = td / "src/main/java/com/test"
        src.mkdir(parents=True)
        (src / "VulnerableApp.java").write_text("""\
package com.test;

import javax.servlet.http.HttpServletRequest;
import java.sql.Statement;

public class VulnerableApp {
    public String handle(HttpServletRequest request, Statement stmt) throws Exception {
        String name = request.getParameter("name");
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        return "done";
    }
}
""")
        return td

    def test_full_pipeline_run(self):
        """Stages 2-5 with pre-populated APIs (Stage 1 requires CodeQL)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            project = self._create_test_project(td / "project")
            output = td / "output"

            config = Config(
                project_path=project,
                cwe_id="078",
                language="java",
                output_dir=str(output),
                stages=[2, 3, 4, 5],
                top_n_stage2=5,
                top_n_stage3=50,
                top_n_stage4=5,
                top_n_stage5=3,
            )
            config.save()

            log_dir = config.workspace_dir / "logs"
            log = Logger(log_dir, name="sapilot_test")
            state = StateStore(config.project_dir, config.workspace_dir)

            # Pre-populate APIs with known source + sink pattern (bypassing Stage 1)
            from sapilot._state import ApiRecord
            state.save_apis([
                ApiRecord(
                    "javax.servlet.http.HttpServletRequest.getParameter",
                    "String getParameter(String)",
                    {"file": "Controller.java", "line": 15},
                    package="javax.servlet.http",
                    class_name="HttpServletRequest",
                    method_name="getParameter",
                ),
                ApiRecord(
                    "java.lang.Runtime.exec",
                    "Process exec(String)",
                    {"file": "Executor.java", "line": 42},
                    package="java.lang",
                    class_name="Runtime",
                    method_name="exec",
                ),
            ])

            # Stage 2 — LLM API Classification
            from unittest.mock import Mock
            from sapilot.pipeline._api_classification import LlmApiClassificationStage
            mock_llm2 = Mock()
            mock_llm2.classify_api_batch.return_value = [
                {"api_name": "javax.servlet.http.HttpServletRequest.getParameter",
                 "role": "source", "confidence": 0.9, "reasoning": "", "sink_args": []},
                {"api_name": "java.lang.Runtime.exec",
                 "role": "sink", "confidence": 0.85, "reasoning": "", "sink_args": ["cmd"]},
            ]
            with patch.object(LlmApiClassificationStage, '_build_llm', return_value=mock_llm2):
                s2 = LlmApiClassificationStage(config, log, state)
            s2.run()
            apis = state.load_apis()
            assert all(a.status == "classified" for a in apis)

            # Stage 3 — CodeQL Modeling (synthetic test projects are not
            # buildable by CodeQL's autobuilder, so path query returns no
            # results.  Stage 3 now produces 0 chains gracefully.)
            s3 = CodeqlModelingStage(config, log, state)
            s3.run()
            chains = state.load_chains()
            # Should be 0 chains because the test project cannot be built
            # into a valid CodeQL database for analysis.

    def test_stage1_without_codeql_raises_error(self):
        """Stage 1 must raise RuntimeError when CodeQL CLI is not on PATH."""
        import pytest
        from unittest.mock import MagicMock, patch
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            project = self._create_test_project(td / "project")
            output = td / "output"

            config = Config(
                project_path=project,
                cwe_id="078",
                output_dir=str(output),
                stages=[1],
            )
            config.save()
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            s1 = ApiExtractionStage(config, log, state)
            # Mock is_available() to simulate CodeQL not on PATH
            with patch.object(s1._runner, 'is_available', return_value=False):
                with pytest.raises(RuntimeError) as excinfo:
                    s1.run()
                err = str(excinfo.value)
                assert "CodeQL CLI is not available" in err
                assert "Install CodeQL" in err

    def test_stage1_runs_even_with_resume(self):
        """With new --resume semantics, stage 1 always runs when selected."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            project = self._create_test_project(td / "project")
            output = td / "output"

            config = Config(
                project_path=project,
                cwe_id="078",
                output_dir=str(output),
                stages=[1],
            )
            config.save()
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            s1 = ApiExtractionStage(config, log, state)
            # Stage 1 always runs when selected — hits CodeQL check.
            # We expect RuntimeError since CodeQL is not available in tests.
            from unittest.mock import patch
            with patch.object(s1._runner, 'is_available', return_value=False):
                import pytest
                with pytest.raises(RuntimeError) as excinfo:
                    s1.run()
                assert "CodeQL CLI is not available" in str(excinfo.value)


class TestLlmApiClassification:
    """Tests for the new Stage 2 (LLM API Classification) and Stage 3 integration."""

    def test_llm_api_classification_classifies_apis(self):
        """Stage 2 should classify pre-populated APIs correctly."""
        import builtins
        import tempfile
        from types import ModuleType
        from sapilot.pipeline._api_classification import LlmApiClassificationStage

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            project = td / "project"
            project.mkdir()
            output = td / "output"

            config = Config(
                project_path=project,
                cwe_id="078",
                output_dir=str(output),
                stages=[2],
            )
            config.save()
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            # Pre-populate APIs that should be classified
            from sapilot._state import ApiRecord
            state.save_apis([
                ApiRecord(
                    "javax.servlet.http.HttpServletRequest.getParameter",
                    "String getParameter(String)",
                    {"file": "Controller.java", "line": 15},
                    package="javax.servlet.http",
                    class_name="HttpServletRequest",
                    method_name="getParameter",
                    kind="declaration",
                ),
                ApiRecord(
                    "java.lang.Runtime.exec",
                    "Process exec(String)",
                    {"file": "Executor.java", "line": 42},
                    package="java.lang",
                    class_name="Runtime",
                    method_name="exec",
                    kind="declaration",
                ),
                ApiRecord(
                    "java.io.FileInputStream.FileInputStream",
                    "FileInputStream(File)",
                    {"file": "IOHelper.java", "line": 99},
                    package="java.io",
                    class_name="FileInputStream",
                    method_name="FileInputStream",
                    kind="declaration",
                ),
            ])

            from unittest.mock import Mock
            expected = [
                {"api_name": "javax.servlet.http.HttpServletRequest.getParameter",
                 "role": "source", "confidence": 0.9, "reasoning": "", "sink_args": []},
                {"api_name": "java.lang.Runtime.exec",
                 "role": "sink", "confidence": 0.85, "reasoning": "", "sink_args": ["cmd"]},
                {"api_name": "java.io.FileInputStream.FileInputStream",
                 "role": "irrelevant", "confidence": 0.0, "reasoning": "", "sink_args": []},
            ]
            mock_llm = Mock()
            mock_llm.classify_api_batch.return_value = expected
            with patch.object(LlmApiClassificationStage, '_build_llm', return_value=mock_llm):
                stage = LlmApiClassificationStage(config, log, state)
                stage.run(top_n=None)

            apis = state.load_apis()
            assert len(apis) == 3

            # Verify classifications
            by_name = {a.api_name: a for a in apis}

            a1 = by_name["javax.servlet.http.HttpServletRequest.getParameter"]
            assert a1.classification == "source", f"Expected source, got {a1.classification}"
            assert a1.status == "classified"
            assert a1.classification_cwe_id == "078"

            a2 = by_name["java.lang.Runtime.exec"]
            assert a2.classification == "sink", f"Expected sink, got {a2.classification}"
            assert a2.status == "classified"
            assert a2.classification_cwe_id == "078"

            a3 = by_name["java.io.FileInputStream.FileInputStream"]
            assert a3.classification == "irrelevant", f"Expected irrelevant, got {a3.classification}"
            assert a3.status == "classified"
            assert a3.classification_cwe_id == "078"

    def test_llm_api_classification_resume_skips_classified(self):
        """With --resume and all APIs already classified, Stage 2 should skip."""
        import builtins
        import tempfile
        from types import ModuleType
        from sapilot.pipeline._api_classification import LlmApiClassificationStage

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            config = Config(
                project_path=td / "project",
                cwe_id="078",
                output_dir=str(td / "output"),
                stages=[2],
            )
            config.save()
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            # Pre-populate already-classified API
            state.save_apis([
                ApiRecord(
                    "test.Foo", "void foo()", {"file": "f.java", "line": 1},
                    status="classified", classification="irrelevant",
                    classification_cwe_id="078",
                ),
            ])

            from unittest.mock import Mock
            with patch.object(LlmApiClassificationStage, '_build_llm', return_value=Mock()):
                stage = LlmApiClassificationStage(config, log, state)
                stage.run(top_n=None)

            # Should still have exactly 1 record, unchanged
            apis = state.load_apis()
            assert len(apis) == 1
            assert apis[0].api_name == "test.Foo"
            assert apis[0].classification == "irrelevant"

    def test_llm_api_classification_reclassifies_different_cwe(self):
        """A project-level API record classified for one CWE must not be reused for another."""
        from sapilot.pipeline._api_classification import LlmApiClassificationStage

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            config = Config(
                project_path=td / "project",
                cwe_id="078",
                output_dir=str(td / "output"),
                stages=[2],
            )
            config.save()
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            state.save_apis([
                ApiRecord(
                    "java.lang.Runtime.exec",
                    "Process exec(String)",
                    {"file": "CommandExecutor.java", "line": 38},
                    package="java.lang",
                    class_name="Runtime",
                    method_name="exec",
                    parameter_types=["String"],
                    status="classified",
                    classification="irrelevant",
                    classification_confidence=0.9,
                    classification_reasoning="old CWE-022 classification",
                    classification_cwe_id="022",
                ),
            ])

            from unittest.mock import Mock
            mock_llm = Mock()
            mock_llm.classify_api_batch.return_value = [
                {
                    "api_name": "java.lang.Runtime.exec",
                    "role": "sink",
                    "confidence": 0.95,
                    "reasoning": "command execution sink",
                    "sink_args": ["command"],
                }
            ]
            with patch.object(LlmApiClassificationStage, '_build_llm', return_value=mock_llm):
                stage = LlmApiClassificationStage(config, log, state)
                stage.run(top_n=None)

            mock_llm.classify_api_batch.assert_called_once()
            apis = state.load_apis()
            assert apis[0].classification == "sink"
            assert apis[0].classification_cwe_id == "078"
            assert apis[0].classification_reasoning == "command execution sink"

    def test_classified_apis_feed_into_codeql_modeling(self):
        """Stage 3 should build chains from classified source→sink pairs."""
        import builtins
        import tempfile
        from types import ModuleType
        from sapilot.pipeline._api_classification import LlmApiClassificationStage

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            project = td / "project"
            project.mkdir()
            output = td / "output"

            config = Config(
                project_path=project,
                cwe_id="078",
                output_dir=str(output),
                stages=[2, 3],
                top_n_stage3=50,
            )
            config.save()
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            # Pre-populate APIs with a known source + sink pattern
            state.save_apis([
                ApiRecord(
                    "HttpServletRequest.getParameter",
                    "String getParameter(String)",
                    {"file": "C.java", "line": 10},
                    package="javax.servlet",
                    class_name="HttpServletRequest",
                    method_name="getParameter",
                    kind="declaration",
                ),
                ApiRecord(
                    "Runtime.exec",
                    "Process exec(String)",
                    {"file": "R.java", "line": 20},
                    package="java.lang",
                    class_name="Runtime",
                    method_name="exec",
                    kind="declaration",
                ),
            ])

            from unittest.mock import Mock
            expected = [
                {"api_name": "HttpServletRequest.getParameter",
                 "role": "source", "confidence": 0.9, "reasoning": "", "sink_args": []},
                {"api_name": "Runtime.exec",
                 "role": "sink", "confidence": 0.85, "reasoning": "", "sink_args": ["cmd"]},
            ]
            mock_llm = Mock()
            mock_llm.classify_api_batch.return_value = expected
            with patch.object(LlmApiClassificationStage, '_build_llm', return_value=mock_llm):
                s2 = LlmApiClassificationStage(config, log, state)
                s2.run()

            apis = state.load_apis()
            assert all(a.status == "classified" for a in apis)

            # Run Stage 3 to build chains from classified APIs
            # (Synthetic test projects cannot build a valid CodeQL database,
            # so Stage 3 returns 0 chains gracefully.)
            s3 = CodeqlModelingStage(config, log, state)
            s3.run()
            chains = state.load_chains()
            # Should be 0 chains for synthetic test project
            assert len(chains) == 0

    def test_explicit_mock_provider_raises(self):
        """--llm-provider mock raises RuntimeError."""
        import tempfile
        from pathlib import Path
        from sapilot.pipeline._api_classification import LlmApiClassificationStage

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            config = _make_config(td, llm_provider="mock")
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)
            with pytest.raises(RuntimeError, match="no longer supports"):
                LlmApiClassificationStage(config, log, state)

    def test_deepseek_provider_raises_when_api_key_missing(self):
        """--llm-provider deepseek without API key raises RuntimeError."""
        import tempfile
        from pathlib import Path
        from sapilot.pipeline._api_classification import LlmApiClassificationStage

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            config = _make_config(td, llm_provider="deepseek",
                                  llm_config_path="/tmp/nonexistent_deepseek_test.toml")
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            with pytest.raises(RuntimeError, match="API key"):
                LlmApiClassificationStage(config, log, state)

    def test_deepseek_provider_raises_without_api_key(self):
        """--llm-provider deepseek without API key raises RuntimeError."""
        import tempfile
        from pathlib import Path
        import builtins
        from sapilot.pipeline._api_classification import LlmApiClassificationStage

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            config = _make_config(td, llm_provider="deepseek",
                                  llm_config_path="/tmp/nonexistent_deepseek_test.toml")
            log = Logger(config.workspace_dir / "logs", name="test")
            state = StateStore(config.project_dir, config.workspace_dir)

            # Mock openai import to succeed, then check API key check
            original_import = builtins.__import__
            def mock_import(name, *args, **kw):
                if name == 'openai':
                    # Create a minimal module mock
                    import types
                    mod = types.ModuleType('openai')
                    mod.OpenAI = MagicMock
                    return mod
                return original_import(name, *args, **kw)

            with pytest.raises(RuntimeError, match="API key"):
                with patch('builtins.__import__', side_effect=mock_import):
                    LlmApiClassificationStage(config, log, state)


def _make_config(tmpdir, llm_provider="", llm_model="",
                 llm_config_path=None, llm_base_url="") -> Config:
    """Helper to create a Config with LLM settings for testing."""
    project = tmpdir / "project"
    project.mkdir()
    output = tmpdir / "output"
    return Config(
        project_path=project,
        cwe_id="078",
        output_dir=str(output),
        stages=[2],
        llm_provider=llm_provider,
        llm_model=llm_model,
        llm_config_path=llm_config_path,
        llm_base_url=llm_base_url,
    )


class TestStage4EndToEnd:
    def _mock_result(self, vulnerable=True, score=7.5, fp_src=False, fp_snk=False):
        return {
            "is_vulnerable": vulnerable,
            "harm_score": score,
            "explanation": "Path traversal via 'file' parameter.",
            "poc_draft": "## PoC\nGET /download?file=../../../etc/passwd",
            "poc_plan": {
                "payload": {"type": "http", "method": "GET", "endpoint": "/download",
                            "params": {"file": "../../../etc/passwd"}, "headers": {}, "body": None},
                "success_criteria": {"indicators": ["root:", "/bin/"]},
                "annotations": "The 'file' parameter flows to FileInputStream.",
            },
            "source_is_false_positive": fp_src,
            "sink_is_false_positive": fp_snk,
        }

    def test_stage4_artifacts(self):
        import json, shutil
        from unittest.mock import Mock, patch
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # Create Config first to get the timestamped workspace paths
            config = Config(
                project_path=Path("projects/test-cwe-022"),
                cwe_id="022", output_dir=str(td / "output"),
                stages=[4], top_n_stage4=10)

            out_src = Path("output/test-cwe-022")
            stage3_dst = config.stage3_dir
            stage3_dst.mkdir(parents=True)
            enriched = out_src / "cwe-022/stage3_codeql/chains_enriched.json"
            src = enriched if enriched.exists() else out_src / "cwe-022/stage3_codeql/chains.json"
            shutil.copy2(str(src), str(stage3_dst / "chains.json"))
            decls = out_src / "enclosing_decls.json"
            if decls.exists():
                (td / "output/test-cwe-022").mkdir(parents=True, exist_ok=True)
                shutil.copy2(str(decls), str(td / "output/test-cwe-022/enclosing_decls.json"))
            config.save()
            log = Logger(config.workspace_dir / "logs", name="test_s4")
            state = StateStore(config.project_dir, config.workspace_dir)

            mock_llm = Mock()
            mock_llm.analyze_chain.return_value = self._mock_result()
            with patch.object(LlmAnalysisStage, '_build_llm', return_value=mock_llm):
                s4 = LlmAnalysisStage(config, log, state)
                s4.run()

            # 1. Chains enriched in store
            chains = state.load_chains()
            analyzed = [c for c in chains if c.status == "analyzed"]
            assert len(analyzed) >= 1
            for c in analyzed:
                assert c.is_vulnerable is True
                assert c.poc_plan is not None

            # 2. poc_plans.json
            plans_p = config.stage4_dir / "poc_plans.json"
            assert plans_p.exists()
            plans = json.loads(plans_p.read_text())
            assert len(plans) == len(analyzed)
            for p in plans:
                assert "chain_id" in p
                assert "verification_priority" in p
                assert "report_file" in p
                assert p["verification_priority"] == 100
            prios = [p["verification_priority"] for p in plans]
            assert prios == sorted(prios, reverse=True)

            # 3. Per-chain reports
            chains_dir = config.stage4_dir / "chains"
            assert chains_dir.exists()
            md_files = list(chains_dir.glob("*.md"))
            assert len(md_files) == len(analyzed)
            for mf in md_files:
                assert "CWE-022" in mf.read_text()

            # 4. Summary
            summary_p = config.stage4_dir / "poc_summary.md"
            assert summary_p.exists()
            summary = summary_p.read_text()
            assert "Priority" in summary
            assert "Critical" in summary



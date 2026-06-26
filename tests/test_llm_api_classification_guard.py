from unittest.mock import Mock, patch

from sapilot._config import Config
from sapilot._logging import Logger
from sapilot.pipeline._api_classification import LlmApiClassificationStage
from sapilot._state import ApiRecord, StateStore


def test_stage2_downgrades_cross_cwe_known_sink(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    config = Config(
        project_path=project,
        cwe_id="022",
        output_dir=tmp_path / "output",
        stages=[2],
        llm_provider="deepseek",
    )
    config.save()
    log = Logger(config.workspace_dir / "logs", name="test")
    state = StateStore(config.project_dir, config.workspace_dir)

    state.save_apis([
        ApiRecord(
            "java.io.PrintWriter.println",
            "void println(String)",
            {"file": "HtmlRenderer.java", "line": 39},
            package="java.io",
            class_name="PrintWriter",
            method_name="println",
        )
    ])

    mock_llm = Mock()
    mock_llm.classify_api_batch.return_value = [{
        "api_name": "java.io.PrintWriter.println",
        "role": "sink",
        "confidence": 0.95,
        "reasoning": "writes attacker data to browser response",
        "sink_args": ["s"],
    }]

    with patch.object(LlmApiClassificationStage, "_build_llm", return_value=mock_llm):
        stage = LlmApiClassificationStage(config, log, state)
        stage.run()

    [api] = state.load_apis()
    assert api.classification == "irrelevant"
    assert api.classification_confidence == 0.0
    assert api.sink_args == []
    assert "CWE-079" in api.classification_reasoning

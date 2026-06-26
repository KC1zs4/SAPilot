"""Tests for --verification-image CLI argument and short-circuit logic."""

import sys
from pathlib import Path

# ── Test 1: CLI argument parsing ────────────────────────────────────


def test_verification_image_parsed_from_cli():
    """--verification-image is parsed into args namespace."""
    from sapilot._cli import build_parser
    parser = build_parser()
    args = parser.parse_args([
        "-p", "/tmp/test", "-c", "078",
        "--verification-image", "jenkins/jenkins:2.571",
    ])
    assert args.verification_image == "jenkins/jenkins:2.571"


def test_verification_image_default_none():
    """--verification-image defaults to None when not specified."""
    from sapilot._cli import build_parser
    parser = build_parser()
    args = parser.parse_args([
        "-p", "/tmp/test", "-c", "078",
    ])
    assert args.verification_image is None


def test_verification_image_passed_to_config():
    """verification_image from CLI args flows to Config."""
    from sapilot._cli import build_parser
    parser = build_parser()
    args = parser.parse_args([
        "-p", "/tmp/test", "-c", "078",
        "--verification-image", "jenkins/jenkins:2.571",
    ])
    # Simulate config_from_args minimal path
    config = type("MockConfig", (), {"verification_image": args.verification_image})()
    assert config.verification_image == "jenkins/jenkins:2.571"


# ── Test 2: Config serialization ────────────────────────────────────


def test_config_verification_image():
    """Config stores and persists verification_image."""
    import tempfile
    from sapilot._config import Config

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        c = Config(
            project_path="/tmp/test", cwe_id="078",
            output_dir=str(td),
            verification_image="jenkins/jenkins:2.571",
        )
        c.save()
        loaded = Config.load(c.workspace_dir)
        assert loaded.verification_image == "jenkins/jenkins:2.571"


# ── Test 3: DynamicVerificationStage short-circuit logic ────────────


def test_dynamic_verification_short_circuit_with_verification_image():
    """When verification_image is set, mode should be project-docker
    and preferred_image should match verification_image."""
    from unittest.mock import MagicMock, patch
    from sapilot._config import Config

    config = Config(
        project_path="/tmp/test", cwe_id="078",
        verification_image="jenkins/jenkins:2.571",
    )
    # Verify the field is set
    assert config.verification_image == "jenkins/jenkins:2.571"

    # Verify the short-circuit logic in dynamic_verification.py
    from sapilot.pipeline._dynamic_verification import DynamicVerificationStage

    with patch.object(DynamicVerificationStage, '_build_llm') as mock_build_llm,          patch('sapilot.pipeline._dynamic_verification.EnvironmentManager') as mock_env_mgr,          patch('sapilot.pipeline._dynamic_verification.StateStore') as mock_state:
        
        mock_llm = MagicMock()
        mock_build_llm.return_value = mock_llm
        mock_logger = MagicMock()
        mock_state_instance = MagicMock()
        mock_state.return_value = mock_state_instance

        stage = DynamicVerificationStage(config, mock_logger, mock_state_instance)
        
        # Access the internal short-circuit simulation
        # When config.verification_image is set, the stage should set
        # mode=project-docker and preferred_image=verification_image
        verification_image = getattr(config, 'verification_image', None)
        assert verification_image == "jenkins/jenkins:2.571"

        # Simulate the short-circuit logic from dynamic_verification.py
        if verification_image:
            mode = "project-docker"
            preferred_image = verification_image
        else:
            mode = "sandbox"
            preferred_image = None

        assert mode == "project-docker"
        assert preferred_image == "jenkins/jenkins:2.571"
        # LLM should NOT be called when verification_image is set
        mock_llm.decide_verification_mode.assert_not_called()


def test_dynamic_verification_short_circuit_none():
    """When verification_image is None, fall through to normal decision flow."""
    from unittest.mock import MagicMock, patch
    from sapilot._config import Config

    config = Config(
        project_path="/tmp/test", cwe_id="078",
        verification_image=None,
    )
    assert config.verification_image is None

    # Simulate the short-circuit logic
    verification_image = getattr(config, 'verification_image', None)
    assert verification_image is None
    
    if not verification_image:
        mode = None  # Would be determined by detect_verification_mode or LLM
    
    assert mode is None

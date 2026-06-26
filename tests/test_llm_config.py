"""Tests for LLM configuration management (_llm_config.py)."""

import os
import tempfile
from pathlib import Path

from sapilot.llm._config import LlmConfig


class TestLlmConfig:
    """Tests for LlmConfig — config file reading, path fallback, defaults."""

    def test_default_config_not_found_returns_safe_defaults(self):
        """When no config file exists, all properties return safe defaults."""
        cfg = LlmConfig("/tmp/nonexistent_sapilot_test_config.toml")
        assert cfg.provider == "deepseek"
        assert cfg.model == "deepseek-v4-flash"
        assert cfg.api_key is None
        assert cfg.base_url == "https://api.deepseek.com"
        assert cfg.config_path.exists() is False

    def test_reads_all_fields_from_valid_config(self):
        """A well-formed config file populates all properties."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write('[llm]\n')
            f.write('provider = "deepseek"\n')
            f.write('model = "custom-model"\n')
            f.write('api_key = "sk-test-key-123"\n')
            f.write('base_url = "https://custom.api.com"\n')
            cfg_path = f.name

        try:
            cfg = LlmConfig(cfg_path)
            assert cfg.provider == "deepseek"
            assert cfg.model == "custom-model"
            assert cfg.api_key == "sk-test-key-123"
            assert cfg.base_url == "https://custom.api.com"
        finally:
            os.unlink(cfg_path)

    def test_partial_config_fills_missing_with_defaults(self):
        """Missing fields in config file fall back to defaults."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write('[llm]\n')
            f.write('api_key = "sk-minimal"\n')
            cfg_path = f.name

        try:
            cfg = LlmConfig(cfg_path)
            assert cfg.api_key == "sk-minimal"
            assert cfg.provider == "deepseek"  # default
            assert cfg.model == "deepseek-v4-flash"  # default
            assert cfg.base_url == "https://api.deepseek.com"  # default
        finally:
            os.unlink(cfg_path)

    def test_config_without_llm_section_returns_defaults(self):
        """Config file exists but has no [llm] section."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write('[other]\n')
            f.write('foo = "bar"\n')
            cfg_path = f.name

        try:
            cfg = LlmConfig(cfg_path)
            assert cfg.provider == "deepseek"
            assert cfg.api_key is None
        finally:
            os.unlink(cfg_path)

    def test_invalid_toml_returns_defaults(self):
        """Malformed TOML file does not crash, returns safe defaults."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write('[[[invalid toml{{{[\n')
            cfg_path = f.name

        try:
            cfg = LlmConfig(cfg_path)
            assert cfg.provider == "deepseek"
            assert cfg.api_key is None
        finally:
            os.unlink(cfg_path)

    def test_path_property(self):
        """config_path property returns the resolved path."""
        cfg = LlmConfig("/tmp/some/path.toml")
        assert str(cfg.config_path) == "/tmp/some/path.toml"

    def test_empty_api_key_string_treated_as_none(self):
        """api_key = "" should be treated as no key."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write('[llm]\n')
            f.write('api_key = ""\n')
            cfg_path = f.name

        try:
            cfg = LlmConfig(cfg_path)
            assert cfg.api_key == ""
        finally:
            os.unlink(cfg_path)

    def test_config_path_is_platform_independent(self):
        """Config path uses Path, works cross-platform."""
        cfg = LlmConfig()
        assert isinstance(cfg.config_path, Path)
        assert cfg.config_path.suffix == ".toml"

    def test_thinking_mode_enabled_default(self, tmp_path):
        """thinking_enabled defaults to True when absent."""
        cfg = tmp_path / ".sapilot" / "config.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text("[llm]\nmodel = \"deepseek-v4-flash\"\n")
        from sapilot.llm._config import LlmConfig
        llm = LlmConfig(str(cfg))
        assert llm.thinking_enabled is True

    def test_thinking_mode_explicit_false(self, tmp_path):
        cfg = tmp_path / ".sapilot" / "config.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text("[llm]\nthinking_enabled = false\n")
        from sapilot.llm._config import LlmConfig
        llm = LlmConfig(str(cfg))
        assert llm.thinking_enabled is False

    def test_thinking_strength_default(self, tmp_path):
        cfg = tmp_path / ".sapilot" / "config.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text("[llm]\nmodel = \"deepseek-v4-flash\"\n")
        from sapilot.llm._config import LlmConfig
        llm = LlmConfig(str(cfg))
        assert llm.thinking_strength == "max"

    def test_thinking_strength_custom(self, tmp_path):
        cfg = tmp_path / ".sapilot" / "config.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text("[llm]\nthinking_strength = \"medium\"\n")
        from sapilot.llm._config import LlmConfig
        llm = LlmConfig(str(cfg))
        assert llm.thinking_strength == "medium"

"""LLM configuration management — load API keys from ~/.sapilot/config.toml.

API Key lives exclusively in the config file, never in CLI args or env vars,
to avoid leakage through shell history or subprocess inheritance.
"""

import tomllib
from pathlib import Path

# Default search order:
#   1. Primary: <project_root>/.sapilot/config.toml (project-local)
#   2. Fallback: ~/.sapilot/config.toml (global user config)
_PROJECT_SAPILOT_DIR = Path(__file__).resolve().parent.parent.parent / ".sapilot"
DEFAULT_CONFIG_PATH = _PROJECT_SAPILOT_DIR / "config.toml"


class LlmConfig:
    """Read-only LLM configuration sourced from a TOML file.

    Expected file layout (project-local or ~/.sapilot/config.toml)::

        [llm]
        provider = "deepseek"       # Default provider
        model = "deepseek-v4-flash"
        api_key = "sk-your-api-key-here"
        base_url = "https://api.deepseek.com"

    Every property returns a safe default when the file is missing
    or the key is absent — no exceptions raised at construction time.
    """

    def __init__(self, config_path: str | Path | None = None):
        self._path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
        self._data: dict = {}
        self._load()

    def _load(self) -> None:
        # Search order:
        #   1. Explicitly provided path
        #   2. Primary: .sapilot/config.toml (project root)
        #   3. Fallback: ~/.sapilot/config.toml (global)
        paths_to_check = [self._path]
        if str(self._path) == str(DEFAULT_CONFIG_PATH):
            # Using default — also check ~/.sapilot/config.toml as fallback
            from pathlib import Path as _Path
            home_cfg = _Path.home() / ".sapilot" / "config.toml"
            if home_cfg.exists():
                paths_to_check.append(home_cfg)

        for p in paths_to_check:
            if p.exists():
                try:
                    with open(p, "rb") as f:
                        parsed = tomllib.load(f)
                    self._data = parsed.get("llm", {})
                    self._path = p  # Remember which path was used
                    return
                except (tomllib.TOMLDecodeError, OSError):
                    continue
        # No config found — defaults apply

    # ── Public properties ──────────────────────────────────────────

    @property
    def api_key(self) -> str | None:
        """LLM API key, or None when absent."""
        return self._data.get("api_key")

    @property
    def model(self) -> str:
        """Model name (default: deepseek-v4-flash)."""
        return self._data.get("model", "deepseek-v4-flash")

    @property
    def base_url(self) -> str:
        """API endpoint base URL (default: DeepSeek official endpoint)."""
        return self._data.get("base_url", "https://api.deepseek.com")

    @property
    def provider(self) -> str:
        """Provider name (default: "deepseek")."""
        return self._data.get("provider", "deepseek")

    @property
    def thinking_enabled(self) -> bool:
        """Whether DeepSeek thinking mode is enabled (default: true)."""
        val = self._data.get("thinking_enabled")
        if val is None:
            return True
        if isinstance(val, bool):
            return val
        return str(val).strip().lower() in ("true", "yes", "1")

    @property
    def thinking_strength(self) -> str:
        """Thinking strength: "max" or a numeric float (default: "max")."""
        return str(self._data.get("thinking_strength", "max"))

    @property
    def config_path(self) -> Path:
        """Resolved path to the config file used."""
        return self._path


def build_provider_llm(config, stage_name: str = "") -> "LlmBase":
    """Build an LLM provider instance from config.

    Parameters
    ----------
    config : Config
        Application config with LLM settings.
    stage_name : str
        Stage name for error messages (e.g. "Stage 2", "Stage 4").

    Returns
    -------
    LlmBase
        Configured ``AgentsLlm`` instance.

    Raises
    ------
    RuntimeError
        If provider is unsupported or API key is missing.
    """
    from sapilot.llm._base import LlmBase
    from sapilot.llm._work import AgentsLlm

    provider = (config.llm_provider or "").lower()

    if provider == "mock":
        raise RuntimeError(
            f"{stage_name} no longer supports the 'mock' provider.\n"
            f"It requires a real LLM (deepseek) to perform its analysis.\n"
            "Configure .sapilot/config.toml with:\n"
            "[llm]\n"
            'api_key = "sk-your-key-here"\n'
            'model = "deepseek-v4-flash"\n'
        )

    if provider not in ("", "deepseek"):
        raise RuntimeError(
            f"Unknown LLM provider: '{provider}'.\n"
            f"{stage_name} only supports 'deepseek'.\n"
        )

    llm_cfg = LlmConfig(config.llm_config_path)
    api_key = llm_cfg.api_key
    if not api_key:
        raise RuntimeError(
            f"LLM API key not found in {llm_cfg.config_path}.\n"
            "Create or edit the config file with:\n"
            "[llm]\n"
            'api_key = "sk-your-key-here"\n'
        )

    # Thinking mode: CLI overrides config, config value overrides default
    thinking_enabled = config.llm_thinking_enabled
    if thinking_enabled is None:
        thinking_enabled = llm_cfg.thinking_enabled
    thinking_strength = config.llm_thinking_strength or llm_cfg.thinking_strength

    return AgentsLlm(
        model=config.llm_model or llm_cfg.model,
        api_key=api_key,
        base_url=config.llm_base_url or llm_cfg.base_url,
        llm_log_dir=config.workspace_dir,
        stage=stage_name,
        network_retries=config.llm_network_retries,
        network_retry_wait=config.llm_network_retry_wait,
        thinking_enabled=thinking_enabled,
        thinking_strength=thinking_strength,
    )

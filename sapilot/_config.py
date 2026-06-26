"""Configuration module for SAPilot."""
from datetime import datetime

from pathlib import Path

# Project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Default output root
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "output"

import json

class Config:
    """Application configuration, overridable via constructor kwargs."""

    def __init__(
        self,
        project_path: str | Path | None = None,
        cwe_id: str | None = None,
        language: str = "java",
        output_dir: str | Path | None = None,
        codeql_path: str = "codeql",
        codeql_db_path: str | Path | None = None,
        top_n_stage1: int = -1,
        top_n_stage2: int = -1,
        top_n_stage3: int = 50,
        top_n_stage4: int = 10,
        top_n_stage5: int = 5,
        max_analysis_turns: int = 40,
        report_review_iterations: int = 2,
        api_classification_batch_size: int = 30,
        llm_provider: str = "",
        llm_model: str = "",
        llm_config_path: str | None = None,
        llm_base_url: str = "",
        llm_network_retries: int = 3,
        llm_network_retry_wait: int = 10,
        llm_thinking_enabled: bool | None = None,
        llm_thinking_strength: str | None = None,
        max_verification_attempts: int = 3,
        resume: str | None = None,
        stages: list[int] | None = None,
        run_id: str | None = None,
        verification_mode: str = "auto",
        sandbox_image: str = "sapilot-sandbox-java:latest",
        setup_attempts: int = 3,
        setup_max_turns: int = 45,
        setup_timeout: int = 300,
        verification_timeout: int = 600,
        verify_max_turns: int = 45,
        preserve_containers: bool = True,
        report_format: str = "markdown",
        cleanup_containers: bool = False,
        verification_image: str | None = None,
    ):
        self.project_path = Path(project_path).resolve() if project_path else None
        self.cwe_id = cwe_id
        self.language = language
        self.codeql_path = codeql_path

        # CodeQL database path — defaults to <project_path>/../<project_name>-codeql-db
        if codeql_db_path:
            self.codeql_db_path = Path(codeql_db_path)
        elif self.project_path:
            parent = self.project_path.parent
            name = self.project_path.name
            self.codeql_db_path = parent / f"{name}-codeql-db"
        else:
            self.codeql_db_path = None

        self.top_n_stage2 = top_n_stage2
        self.top_n_stage3 = top_n_stage3
        self.top_n_stage4 = top_n_stage4
        self.top_n_stage5 = top_n_stage5
        self.max_analysis_turns = max_analysis_turns
        self.report_review_iterations = report_review_iterations
        self.top_n_stage1 = top_n_stage1
        self.api_classification_batch_size = api_classification_batch_size
        self.max_verification_attempts = max_verification_attempts

        # LLM provider settings (empty string = read from ~/.sapilot/config.toml)
        self.llm_provider = llm_provider
        self.llm_model = llm_model
        self.llm_config_path = llm_config_path
        self.llm_base_url = llm_base_url
        self.llm_network_retries = llm_network_retries
        self.llm_network_retry_wait = llm_network_retry_wait
        self.llm_thinking_enabled = llm_thinking_enabled
        self.llm_thinking_strength = llm_thinking_strength

        # Stage 2 requires a real LLM provider
        if not self.llm_provider:
            self.llm_provider = "deepseek"
        self.resume = resume
        self.stages = stages or [1, 2, 3, 4]

        # Build output workspace path
        if self.project_path and self.cwe_id:
            safe_name = self.project_path.name.replace(" ", "_")
            output_base = Path(output_dir) if output_dir else DEFAULT_OUTPUT_DIR
            self._project_dir = output_base / safe_name

            if resume:
                # Resume mode: auto-detect latest run, or use specific run ID
                self.resume_source_dir = self._resolve_resume_source()
                self.run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            else:
                # Fresh run: generate new timestamp.
                self.resume_source_dir = None
                self.run_id = run_id if run_id else datetime.now().strftime("%Y%m%d_%H%M%S")

            self.workspace_dir = self._project_dir / f"cwe-{self.cwe_id}" / self.run_id
        else:
            self._project_dir = None
            self.workspace_dir = Path(DEFAULT_OUTPUT_DIR) / "unknown" / "default"
            self.resume_source_dir = None
        self.verification_mode = verification_mode
        self.sandbox_image = sandbox_image
        self.setup_attempts = setup_attempts
        self.setup_max_turns = setup_max_turns
        self.setup_timeout = setup_timeout
        self.verification_timeout = verification_timeout
        self.verify_max_turns = verify_max_turns
        self.preserve_containers = preserve_containers
        self.report_format = report_format
        self.cleanup_containers = cleanup_containers
        self.verification_image = verification_image
        self.config_path = self.workspace_dir / "config.json"



    @property
    def project_dir(self) -> Path:
        """Project-level working directory (CWE-agnostic).

        Shared across all CWE runs for the same project.
        Path: <output_base>/<safe_project_name>/
        """
        return getattr(self, '_project_dir', None) or self.workspace_dir.parent

    @property
    def common_cache_dir(self) -> Path:
        """Project-level API classification cache directory.

        Path: <output_base>/.cache/<safe_project_name>/
        All CWE workspaces for the same project share the file location, but
        entries are keyed by CWE to avoid reusing one weakness class's API role
        labels for another.
        """
        if self.project_path:
            safe_name = self.project_path.name.replace(" ", "_")
            return self.project_dir.parent / ".cache" / safe_name
        return DEFAULT_OUTPUT_DIR / ".cache" / "unknown"

    @property
    def stage1_dir(self) -> Path:
        return self.project_dir / "stage1_apis"

    @property
    def stage3_dir(self) -> Path:
        return self.workspace_dir / "stage3_codeql"

    @property
    def stage4_dir(self) -> Path:
        return self.workspace_dir / "stage4_llm"

    @property
    def stage5_dir(self) -> Path:
        return self.workspace_dir / "stage5_verify"

    @property
    def output_dir(self) -> Path:
        return self.workspace_dir / "output"

    @property
    def projects_home(self) -> Path:
        """Directory where imported project zips are extracted.

        Defaults to <project_root>/projects/.  Can be overridden
        via the --projects-dir CLI argument.
        """
        return PROJECT_ROOT / "projects"

    def _resolve_resume_source(self) -> Path:
        """Determine the source run directory for resume mode.

        Returns
        -------
        Path
            The run directory to copy intermediate results from.

        Raises
        ------
        ValueError
            When resume mode is active but no suitable source is found.
        """
        if not self.project_path or not self.cwe_id:
            raise ValueError("Project path and CWE are required for resume")

        cwe_dir = self._project_dir / f"cwe-{self.cwe_id}"

        if self.resume == "auto" or self.resume is True:
            # Auto-detect: find the latest run directory by timestamp
            if not cwe_dir.exists():
                raise ValueError(
                    f"No previous runs found for CWE-{self.cwe_id} "
                    f"at {cwe_dir}"
                )
            run_dirs = sorted([d for d in cwe_dir.iterdir() if d.is_dir()])
            if not run_dirs:
                raise ValueError(
                    f"No previous run directories found for CWE-{self.cwe_id} "
                    f"at {cwe_dir}"
                )
            return run_dirs[-1]
        else:
            # Specific run ID
            src = cwe_dir / self.resume
            if not src.exists():
                raise ValueError(
                    f"Resume source directory not found: {src}. "
                    f"Run '--resume' without a value to auto-detect the latest run."
                )
            return src

    def save(self) -> None:
        """Persist configuration to workspace."""
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        data = {
            "project_path": str(self.project_path) if self.project_path else None,
            "resume": self.resume,
            "cwe_id": self.cwe_id,
            "language": self.language,
            "codeql_path": self.codeql_path,
            "codeql_db_path": str(self.codeql_db_path) if self.codeql_db_path else None,
            "top_n_stage2": self.top_n_stage2,
            "top_n_stage1": self.top_n_stage1,
            "top_n_stage3": self.top_n_stage3,
            "top_n_stage4": self.top_n_stage4,
            "top_n_stage5": self.top_n_stage5,
            "report_review_iterations": self.report_review_iterations,
            "max_analysis_turns": self.max_analysis_turns,
            "api_classification_batch_size": self.api_classification_batch_size,
            "max_verification_attempts": self.max_verification_attempts,
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "llm_config_path": str(self.llm_config_path) if self.llm_config_path else None,
            "llm_base_url": self.llm_base_url,
            "llm_network_retries": self.llm_network_retries,
            "llm_network_retry_wait": self.llm_network_retry_wait,
            "llm_thinking_enabled": self.llm_thinking_enabled,
            "llm_thinking_strength": self.llm_thinking_strength,
            "run_id": self.run_id,
            "verification_mode": self.verification_mode,
            "sandbox_image": self.sandbox_image,
            "setup_attempts": self.setup_attempts,
            "setup_max_turns": self.setup_max_turns,
            "setup_timeout": self.setup_timeout,
            "verification_timeout": self.verification_timeout,
            "verify_max_turns": self.verify_max_turns,
            "preserve_containers": self.preserve_containers,
            "report_format": self.report_format,
            "cleanup_containers": self.cleanup_containers,
            "verification_image": self.verification_image,
        }
        self.config_path.write_text(json.dumps(data, indent=2))

    @classmethod
    def load(cls, workspace_dir: str | Path) -> "Config":
        """Load configuration from a workspace directory."""
        workspace_dir = Path(workspace_dir)
        config_path = workspace_dir / "config.json"
        data = json.loads(config_path.read_text())
        resume_val = data.get("resume") or None
        return cls(
            project_path=data.get("project_path"),
            cwe_id=data.get("cwe_id"),
            language=data.get("language", "java"),
            codeql_path=data.get("codeql_path", "codeql"),
            codeql_db_path=data.get("codeql_db_path"),
            resume=resume_val,
            top_n_stage1=data.get("top_n_stage1", -1),
            top_n_stage2=data.get("top_n_stage2", -1),
            top_n_stage3=data.get("top_n_stage3", 50),
            top_n_stage4=data.get("top_n_stage4", 10),
            top_n_stage5=data.get("top_n_stage5", 5),
            report_review_iterations=data.get("report_review_iterations", 2),
            max_analysis_turns=data.get("max_analysis_turns", 40),
            api_classification_batch_size=data.get("api_classification_batch_size", 30),
            max_verification_attempts=data.get("max_verification_attempts", 3),
            llm_provider=data.get("llm_provider", ""),
            llm_model=data.get("llm_model", ""),
            llm_config_path=data.get("llm_config_path"),
            llm_base_url=data.get("llm_base_url", ""),
            llm_network_retries=data.get("llm_network_retries", 3),
            llm_network_retry_wait=data.get("llm_network_retry_wait", 10),
            llm_thinking_enabled=data.get("llm_thinking_enabled"),
            llm_thinking_strength=data.get("llm_thinking_strength"),
            run_id=data.get("run_id"),
            verification_mode=data.get("verification_mode", "auto"),
            sandbox_image=data.get("sandbox_image", "sapilot-sandbox-java:latest"),
            setup_attempts=data.get("setup_attempts", 3),
            setup_max_turns=data.get("setup_max_turns", 45),
            setup_timeout=data.get("setup_timeout", 300),
            verification_timeout=data.get("verification_timeout", 600),
            verify_max_turns=data.get("verify_max_turns", 45),
            preserve_containers=data.get("preserve_containers", True),
            report_format=data.get("report_format", "markdown"),
            cleanup_containers=data.get("cleanup_containers", False),
            verification_image=data.get("verification_image"),
        )

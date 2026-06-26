"""CLI argument parsing for SAPilot.

Provides command-line interface with intuitive grouping,
clear defaults, and descriptive error messages.
"""

import argparse
from pathlib import Path
from datetime import datetime

from sapilot._config import Config, PROJECT_ROOT


_SAPILOT_LOGO = r"""
    ███████╗ █████╗ ██████╗ ██╗██╗      ██████╗  ████████╗
    ██╔════╝██╔══██╗██╔══██╗██║██║     ██╔═══██╗ ╚══██╔══╝
    ███████╗███████║██████╔╝██║██║     ██║   ██║    ██║
    ╚════██║██╔══██║██╔═══╝ ██║██║     ██║   ██║    ██║
    ███████║██║  ██║██║     ██║███████╗╚██████╔╝    ██║
    ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝ ╚═════╝     ╚═╝
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sapilot",
        description="SAPilot \u2014 SAST LLM Pilot",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Import a project:
    sapilot --import-project /path/to/project.zip --force

  Run full pipeline (stages 1\u20135):
    sapilot --project ./projects/myapp --cwe 078 --language java

  Run specific stages only:
    sapilot --project ./projects/myapp --cwe 078 --stages 1,2,3

  Resume (reuse stages before --stages minimum):
    sapilot --project ./projects/myapp --cwe 078 --stages 4,5 --resume

  Resume from a specific run:
    sapilot --project ./projects/myapp --cwe 078 --stages 4,5 --resume 20260703_201555

  Limit analysis scope:
    sapilot --project ./projects/myapp --cwe 078 \
        --top-n-api 50 --top-n-chains 20 --top-n-analyze 5

  Dynamic verification:
    sapilot --project ./projects/myapp --cwe 078 \
        --sandbox-image my-sandbox:latest \
        --no-preserve-containers
""",
    )

    # \u2500\u2500 Required (analysis mode) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    group = parser.add_argument_group("Analysis Arguments")
    group.add_argument(
        "--project", "-p",
        type=str,
        default=None,
        help="Path to the target project directory (required for analysis)",
    )
    group.add_argument(
        "--cwe", "-c",
        type=str,
        default=None,
        help="CWE identifier, e.g. '078', 'CWE-078', 'cwe-78' (required for analysis)",
    )
    group.add_argument(
        "--language", "-l",
        type=str,
        default="java",
        help="Target language (default: java)",
    )

    # \u2500\u2500 Import mode \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    group = parser.add_argument_group("Import Mode")
    group.add_argument(
        "--import-project",
        type=str,
        default=None,
        help="Path to a zip archive to import as a project. "
             "When specified, the tool imports the zip and exits.",
    )
    group.add_argument(
        "--projects-dir",
        type=str,
        default=None,
        help="Directory where imported projects are stored (default: ./projects)",
    )
    group.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite an existing project directory during import",
    )

    # \u2500\u2500 Project & output \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    group = parser.add_argument_group("Project & Output Options")
    group.add_argument(
        "--output-dir", "-o",
        type=str,
        default=None,
        help="Output directory root (default: ./output)",
    )
    group.add_argument(
        "--codeql-path",
        type=str,
        default="codeql",
        help="Path to the CodeQL CLI binary (default: 'codeql')",
    )
    group.add_argument(
        "--codeql-db-timeout",
        type=int,
        default=600,
        help="Timeout in seconds for CodeQL database creation (default: 600). "

             "Large projects like Jenkins may need a longer timeout.",
    )
    group.add_argument(
        "--codeql-db",
        type=str,
        default=None,
        help="Path to existing CodeQL database (optional, auto-detected by default)",
    )

    # \u2500\u2500 Pipeline stages \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    group = parser.add_argument_group("Pipeline Stage Selection")
    group.add_argument(
        "--stages",
        type=str,
        default="1,2,3,4,5",
        help="Comma-separated stage numbers to run (default: 1,2,3,4,5)",
    )
    group.add_argument(
        "--stage",
        type=int,
        default=None,
        help="Run a single stage (overrides --stages)",
    )
    group.add_argument(
        "--resume", "-r",
        nargs="?",
        const="auto",
        default=None,
        help="Reuse results from stages before --stages' minimum value. "
             "Use without a value to auto-detect the latest run, "
             "or specify a run directory ID (e.g. --resume 20260703_201555). "
             "Example: --stages 4,5 --resume reuses stages 1-3 from the "
             "latest previous run and runs stages 4-5 fresh.",
    )

    # \u2500\u2500 Top-N limits \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    group = parser.add_argument_group("Top-N Limits (\u20131 = unlimited)")
    group.add_argument(
        "--top-n-api",
        type=int,
        default=-1,
        help="Max APIs to extract in stage 1 (default: -1 = unlimited)",
    )
    group.add_argument(
        "--top-n-llm-apis",
        type=int,
        default=-1,
        help="Max APIs to classify via LLM in stage 2 (default: -1 = unlimited)",
    )
    group.add_argument(
        "--api-classification-batch-size",
        type=int,
        default=30,
        help="Batch size for LLM API classification (default: 30)",
    )
    group.add_argument(
        "--top-n-chains",
        type=int,
        default=50,
        help="Max chains to model in stage 3 (default: 50)",
    )
    group.add_argument(
        "--top-n-analyze",
        type=int,
        default=10,
        help="Max chains to analyze in stage 4 (default: 10)",
    )
    group.add_argument(
        "--report-review-iterations",
        type=int,
        default=2,
        help="Max iterations for LLM report quality review in stages 4-5 (default: 2)",
    )
    group.add_argument(
        "--max-analysis-turns",
        type=int,
        default=40,
        help="Max ReAct tool-calling turns for chain analysis in stage 4 (default: 40). "
             "LLM decides when to stop early once sufficient evidence is gathered.",
    )
    group.add_argument(
        "--top-n-verify",
        type=int,
        default=5,
        help="Max chains to verify in stage 5 (default: 5)",
    )

    # \u2500\u2500 LLM configuration \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    group = parser.add_argument_group("LLM Configuration")
    group.add_argument(
        "--llm-provider",
        type=str,
        default=None,
        help="LLM provider (default: deepseek). "
             "'mock' is no longer supported for Stage 2.",
    )
    group.add_argument(
        "--llm-config",
        type=str,
        default=None,
        help="Path to LLM config file (default: .sapilot/config.toml)",
    )
    group.add_argument(
        "--llm-model",
        type=str,
        default=None,
        help="LLM model name (default: read from config, or deepseek-v4-flash)",
    )
    group.add_argument(
        "--llm-base-url",
        type=str,
        default=None,
        help="LLM API base URL (default: read from config, or https://api.deepseek.com)",
    )
    group.add_argument(
        "--llm-network-retries",
        type=int,
        default=3,
        help="Number of network retries for LLM API calls (default: 3). "
             "Network retries do not consume the API-call retry budget.",
    )
    group.add_argument(
        "--llm-network-retry-wait",
        type=int,
        default=10,
        help="Base wait in seconds for the first network retry; "
             "doubled on each subsequent retry (default: 10). "
             "Default total backoff ~1 minute.",
    )
    group.add_argument(
        "--llm-thinking-enabled",
        type=str,
        default=None,
        help="Enable DeepSeek thinking mode (true/false, default: from config or true). "
             "See https://api-docs.deepseek.com/guides/thinking_mode",
    )
    group.add_argument(
        "--llm-thinking-strength",
        type=str,
        default=None,
        help='DeepSeek thinking strength: "max" or numeric value (default: from config or "max"). '
             "See https://api-docs.deepseek.com/guides/thinking_mode",
    )

    # \u2500\u2500 Stage 5: Dynamic verification \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
    group = parser.add_argument_group("Dynamic Verification (Stage 5)")
    group.add_argument(
        "--verification-mode",
        type=str,
        default="auto",
        help="Verification mode: auto, project-docker, sandbox (default: auto)",
    )
    group.add_argument(
        "--sandbox-image",
        type=str,
        default="sapilot-sandbox-java:latest",
        help="Pre-built sandbox Docker image (default: sapilot-sandbox-java:latest)",
    )

    group.add_argument(
        "--verification-image",
        type=str,
        default=None,
        help="Pre-built Docker image to use for dynamic verification "
             "(e.g. jenkins/jenkins:2.571). When specified, overrides "
             "auto-detection and the LLM's mode decision, using this image "
             "directly as a project-docker target. (default: none, auto-detect)",
    )
    group.add_argument(
        "--setup-attempts",
        type=int,
        default=3,
        help="Max setup attempts per chain in Phase 1 (default: 3)",
    )
    group.add_argument(
        "--setup-timeout",
        type=int,
        default=300,
        help="Max setup time per chain in seconds (default: 300)",
    )

    group.add_argument(
        "--setup-max-turns",
        type=int,
        default=45,
        help="Max tool-calling turns for environment setup Agent (default: 45)",
    )
    group.add_argument(
        "--verification-timeout",
        type=int,
        default=600,
        help="Max verification time per chain in seconds (default: 600)",
    )

    group.add_argument(
        "--verify-max-turns",
        type=int,
        default=45,
        help="Max tool-calling turns for verification Agent (default: 45)",
    )
    group.add_argument(
        "--no-preserve-containers",
        action="store_true",
        default=False,
        help="Delete containers after verification (default: preserve containers)",
    )
    group.add_argument(
        "--cleanup-containers",
        nargs="?",
        const=True,
        default=False,
        help="Clean up preserved containers. Optional name suffix filter"
             " (e.g. --cleanup-containers 66f6)",
    )
    group.add_argument(
        "--report-format",
        type=str,
        default="markdown",
        
        help="Report output format (default: markdown)",
    )
    group.add_argument(
        "--max-attempts",
        type=int,
        default=3,
        help="Max PoC execution attempts per chain in stage 5 (default: 3)",
    )

    return parser


def _normalize_cwe(raw: str) -> str:
    """Normalize CWE identifier to zero-padded 3-digit form.

    Accepts: '089', 'CWE-089', '78', 'cwe-78', 'CWE-78'.
    Returns: '089', '078', etc.
    """
    cwe = raw.upper().replace("CWE-", "").strip()
    try:
        num = int(cwe)
        return f"{num:03d}"
    except ValueError:
        return cwe


def resolve_import(args: argparse.Namespace) -> Path | None:
    """Handle ``--import-project`` if specified; return the imported path or None."""
    if not args.import_project:
        return None

    from sapilot._project_importer import ProjectImporter

    projects_home = Path(args.projects_dir) if args.projects_dir else PROJECT_ROOT / "projects"
    return ProjectImporter.import_zip(
        args.import_project,
        projects_home=projects_home,
        force=args.force,
    )


def _parse_bool(val: str | None) -> bool | None:
    """Parse a string to bool or None."""
    if val is None:
        return None
    return str(val).strip().lower() in ("true", "yes", "1", "enabled")


def config_from_args(args: argparse.Namespace) -> Config:
    """Build a Config from parsed CLI arguments."""
    if not args.project:
        raise ValueError(
            "--project is required for analysis mode. "
            "Use --import-project to import a zip first."
        )
    if not args.cwe:
        raise ValueError(
            "--cwe is required for analysis mode. "
            "Use --cwe (or -c) to specify the CWE identifier, e.g. '078'."
        )

    # Parse stage numbers
    if args.stage is not None:
        stage_list = [args.stage]
    else:
        stage_list = [int(s.strip()) for s in args.stages.split(",") if s.strip()]

    cwe_id = _normalize_cwe(args.cwe)

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")

    return Config(
        project_path=Path(args.project),
        cwe_id=cwe_id,
        resume=args.resume,  # None, "auto", or a specific run ID string
        language=args.language,
        output_dir=args.output_dir,
        codeql_path=args.codeql_path,
        codeql_db_path=args.codeql_db,
        top_n_stage1=args.top_n_api,
        top_n_stage2=args.top_n_llm_apis,
        top_n_stage3=args.top_n_chains,
        top_n_stage4=args.top_n_analyze,
        top_n_stage5=args.top_n_verify,
        max_analysis_turns=args.max_analysis_turns,
        report_review_iterations=args.report_review_iterations,
        api_classification_batch_size=args.api_classification_batch_size,
        llm_provider=args.llm_provider or "",
        llm_model=args.llm_model or "",
        llm_config_path=args.llm_config,
        llm_base_url=args.llm_base_url or "",
        llm_network_retries=args.llm_network_retries,
        llm_network_retry_wait=args.llm_network_retry_wait,
        llm_thinking_enabled=_parse_bool(args.llm_thinking_enabled) if args.llm_thinking_enabled is not None else None,
        llm_thinking_strength=args.llm_thinking_strength,
        verification_mode=args.verification_mode or "auto",
        verification_image=args.verification_image,
        sandbox_image=args.sandbox_image or "sapilot-sandbox-java:latest",
        setup_attempts=args.setup_attempts or 3,
        setup_timeout=args.setup_timeout or 300,
        setup_max_turns=args.setup_max_turns or 45,
        verification_timeout=args.verification_timeout or 600,
        verify_max_turns=args.verify_max_turns or 45,
        preserve_containers=not args.no_preserve_containers,
        report_format=args.report_format,
        cleanup_containers=bool(args.cleanup_containers),
        max_verification_attempts=args.max_attempts,
        stages=stage_list,
        run_id=run_id,
    )

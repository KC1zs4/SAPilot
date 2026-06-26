"""Main orchestrator — runs selected pipeline stages in order."""

from pathlib import Path
import sys
import subprocess
import traceback
from sapilot._project_importer import ProjectImporter


from sapilot._cli import build_parser, config_from_args, resolve_import, _SAPILOT_LOGO
from sapilot._config import Config
from sapilot._logging import Logger
from sapilot._state import StateStore
from sapilot.pipeline._api_extraction import ApiExtractionStage
from sapilot.pipeline._api_classification import LlmApiClassificationStage
from sapilot.pipeline._codeql_modeling import CodeqlModelingStage
from sapilot.pipeline._chain_analysis import LlmAnalysisStage
from sapilot.pipeline._dynamic_verification import DynamicVerificationStage

class Analyzer:
    """Orchestrates pipeline execution across selected stages."""

    def __init__(self, config: Config):
        self.config = config

        # Prepare workspace and logger
        config.save()
        log_dir = config.workspace_dir / "logs" / "cli"
        self.log = Logger(log_dir, name="sapilot")
        self.state = StateStore(config.project_dir, config.workspace_dir)

        # Copy intermediate data from resume source to new workspace
        self._copy_resume_data()

    def _copy_resume_data(self) -> None:
        """Copy intermediate results from the resume source directory
        to the new output workspace.  Only copies results for stages
        *before* the minimum selected stage, since selected stages
        always run fresh.

        Copied items:
          - stage3_codeql/chains.json  (if min_stage > 3)
          - stage4_llm/                (if min_stage > 4)

        The resume source is preserved intact.
        """
        src = getattr(self.config, 'resume_source_dir', None)
        if not src or not src.exists():
            return

        import shutil

        min_stage = min(self.config.stages)

        pairs = []
        if min_stage > 3:
            pairs.append(("stage3_codeql/chains.json", "stage3_codeql/chains.json"))
        if min_stage > 4:
            pairs.append(("stage4_llm", "stage4_llm"))

        if not pairs:
            self.log.info(
                f"Resume: min stage = {min_stage}, no intermediate results to copy",
                phase="",
            )
            return

        for rel_src, rel_dst in pairs:
            path_src = src / rel_src
            path_dst = self.config.workspace_dir / rel_dst
            if not path_src.exists():
                self.log.warn(
                    f"Resume: source {rel_src} not found in {src.name}, skipping",
                    phase="",
                )
                continue
            if path_src.is_file():
                path_dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(str(path_src), str(path_dst))
                self.log.info(
                    f"Resume: copied {rel_src} from {src.name} to {self.config.workspace_dir.name}",
                    phase="",
                )
            elif path_src.is_dir():
                if path_dst.exists():
                    shutil.rmtree(str(path_dst))
                shutil.copytree(str(path_src), str(path_dst))
                self.log.info(
                    f"Resume: copied {rel_src}/ from {src.name} to {self.config.workspace_dir.name}",
                    phase="",
                )
        self._print_summary(src)

    def _print_summary(self, src: Path) -> None:
        """Print a clear one-line summary of what was resumed."""
        src_run = src.name
        dst_run = self.config.workspace_dir.name
        summary = (
            f"Source: {src_run}  ->  Output: {dst_run}  "
            f"({self.config.project_path.name}, CWE-{self.config.cwe_id})"
        )
        self.log.info(summary, phase="Resume")

    _STAGES: dict[int, type] = {
        1: ApiExtractionStage,
        2: LlmApiClassificationStage,
        3: CodeqlModelingStage,
        4: LlmAnalysisStage,
        5: DynamicVerificationStage,
    }

    def run(self) -> None:
        """Execute selected stages in order."""
        stages = self._STAGES
        selected = self.config.stages

        self.log.info(
            f"Starting analysis: project={self.config.project_path}, "
            f"CWE={self.config.cwe_id}, stages={selected}",
            phase="",
        )
        self.log.info(f"CLI: {' '.join(sys.argv)}", phase="CLI")

        for num in sorted(selected):
            if num not in stages:
                self.log.warn(f"Unknown stage {num}, skipping", phase="")
                continue

            stage_cls = stages[num]
            stage = stage_cls(self.config, self.log, self.state)
            sep = "=" * 60
            self.log.info(f"", phase="")
            self.log.info(f"{sep}", phase="")
            self.log.info(f"  Stage {num}: {stage_cls.description()}", phase="")
            self.log.info(f"{sep}", phase="")

            top_n = self._get_top_n(num)
            stage.run(top_n=top_n)

        self.log.info("Analysis complete", phase="")

    def _get_top_n(self, stage_num: int) -> int | None:
        """Map stage number to its top-N config value."""
        mapping = {
            1: self.config.top_n_stage1,
            2: self.config.top_n_stage2,
            3: self.config.top_n_stage3,
            4: self.config.top_n_stage4,
            5: self.config.top_n_stage5,
        }
        return mapping.get(stage_num)

def main() -> None:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args()

    # Bare invocation (no arguments at all) → show banner
    if len(sys.argv) < 2:
        print(_SAPILOT_LOGO)
        print("SAPilot \u2014 SAST LLM Pilot\n")
        print("Usage:  sapilot -p <path> -c <CWE-ID> [--language <lang>]")
        print("        sapilot --import-project <file.zip>")
        print("        sapilot --help")
        sys.exit(0)

    # Standalone cleanup-containers mode — scan Docker for sapilot-* containers
    if args.cleanup_containers:

        suffix = args.cleanup_containers
        filter_name = f"sapilot-{suffix}" if isinstance(suffix, str) else "sapilot-"
        result = subprocess.run(
            ["docker", "ps", "-a", "--filter", f"name={filter_name}",
             "--format", "{{.ID}} {{.Names}}"],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            for line in result.stdout.strip().splitlines():
                parts = line.split()
                cid = parts[0]
                name = parts[1] if len(parts) > 1 else cid[:12]
                subprocess.run(["docker", "rm", "--force", cid],
                               capture_output=True, timeout=30)
                print(f"Removed container: {name}")
        else:
            print(f"No containers found matching '{filter_name}'")
        return

    try:
        imported = resolve_import(args)
        if imported:
            print(f"Project imported to: {imported.resolve()}")

            # Initialize CodeQL database after extraction

            db = ProjectImporter.init_codeql_db(
                imported,
                codeql_path=args.codeql_path or "codeql",
                language=args.language or "java",
                timeout=getattr(args, "codeql_db_timeout", 600) or 600,
            )
            if db:
                print(f"CodeQL database: {db}")
            else:
                print(f"CodeQL database not created "
                      f"(CLI unavailable or build failed)")

            print(f"Run analysis with: sapilot --project {imported} --cwe <CWE-ID>")
            return

        config = config_from_args(args)
        analyzer = Analyzer(config)
        analyzer.run()
    except Exception as e:
        import traceback; traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()

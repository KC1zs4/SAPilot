"""Project importer — import zip archives as analysis targets.

Supports importing zip projects into a configurable projects directory.
The project directory name is derived from the zip filename (stripping the
``.zip`` extension), enabling multiple versions of the same project to
coexist without collision.
"""

import zipfile
from pathlib import Path
import shutil
import subprocess as sp

class ProjectImporterError(Exception):
    """Raised when a project import operation fails."""

class ProjectImporter:
    """Handle import of zip-based project archives."""

    @staticmethod
    def import_zip(
        zip_path: str | Path,
        projects_home: str | Path,
        force: bool = False,
    ) -> Path:
        """Extract a zip project to the projects directory.

        Parameters
        ----------
        zip_path : str | Path
            Path to the zip archive.
        projects_home : str | Path
            Root directory where projects are stored.
        force : bool
            If True, overwrite an existing directory. If False, raise
            ``ProjectImporterError`` when the target already exists.

        Returns
        -------
        Path
            Absolute path to the extracted project directory.

        Raises
        ------
        ProjectImporterError
            If the zip file is invalid, the target exists and ``force``
            is ``False``, or extraction fails.
        """
        zip_path = Path(zip_path).resolve()
        projects_home = Path(projects_home).resolve()

        if not zip_path.exists():
            raise ProjectImporterError(f"Zip file not found: {zip_path}")
        if not zip_path.is_file():
            raise ProjectImporterError(f"Not a file: {zip_path}")

        # Verify it's a valid zip
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                if zf.testzip():
                    raise ProjectImporterError(
                        f"Corrupt zip file: {zf.testzip()}"
                    )
        except zipfile.BadZipFile as e:
            raise ProjectImporterError(
                f"Invalid zip file: {e}"
            ) from e

        project_name = zip_path.stem  # "spark-2.7.1" from "spark-2.7.1.zip"
        target_dir = projects_home / project_name

        if target_dir.exists():
            if force:

                shutil.rmtree(target_dir)
            else:
                raise ProjectImporterError(
                    f"Target directory already exists: {target_dir}\n"
                    f"Use --force to overwrite."
                )

        target_dir.mkdir(parents=True, exist_ok=True)

        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(path=target_dir)
        except Exception as e:
            # Clean up partial extraction
            if target_dir.exists():

                shutil.rmtree(target_dir)
            raise ProjectImporterError(
                f"Extraction failed: {e}"
            ) from e

        # ── Detect nested top-level directory ──────────────────────
        # Many zips wrap content in a directory named after the archive.
        # If the target_dir contains exactly one child directory and no
        # other files, we flatten by promoting the child's content.
        return ProjectImporter._normalize_single_child(target_dir)

    @staticmethod
    def _normalize_single_child(target_dir: Path) -> Path:
        """Flatten a single-child directory if the zip had a wrapper.

        Some zips (e.g. ``spark-2.7.1.zip``) contain a top-level
        ``spark-2.7.1/`` directory with all content inside.  After
        extraction to ``projects/spark-2.7.1/``, the actual content
        ends up at ``projects/spark-2.7.1/spark-2.7.1/``.

        This method detects that case and promotes the child's content
        up one level, removing the now-empty parent.
        """
        children = list(target_dir.iterdir())
        if len(children) == 1 and children[0].is_dir():
            child = children[0]
            # Only flatten if it's a single nested directory with the
            # same name — this avoids accidentally flattening legitimate
            # single-subdirectory projects.
            if child.name == target_dir.name:

                temp_dir = target_dir.parent / f".{target_dir.name}_tmp"
                child.rename(temp_dir)
                target_dir.rmdir()
                temp_dir.rename(target_dir)
        return target_dir

    @staticmethod
    def list_projects(projects_home: str | Path) -> list[Path]:
        """List all imported project directories under *projects_home*.

        Returns directories that contain at least one source file
        (``.java``, ``.py``, etc.), which distinguishes real project
        directories from other artifacts.
        """
        projects_home = Path(projects_home)
        if not projects_home.exists():
            return []

        result: list[Path] = []
        for entry in sorted(projects_home.iterdir()):
            if entry.is_dir() and not entry.name.startswith("."):
                # Basic sanity: has at least one source file
                src_files = list(entry.rglob("*.java")) + list(entry.rglob("*.py"))
                if src_files:
                    result.append(entry)
        return result

    @staticmethod
    def init_codeql_db(
        project_path: str | Path,
        codeql_path: str = "codeql",
        language: str = "java",
        timeout: int = 600,
    ) -> Path | None:
        """Initialize a CodeQL database for an imported project, with reuse.

        The database is placed at ``<project_parent>/<project_name>-codeql-db/``
        (same convention as ``Config.codeql_db_path``).  If the database already
        exists and has a valid ``db-settings.json``, reuse is preferred.

        Returns the ``Path`` to the database on success, or ``None`` if CodeQL
        is unavailable or database creation fails (the import itself is never
        rolled back due to CodeQL failure).
        """



        project_path = Path(project_path).resolve()

        # 1. Check CodeQL availability
        if not shutil.which(codeql_path):
            return None

        # 2. Infer database path (same convention as Config)
        db_path = project_path.parent / f"{project_path.name}-codeql-db"

        # 3. Reuse existing valid database.  ``codeql-database.yml`` can also
        # exist in a skeleton left by a failed build, so require the dataset.
        if db_path.exists() and ProjectImporter._is_codeql_database_ready(
            db_path, language,
        ):
            return db_path

        # 4. Remove partial / corrupt database before re-creating
        if db_path.exists():
            shutil.rmtree(db_path)

        # 5. Create the database
        cmd = [
            codeql_path, "database", "create",
            str(db_path),
            f"--language={language}",
            "--source-root", str(project_path),
            "--overwrite",
        ]
        attempts = [cmd]
        if language == "java":
            attempts.append([*cmd, "--build-mode=none"])

        try:
            for create_cmd in attempts:
                result = sp.run(
                    create_cmd, capture_output=True, text=True, timeout=timeout,
                )
                if result.returncode == 0 and ProjectImporter._is_codeql_database_ready(
                    db_path, language,
                ):
                    return db_path
            return None
        except (FileNotFoundError, sp.TimeoutExpired):
            return None

    @staticmethod
    def _is_codeql_database_ready(db_path: Path, language: str) -> bool:
        if not (db_path / "codeql-database.yml").is_file():
            return False
        dataset = db_path / f"db-{language}"
        return dataset.is_dir() and (dataset / "semmlecode.dbscheme").is_file()

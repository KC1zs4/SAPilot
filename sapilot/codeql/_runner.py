"""CodeQL query runner — DB management, query execution, and result parsing.

This module provides a reusable interface for running bundled CodeQL queries
and parsing their tabular (CSV) and SARIF output.  It does *not* import any SAPilot
pipeline or stage classes, keeping it usable from multiple stages or
language implementations.
"""

import csv
import json
import shutil
import subprocess as sp
import uuid
from pathlib import Path
from sapilot.languages._base import LanguageBase
from typing import Any


class CodeqlRunner:
    """Manages CodeQL databases, runs bundled queries, and parses CSV output."""

    _QUERIES_DIR = Path(__file__).resolve().parent.parent / "queries"

    @staticmethod
    def _resolve_query(query_name: str, subdir: str | None = None) -> Path | None:
        base = CodeqlRunner._QUERIES_DIR
        candidates = []
        if subdir:
            candidates.append(base / subdir / f"{query_name}.ql")
        candidates.append(base / f"{query_name}.ql")
        for p in candidates:
            if p.exists():
                return p
        return candidates[0]

    def __init__(
        self,
        codeql_bin: str,
        workspace: Path,
        log,
    ) -> None:
        self._codeql = codeql_bin
        self._workspace = workspace
        self._log = log

    # ── Public API ──

    def is_available(self) -> bool:
        return shutil.which(self._codeql) is not None

    def ensure_database(self, project_path: Path, db_path: Path, lang) -> bool:
        if db_path.exists() and self._is_database_ready(db_path, lang.name):
            self._log.info(f"CodeQL database exists: {db_path}")
            return True
        if db_path.exists():
            self._log.warn(f"CodeQL database is incomplete; rebuilding: {db_path}")
        if not self.is_available():
            self._log.warn("CodeQL CLI not found; cannot create database")
            return False
        if not isinstance(lang, LanguageBase):
            self._log.error("ensure_database requires a LanguageBase instance")
            return False
        cmd = lang.get_codeql_create_cmd(project_path, db_path)
        if cmd and cmd[0] == "codeql":
            cmd[0] = self._codeql
        attempts = [cmd]
        fallback_cmd = self._buildless_fallback_cmd(cmd, lang.name)
        if fallback_cmd is not None:
            attempts.append(fallback_cmd)
        self._log.info(f"Creating CodeQL database: {db_path}")
        for index, create_cmd in enumerate(attempts, start=1):
            try:
                result = sp.run(
                    create_cmd, capture_output=True, text=True, timeout=600,
                )
                if result.returncode != 0:
                    self._log.warn(
                        f"CodeQL db create attempt {index} failed "
                        f"(exit={result.returncode}): {result.stderr[:500]}",
                    )
                    continue
                if self._is_database_ready(db_path, lang.name):
                    self._log.info("CodeQL database created successfully")
                    return True
                self._log.warn(
                    f"CodeQL db create attempt {index} completed but did not "
                    f"produce a finalized {lang.name} database",
                )
            except FileNotFoundError:
                self._log.warn("`codeql` not found on PATH")
                return False
            except sp.TimeoutExpired:
                self._log.warn(f"CodeQL db creation attempt {index} timed out")
        return False

    @staticmethod
    def _is_database_ready(db_path: Path, language: str | None = None) -> bool:
        if not (db_path / "codeql-database.yml").is_file():
            return False
        if language:
            dataset = db_path / f"db-{language}"
            return (
                dataset.is_dir()
                and (dataset / "semmlecode.dbscheme").is_file()
            )
        return any(
            child.is_dir() and (child / "semmlecode.dbscheme").is_file()
            for child in db_path.glob("db-*")
        )

    @staticmethod
    def _buildless_fallback_cmd(cmd: list[str], language: str) -> list[str] | None:
        if language != "java":
            return None
        if any(part.startswith("--build-mode") for part in cmd):
            return None
        if any(part == "--command" or part.startswith("--command=") for part in cmd):
            return None
        return [*cmd, "--build-mode=none"]

    def run_query(self, db_path: Path, query_name: str, subdir: str | None = None) -> Path | None:
        if not self.is_available():
            self._log.warn("CodeQL CLI not found; skipping query")
            return None
        if not db_path or not db_path.exists():
            self._log.warn(f"CodeQL database not found: {db_path}")
            return None
        query_src = self._resolve_query(query_name, subdir)
        if not query_src.exists():
            self._log.error(f"Bundled query not found: {query_src}")
            return None
        run_id = uuid.uuid4().hex[:8]
        sandbox_dir = self._workspace / "codeql-queries" / run_id
        sandbox_dir.mkdir(parents=True, exist_ok=True)
        pack_src = (
            (self._QUERIES_DIR / subdir / "qlpack.yml") if subdir
            else None
        ) or self._QUERIES_DIR / "qlpack.yml"
        pack_dst = sandbox_dir / "qlpack.yml"
        if not pack_dst.exists():
            shutil.copy2(str(pack_src), str(pack_dst))
        query_dst = sandbox_dir / f"{query_name}.ql"
        shutil.copy2(str(query_src), str(query_dst))
        _codeql_bin = shutil.which(self._codeql)
        _qlpacks = Path(_codeql_bin).resolve().parent / "qlpacks" if _codeql_bin else None
        pack_ok = _qlpacks and _qlpacks.is_dir() and any(_qlpacks.iterdir())
        if not pack_ok:
            self._log.error(
                "CodeQL pack dependencies not found. "
                "Run 'codeql pack install' in the queries directory "
                f"({self._QUERIES_DIR}) to download required packs, "
                "or ensure the CodeQL distribution includes standard libraries."
            )
            return None
        bqrs_path = self._workspace / f"{query_name}_{run_id}.bqrs"
        run = sp.run(
            [
                self._codeql, "query", "run",
                f"--database={db_path}",
                f"--output={bqrs_path}",
                "--threads=4",
                "--", str(query_dst),
            ],
            capture_output=True, text=True, timeout=600,
        )
        if run.returncode != 0 or not bqrs_path.exists():
            self._log.warn(f"CodeQL query '{query_name}' failed: {run.stderr[:300]}")
            return None
        csv_path = self._workspace / f"{query_name}_{run_id}.csv"
        decode = sp.run(
            [
                self._codeql, "bqrs", "decode",
                str(bqrs_path),
                "--format=csv",
                f"--output={csv_path}",
            ],
            capture_output=True, text=True, timeout=120,
        )
        if decode.returncode != 0 or not csv_path.exists():
            self._log.warn(f"BQRS decode failed: {decode.stderr[:300]}")
            return None
        self._log.debug(f"Query '{query_name}' returned {csv_path.stat().st_size} bytes")
        return csv_path

    # ── Path query execution (analyze, not just query run) ──

    def run_path_query(
        self, db_path: Path, query_path: Path, query_pack_dir: Path | None = None,
    ) -> str | None:
        if not self.is_available():
            self._log.warn("CodeQL CLI not found; cannot run path query")
            return None
        if not db_path or not db_path.exists():
            self._log.warn(f"CodeQL database not found: {db_path}")
            return None
        if not query_path.exists():
            self._log.warn(f"Query file not found: {query_path}")
            return None
        if query_pack_dir and (query_pack_dir / "qlpack.yml").exists():
            _codeql_bin2 = shutil.which(self._codeql)
            _qlpacks2 = Path(_codeql_bin2).resolve().parent / "qlpacks" if _codeql_bin2 else None
            pack_ok = _qlpacks2 and _qlpacks2.is_dir() and any(_qlpacks2.iterdir())
            if not pack_ok:
                self._log.error(
                    "CodeQL pack dependencies not found. "
                    "Run 'codeql pack install' in the query pack directory "
                    f"({query_pack_dir}) to download required packs."
                )
                return None
        run_id = uuid.uuid4().hex[:8]
        sarif_path = self._workspace / f"results_{run_id}.sarif"
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        search_path_args: list[str] = []
        _codeql_bin = shutil.which(self._codeql)
        if _codeql_bin:
            _qlpacks = Path(_codeql_bin).resolve().parent / "qlpacks"
            if _qlpacks.is_dir():
                search_path_args.extend(["--search-path", str(_qlpacks)])
        if query_pack_dir:
            search_path_args.extend(["--search-path", str(query_pack_dir.resolve())])
        cmd = [
            self._codeql, "database", "analyze",
            "--rerun",
            f"--format=sarif-latest",
            f"--output={sarif_path}",
        ] + search_path_args + [
            str(db_path),
            "--", str(query_path),
        ]
        self._log.debug(f"Running: {' '.join(cmd)}")
        try:
            result = sp.run(cmd, capture_output=True, text=True, timeout=600)
            if result.returncode not in (0, 2) or not sarif_path.exists():
                self._log.warn(
                    f"codeql database analyze failed (exit={result.returncode}): "
                    f"{result.stderr[:500]}",
                )
                return None
            self._log.debug(
                f"CodeQL path query produced SARIF: {sarif_path} "
                f"({sarif_path.stat().st_size} bytes)",
            )
            return str(sarif_path)
        except FileNotFoundError:
            self._log.warn("`codeql` not found on PATH")
            return None
        except sp.TimeoutExpired:
            self._log.warn("CodeQL path query timed out (600s)")
            return None

    # ── Table query execution ──

    def run_table_query(
        self, db_path: Path, query_name: str, subdir: str,
        column_names: list[str],
    ) -> list[dict[str, str]]:
        csv_path = self.run_query(db_path, query_name, subdir)
        if not csv_path:
            return []
        return self.parse_csv(csv_path, column_names, skip_first_row=True)

    def extract_enclosing_decls(
        self, db_path: Path, lang,
    ) -> dict[str, list[dict[str, str]]]:
        func_locs = self.run_table_query(
            db_path, "fetch_func_locs", lang,
            ["name", "file", "start_line", "end_line"],
        )
        class_locs = self.run_table_query(
            db_path, "fetch_class_locs", lang,
            ["name", "file", "start_line", "end_line"],
        )
        return {"functions": func_locs, "classes": class_locs}

    # ── SARIF parsing ──

    @staticmethod
    def get_cwe_query_dir(cwe_id: str, language: str = "java") -> Path:
        return CodeqlRunner._QUERIES_DIR / language / f"cwe-{cwe_id}"

    @staticmethod
    def parse_sarif_paths(sarif_path: str | Path) -> list[dict]:
        sarif_path = Path(sarif_path)
        if not sarif_path.exists():
            return []
        try:
            sarif = json.loads(sarif_path.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError):
            return []
        results = sarif.get("runs", [{}])[0].get("results", [])
        paths: list[dict] = []
        for result in results:
            for cf in result.get("codeFlows", []):
                for tf in cf.get("threadFlows", []):
                    locations = tf.get("locations", [])
                    if not locations:
                        continue
                    nodes = []
                    for loc in locations:
                        phys = loc.get("location", {}).get("physicalLocation", {})
                        art = phys.get("artifactLocation", {})
                        region = phys.get("region", {})
                        file_uri = art.get("uri", "")
                        line = region.get("startLine", 0)
                        end_line = region.get("endLine", line)
                        message_text = loc.get("location", {}).get("message", {}).get("text", "")
                        nodes.append({
                            "file": file_uri,
                            "line": line,
                            "end_line": end_line,
                            "message": message_text,
                        })
                    if nodes:
                        paths.append({
                            "source": dict(nodes[0]),
                            "sink": dict(nodes[-1]),
                            "nodes": nodes,
                        })
        return paths

    # ── CSV parsing helpers ──

    @staticmethod
    def parse_csv(
        csv_path: Path,
        column_names: list[str],
        skip_first_row: bool = False,
    ) -> list[dict[str, Any]]:
        if not csv_path or not csv_path.exists():
            return []
        with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            rows = []
            for i, row in enumerate(reader):
                if not row:
                    continue
                if i == 0 and skip_first_row:
                    continue
                n = len(column_names)
                padded = row[:n] + [""] * (n - len(row))
                rows.append(dict(zip(column_names, padded)))
        return rows

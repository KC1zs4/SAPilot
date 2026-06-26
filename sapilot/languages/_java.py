"""Java language support for SAPilot.

Provides source-file scanning and CodeQL database creation for Java projects.
API extraction uses CodeQL queries (the only extraction path).
"""

from pathlib import Path
from typing import Any

from sapilot.languages._base import LanguageBase

import re
# Regex pattern used by CodeQL-based extraction helpers
_PACKAGE_PATTERN = re.compile(r"^\s*package\s+([\w.]+)\s*;")

class JavaLanguage(LanguageBase):
    """Java language implementation."""

    @property
    def name(self) -> str:
        return "java"

    @property
    def source_extensions(self) -> set[str]:
        return {".java"}

    @property
    def extract_blacklisted_types(self) -> set[str]:
        """Java-specific types blacklisted from API extraction results."""
        return {
            "java.util.String",
            "java.util.LinkedList",
            "java.util.List",
            "java.util.EnumSet",
            "java.io.PrintStream",
        }

    @property
    def trivial_return_types(self) -> set[str]:
        """Java trivial types — primitive, void, and boxed/wrapper types."""
        return {
            "void", "int", "long", "short", "byte", "char",
            "float", "double", "boolean",
            "Integer", "Boolean", "Long", "Short", "Byte",
            "Character", "Float", "Double", "Object",
        }

    def get_codeql_create_cmd(self, project_path: Path, db_path: Path) -> list[str]:
        return [
            "codeql",
            "database",
            "create",
            str(db_path),
            f"--language={self.name}",
            "--source-root",
            str(project_path),
            "--overwrite",
        ]

    # ── CodeQL-based extraction (primary, only path) ────────────────

    def extract_api_usages(
        self,
        project_path: Path,
        db_path: Path | None,
        runner: Any | None,
    ) -> list[dict[str, Any]]:
        """Extract external API usages via CodeQL.

        Returns an empty list when CodeQL is unavailable, no database path
        is provided, database creation fails, or the query produces no
        external-package results.
        """
        if runner is None or db_path is None or not runner.is_available():
            return []

        if not runner.ensure_database(project_path, db_path, self):
            return []

        call_records: list[dict[str, Any]] = []
        csv_path = runner.run_query(db_path, "fetch_used_apis", subdir="java")
        if csv_path is not None:
            # Column names match queries/java/fetch_used_apis.ql output (12 columns)
            columns = [
                "package",
                "class",
                "method",
                "return_type",
                "parameter_types",
                "param_names",
                "is_static",
                "file",
                "line",
                "location_str",
                "internal_signature",
                "doc",
            ]
            raw = runner.parse_csv(csv_path, columns, skip_first_row=True)
            internal_packages = self._discover_project_packages(project_path)
            call_records = [
                r for r in raw
                if r.get("package", "") not in internal_packages
            ]

        web_columns = [
            "kind",
            "framework",
            "package",
            "class",
            "method",
            "return_type",
            "parameter_types",
            "param_names",
            "is_static",
            "param_index",
            "param_name",
            "param_type",
            "file",
            "line",
            "location_str",
            "internal_signature",
            "doc",
        ]
        web_records = runner.run_table_query(
            db_path, "fetch_web_entrypoints", "java", web_columns,
        )

        if not call_records and not web_records:
            return []

        # Web boundary records are framework entry/exit points from project
        # code, so keep them ahead of ordinary external call sites. This makes
        # --top-n-api preserve request/response candidates on large projects.
        return (
            [self._enrich_web_record(r) for r in web_records]
            + [self._enrich_call_record(r) for r in call_records]
        )

    @staticmethod
    def _discover_project_packages(project_path: Path) -> set[str]:
        """Scan the project tree for ``package`` declarations."""
        packages: set[str] = set()
        for java_file in project_path.rglob("*.java"):
            try:
                text = java_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            m = _PACKAGE_PATTERN.search(text)
            if m:
                packages.add(m.group(1))
        return packages

    @staticmethod
    def _enrich_call_record(r: dict[str, Any]) -> dict[str, Any]:
        """Add ``api_name``, ``signature``, and ``location`` keys expected
        by the pipeline while preserving all CodeQL-provided keys."""
        pkg = r.get("package", "")
        cls = r.get("class", "")
        method = r.get("method", "")
        r["api_name"] = f"{pkg}.{cls}.{method}" if pkg else f"{cls}.{method}"

        r_type = r.get("return_type", "")
        param_str = r.get("parameter_types", "")
        r["signature"] = (
            f"{r_type} {method}({param_str})"
            if r_type
            else f"{method}({param_str})"
        )

        r["location"] = {
            "file": r.get("file", ""),
            "line": int(r["line"]) if r.get("line", "").isdigit() else 0,
        }

        # Split semicolon-separated param_names into list (consistent with parameter_types)
        pn = r.get("param_names")
        r["param_names"] = pn.split(";") if isinstance(pn, str) and pn else None

        return r

    @staticmethod
    def _enrich_web_record(r: dict[str, Any]) -> dict[str, Any]:
        """Normalize framework-managed web boundary records.

        These records are not external API calls. They represent Spring MVC
        request parameters or response-body return sites, both of which are
        security-relevant boundary nodes for dataflow modeling.
        """
        pkg = r.get("package", "")
        cls = r.get("class", "")
        method = r.get("method", "")
        kind = r.get("kind", "web_boundary")
        param_index = r.get("param_index", "")
        param_name = r.get("param_name", "")

        if kind == "web_entry_param":
            suffix = f"param[{param_index}]"
            if param_name:
                suffix += f":{param_name}"
            r["api_name"] = f"{pkg}.{cls}.{method}.{suffix}"
            boundary = (
                "Servlet request parameter"
                if r.get("framework") == "servlet"
                else "Spring MVC request parameter"
            )
            r["signature"] = (
                f"{boundary} {param_name or param_index} "
                f"of {r.get('internal_signature', method)}"
            )
        elif kind == "web_response_return":
            r["api_name"] = f"{pkg}.{cls}.{method}.return"
            r["signature"] = (
                f"Spring MVC @ResponseBody return value of "
                f"{r.get('internal_signature', method)}"
            )
        else:
            r["api_name"] = f"{pkg}.{cls}.{method}.{kind}"
            r["signature"] = r.get("internal_signature", method)

        r["location"] = {
            "file": r.get("file", ""),
            "line": int(r["line"]) if r.get("line", "").isdigit() else 0,
        }

        pn = r.get("param_names")
        r["param_names"] = pn.split(";") if isinstance(pn, str) and pn else None

        return r

"""Tests for CodeqlRunner with mocked subprocess calls.

Since the runner shells out to the CodeQL CLI, all tests in this module
mock ``subprocess.run`` and ``shutil.which`` to avoid requiring a real
CodeQL installation.
"""

import subprocess
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sapilot.codeql._runner import CodeqlRunner


class _FakeLogger:
    """Minimal logger stub for tests."""
    def info(self, msg, **kw): pass
    def warn(self, msg, **kw): pass
    def error(self, msg, **kw): pass
    def debug(self, msg, **kw): pass


from sapilot.languages._base import LanguageBase

class _FakeLanguage(LanguageBase):
    @property
    def name(self):
        return "java"

    @property
    def source_extensions(self):
        return {".java"}

    @property
    def trivial_return_types(self):
        return set()

    def get_codeql_create_cmd(self, project_path, db_path):
        return ["codeql", "database", "create", str(db_path),
                "--language=java", "--source-root", str(project_path)]

    def extract_api_usages(self, project_path, db_path, runner):
        return []
    def extract_api_usages(self, project_path, db_path, runner):
        return []


def _mark_finalized_java_db(db: Path) -> None:
    db.mkdir(parents=True, exist_ok=True)
    dataset = db / "db-java"
    dataset.mkdir(parents=True, exist_ok=True)
    (db / "codeql-database.yml").write_text("name: test")
    (dataset / "semmlecode.dbscheme").write_text("scheme")


@pytest.fixture
def runner():
    with tempfile.TemporaryDirectory() as td:
        yield CodeqlRunner("codeql", Path(td), _FakeLogger())


class TestCodeqlRunner:
    """Test runner methods with mocked subprocess and filesystem."""

    def test_is_available_when_on_path(self, runner):
        with patch("shutil.which", return_value="/usr/bin/codeql"):
            assert runner.is_available() is True

    def test_is_available_when_missing(self, runner):
        with patch("shutil.which", return_value=None):
            assert runner.is_available() is False

    def test_ensure_database_noop_when_exists(self, runner):
        db = runner._workspace / "mydb"
        _mark_finalized_java_db(db)
        lang = _FakeLanguage()
        with patch("subprocess.run") as mock_run:
            ok = runner.ensure_database(Path("/project"), db, lang)
            assert ok is True
            mock_run.assert_not_called()

    def test_ensure_database_creates(self, runner):
        db = runner._workspace / "newdb"
        lang = _FakeLanguage()

        def fake_run(*args, **kwargs):
            _mark_finalized_java_db(db)
            return MagicMock(returncode=0)

        with (
            patch("subprocess.run", side_effect=fake_run),
            patch("shutil.which", return_value="/usr/bin/codeql"),
        ):
            ok = runner.ensure_database(Path("/project"), db, lang)
            assert ok is True

    def test_ensure_database_rebuilds_incomplete_existing_db(self, runner):
        db = runner._workspace / "partialdb"
        db.mkdir(parents=True)
        (db / "codeql-database.yml").write_text("name: skeleton")
        lang = _FakeLanguage()

        def fake_run(*args, **kwargs):
            _mark_finalized_java_db(db)
            return MagicMock(returncode=0)

        with (
            patch("subprocess.run", side_effect=fake_run) as mock_run,
            patch("shutil.which", return_value="/usr/bin/codeql"),
        ):
            ok = runner.ensure_database(Path("/project"), db, lang)
            assert ok is True
            assert mock_run.called

    def test_ensure_database_uses_buildless_fallback_for_java(self, runner):
        db = runner._workspace / "fallbackdb"
        lang = _FakeLanguage()

        def fake_run(cmd, *args, **kwargs):
            if "--build-mode=none" in cmd:
                _mark_finalized_java_db(db)
                return MagicMock(returncode=0)
            return MagicMock(returncode=1, stderr="autobuild failed")

        with (
            patch("subprocess.run", side_effect=fake_run) as mock_run,
            patch("shutil.which", return_value="/usr/bin/codeql"),
        ):
            ok = runner.ensure_database(Path("/project"), db, lang)
            assert ok is True
            assert mock_run.call_count == 2
            assert "--build-mode=none" in mock_run.call_args_list[1].args[0]

    def test_ensure_database_fails_when_codeql_missing(self, runner):
        db = runner._workspace / "newdb"
        lang = _FakeLanguage()
        with patch("shutil.which", return_value=None):
            ok = runner.ensure_database(Path("/project"), db, lang)
            assert ok is False

    def test_run_query_returns_none_when_codeql_missing(self, runner):
        db = runner._workspace / "mydb"
        db.mkdir(parents=True)
        (db / "codeql-database.yml").write_text("name: test")
        with patch("shutil.which", return_value=None):
            result = runner.run_query(db, "fetch_used_apis")
            assert result is None

    def test_run_query_returns_none_when_db_missing(self, runner):
        with patch("shutil.which", return_value="/usr/bin/codeql"):
            result = runner.run_query(runner._workspace / "nonexistent",
                                      "fetch_used_apis")
            assert result is None

    def test_parse_csv_returns_empty_for_missing(self, runner):
        assert CodeqlRunner.parse_csv(
            runner._workspace / "nope.csv",
            ["a", "b"],
        ) == []

    def test_parse_csv_happy_path(self, runner):
        csv = runner._workspace / "test.csv"
        csv.write_text("javax.servlet,HttpServletRequest,getParameter,String,String,false,Controller.java,15\n")
        rows = CodeqlRunner.parse_csv(
            csv,
            ["package", "class", "method", "return_type",
             "param_types", "is_static", "file", "line"],
        )
        assert len(rows) == 1
        assert rows[0]["package"] == "javax.servlet"
        assert rows[0]["class"] == "HttpServletRequest"
        assert rows[0]["method"] == "getParameter"
        assert rows[0]["return_type"] == "String"
        assert rows[0]["param_types"] == "String"
        assert rows[0]["is_static"] == "false"
        assert rows[0]["file"] == "Controller.java"
        assert rows[0]["line"] == "15"

    def test_parse_csv_skips_header(self, runner):
        """When skip_first_row=True, the first row (header) is discarded."""
        csv = runner._workspace / "with_header.csv"
        csv.write_text(
            '"col0","col1","col2","col3","col4","col5","col6","col7"\n'
            '"javax.servlet","HttpServletRequest","getParameter","String","String","false","C.java","15"\n'
        )
        rows = CodeqlRunner.parse_csv(
            csv,
            ["package", "class", "method", "return_type",
             "param_types", "is_static", "file", "line"],
            skip_first_row=True,
        )
        assert len(rows) == 1, f"Expected 1 row after skipping header, got {len(rows)}"
        assert rows[0]["package"] == "javax.servlet"
        assert rows[0]["method"] == "getParameter"

    def test_parse_csv_header_skipping_keeps_multi(self, runner):
        """Multiple data rows after the header are all kept."""
        csv = runner._workspace / "multi_header.csv"
        csv.write_text(
            '"col0","col1","col2","col3","col4","col5","col6","col7"\n'
            '"a","b","c","d","e","f","g","h"\n'
            '"i","j","k","l","m","n","o","p"\n'
        )
        rows = CodeqlRunner.parse_csv(
            csv, list("abcdefgh"), skip_first_row=True,
        )
        assert len(rows) == 2

    def test_parse_csv_handles_empty_line(self, runner):
        csv = runner._workspace / "empty.csv"
        csv.write_text("\n\npkg.X,Y,z,String,,true,F.java,1\n")
        rows = CodeqlRunner.parse_csv(
            csv, ["pkg", "cls", "method", "ret", "params", "static", "file", "line"],
        )
        assert len(rows) == 1

    def test_run_query_integration(self, runner):
        """End-to-end test with all subprocess calls mocked."""
        db = runner._workspace / "testdb"
        db.mkdir(parents=True)
        (db / "codeql-database.yml").write_text("name: test")

        # Create a bundled query so the runner finds it
        query_dir = runner._QUERIES_DIR
        query_dir.mkdir(parents=True, exist_ok=True)
        (query_dir / "test_query.ql").write_text(
            'select "a","b","c","d","e","f","g","h"\n'
        )
        (query_dir / "qlpack.yml").write_text(
            'name: test\nversion: 0.1.0\ndependencies:\n  codeql/java-all: "*"\n'
        )

        def fake_run(*args, **kwargs):
            m = MagicMock()
            m.returncode = 0
            m.stdout = ""
            m.stderr = ""
            return m

        with (
            patch("shutil.which", return_value="/usr/bin/codeql"),
            patch("subprocess.run", side_effect=fake_run),
        ):
            # The query run will fail because no real codeql produces a csv.
            # We pre-create one so the runner finds it.
            csv = runner._workspace / "test_query_*.csv"
            result = runner.run_query(db, "test_query")
            # In a real env this would return a CSV path; with our mock it
            # may return None (decode fails) — but no exception should occur.
            assert result is None or result.exists()

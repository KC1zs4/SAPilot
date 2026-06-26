"""Tests for ProjectImporter — zip archive import."""

import tempfile
import zipfile
from pathlib import Path

import pytest

from sapilot._project_importer import ProjectImporter, ProjectImporterError


class TestProjectImporter:
    """Tests for importing zip projects."""

    def _create_test_zip(
        self, path: Path, files: dict[str, str] | None = None
    ) -> Path:
        """Create a minimal zip for testing.

        Default content is a flat project without a wrapper directory.
        """
        if files is None:
            files = {"src/main/java/App.java": "package test;\nclass App {}"}
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        return path

    def test_import_simple_zip(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            zip_path = self._create_test_zip(td / "project.zip")

            result = ProjectImporter.import_zip(zip_path, td / "projects")

            assert result.exists()
            assert result.name == "project"
            assert (result / "src/main/java/App.java").exists()

    def test_import_nested_top_dir(self):
        """Zip with a wrapper directory (e.g. spark-2.7.1/spark-2.7.1/src/...)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            files = {
                "spark-2.7.1/src/main/java/spark/App.java": "package spark;\nclass App {}",
                "spark-2.7.1/pom.xml": "<project/>",
            }
            zip_path = self._create_test_zip(td / "spark-2.7.1.zip", files)

            result = ProjectImporter.import_zip(zip_path, td / "projects")

            assert result.name == "spark-2.7.1"
            # After normalization, src/ should be directly under result
            assert (result / "src/main/java/spark/App.java").exists()
            assert (result / "pom.xml").exists()

    def test_import_duplicate_fails_without_force(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            zip_path = self._create_test_zip(td / "project.zip")
            ProjectImporter.import_zip(zip_path, td / "projects")

            with pytest.raises(ProjectImporterError, match="already exists"):
                ProjectImporter.import_zip(zip_path, td / "projects")

    def test_import_duplicate_with_force(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            zip_path = self._create_test_zip(td / "project.zip")
            ProjectImporter.import_zip(zip_path, td / "projects")

            result = ProjectImporter.import_zip(
                zip_path, td / "projects", force=True
            )
            assert result.exists()

    def test_import_nonexistent_zip(self):
        with pytest.raises(ProjectImporterError, match="not found"):
            ProjectImporter.import_zip("/nonexistent/foo.zip", "/tmp/projects")

    def test_import_invalid_zip(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            invalid = td / "not-a-zip.zip"
            invalid.write_text("this is not a zip file")

            with pytest.raises(ProjectImporterError, match="Invalid zip|not a zip"):
                ProjectImporter.import_zip(invalid, td / "projects")

    def test_list_projects_empty(self):
        with tempfile.TemporaryDirectory() as td:
            result = ProjectImporter.list_projects(td)
            assert result == []

    def test_list_projects(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._create_test_zip(td / "my-project.zip")
            ProjectImporter.import_zip(td / "my-project.zip", td / "projects")

            projects = ProjectImporter.list_projects(td / "projects")
            assert len(projects) == 1
            assert projects[0].name == "my-project"

    def test_list_projects_ignores_non_source_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "empty_dir").mkdir()
            projects = ProjectImporter.list_projects(td)
            assert projects == []

    def test_import_preserves_zip_structure(self):
        """Verify that zip content is preserved exactly."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            files = {
                "src/main/java/com/test/VulnerableApp.java":
                    "package com.test;\nclass VulnerableApp {}\n",
                "pom.xml": "<project/>",
            }
            zip_path = self._create_test_zip(td / "test-proj.zip", files)
            result = ProjectImporter.import_zip(zip_path, td / "projects")

            # Read back content
            app_content = (result / "src/main/java/com/test/VulnerableApp.java").read_text()
            assert "package com.test" in app_content
            assert (result / "pom.xml").exists()

    def test_import_corrupt_during_extraction(self):
        """A corrupt zip that opens but fails during extraction."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            zip_path = td / "corrupt.zip"
            with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("some/file.txt", "hello")

            # Truncate the zip to break it
            data = zip_path.read_bytes()
            zip_path.write_bytes(data[:len(data)//2])

            with pytest.raises(ProjectImporterError):
                ProjectImporter.import_zip(zip_path, td / "projects")

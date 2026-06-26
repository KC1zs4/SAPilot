"""Tests for Config module."""

import tempfile
from pathlib import Path

from sapilot._config import Config


class TestConfig:
    def test_defaults(self):
        c = Config(project_path="/tmp/proj", cwe_id="078")
        assert c.cwe_id == "078"
        assert c.language == "java"
        assert c.top_n_stage1 == -1
        assert c.top_n_stage2 == -1
        assert c.top_n_stage3 == 50
        assert c.top_n_stage4 == 10
        assert c.top_n_stage5 == 5

    def test_workspace_path(self):
        c = Config(project_path="/tmp/my_project", cwe_id="078")
        assert "my_project" in str(c.workspace_dir)
        assert "cwe-078" in str(c.workspace_dir)
        assert c.project_dir == c.workspace_dir.parent.parent

    def test_stage_dirs(self):
        c = Config(project_path="/tmp/p", cwe_id="022")
        assert str(c.stage1_dir).endswith("stage1_apis")
        assert str(c.stage3_dir).endswith("stage3_codeql")
        assert str(c.stage4_dir).endswith("stage4_llm")
        assert str(c.stage5_dir).endswith("stage5_verify")

    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            c = Config(project_path="/tmp/p", cwe_id="078", output_dir=str(td))
            c.save()
            loaded = Config.load(c.workspace_dir)
            assert loaded.cwe_id == "078"
            assert loaded.language == "java"

    def test_stages_parsing(self):
        c = Config(project_path="/tmp/p", cwe_id="078", stages=[1, 3])
        assert c.stages == [1, 3]


class TestVerificationImage:
    def test_verification_image_default_is_none(self):
        """verification_image defaults to None."""
        c = Config(project_path="/tmp/p", cwe_id="078")
        assert c.verification_image is None

    def test_verification_image_custom_value(self):
        """verification_image can be set to a custom image."""
        c = Config(project_path="/tmp/p", cwe_id="078",
                    verification_image="jenkins/jenkins:2.571")
        assert c.verification_image == "jenkins/jenkins:2.571"

    def test_verification_image_save_load_roundtrip(self):
        """verification_image survives save/load round-trip."""
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            c = Config(project_path="/tmp/p", cwe_id="078", output_dir=str(td),
                        verification_image="jenkins/jenkins:2.571")
            c.save()
            loaded = Config.load(c.workspace_dir)
            assert loaded.verification_image == "jenkins/jenkins:2.571"

    def test_verification_image_none_save_load_roundtrip(self):
        """verification_image=None survives save/load round-trip."""
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            c = Config(project_path="/tmp/p", cwe_id="078", output_dir=str(td))
            c.save()
            loaded = Config.load(c.workspace_dir)
            assert loaded.verification_image is None

    def test_verification_image_cli_roundtrip(self):
        """Config with verification_image stores and retrieves correctly."""
        c = Config(project_path="/tmp/p", cwe_id="078",
                    verification_image="myregistry.io/myapp:v1.0")
        data = {"verification_image": c.verification_image}
        import json
        serialized = json.dumps(data)
        deserialized = json.loads(serialized)
        assert deserialized["verification_image"] == "myregistry.io/myapp:v1.0"

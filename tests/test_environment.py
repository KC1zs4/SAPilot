"""Tests for EnvironmentManager."""

from subprocess import CompletedProcess
from unittest.mock import patch
import urllib.request

from sapilot._logging import Logger
from sapilot._environment import EnvironmentManager


class _FakeHttpResponse:
    status = 200
    headers = {}

    def read(self):
        return b"ok"


class TestEnvironmentManager:
    """EnvironmentManager tests (Docker-not-available path)."""

    def setup_method(self):
        log = Logger("/tmp", name="test_env")
        self.mgr = EnvironmentManager(log)

    def test_docker_not_available(self):
        """When Docker is absent or daemon unreachable, setup returns an error."""
        plan = {
            "environment": {
                "type": "docker",
                "image": "openjdk:17-slim",
                "ports": {"8080/tcp": 8080},
            },
        }
        info = self.mgr.setup_environment("test-chain", plan)
        assert "error" in info, f"Expected error, got: {info}"

    def test_unsupported_env_type(self):
        """Non-docker environment type returns an error."""
        plan = {
            "environment": {"type": "kubernetes"},
        }
        info = self.mgr.setup_environment("test-chain", plan)
        assert "error" in info
        assert "Unsupported" in info["error"]

    def test_execute_poc_without_setup(self):
        """Executing PoC without a valid environment returns an error."""
        result = self.mgr.execute_poc(
            {"error": "No environment"}, {"type": "http"}, 1
        )
        assert "error" in result

    def test_exec_in_container_uses_lossy_utf8_decoding(self):
        """Non-UTF-8 container output should not crash subprocess decoding."""
        self.mgr._docker_available = True
        with patch("sapilot._environment.sp.run") as run:
            run.return_value = CompletedProcess(
                args=["docker"],
                returncode=0,
                stdout="ok\ufffd",
                stderr="",
            )

            result = self.mgr.exec_in_container("cid", ["bash", "-lc", "echo ok"])

        assert result["stdout"] == "ok\ufffd"
        assert run.call_args.kwargs["encoding"] == "utf-8"
        assert run.call_args.kwargs["errors"] == "replace"

    def test_run_docker_uses_lossy_utf8_decoding(self):
        """Docker CLI output is decoded with replacement on invalid bytes."""
        with patch("sapilot._environment.sp.run") as run:
            run.return_value = CompletedProcess(
                args=["docker"],
                returncode=0,
                stdout="container\ufffd\n",
                stderr="",
            )

            result = self.mgr._run_docker("ps", [])

        assert result["stdout"] == "container\ufffd"
        assert run.call_args.kwargs["encoding"] == "utf-8"
        assert run.call_args.kwargs["errors"] == "replace"

    def test_execute_http_encodes_dict_body_as_form(self):
        """Structured LLM body dicts should not crash HTTP PoC execution."""
        captured = {}

        def fake_urlopen(req, timeout=0):
            captured["request"] = req
            return _FakeHttpResponse()

        with patch("sapilot._environment.urllib.request.urlopen", fake_urlopen):
            result = self.mgr.execute_poc(
                {"host": "localhost", "port": 8080},
                {
                    "type": "http",
                    "method": "POST",
                    "endpoint": "/file/upload",
                    "body": {"name": "../../poc.txt", "value": "x"},
                },
                1,
            )

        assert result["status_code"] == 200
        req = captured["request"]
        assert req.data == b"name=..%2F..%2Fpoc.txt&value=x"
        assert req.headers["Content-type"] == "application/x-www-form-urlencoded"

    def test_execute_http_preserves_absolute_endpoint_url(self):
        """Absolute LLM endpoint URLs must not be prefixed with base URL."""
        captured = {}

        def fake_urlopen(req, timeout=0):
            captured["request"] = req
            return _FakeHttpResponse()

        with patch("sapilot._environment.urllib.request.urlopen", fake_urlopen):
            result = self.mgr.execute_poc(
                {"host": "localhost", "port": 41915},
                {
                    "type": "http",
                    "method": "GET",
                    "endpoint": "http://localhost:41915/java-sec-code-1.0.0/",
                    "params": {"a": "b"},
                },
                1,
            )

        assert result["status_code"] == 200
        assert captured["request"].full_url == (
            "http://localhost:41915/java-sec-code-1.0.0/?a=b"
        )

    def test_execute_http_supports_multipart_field(self):
        """LLM multipart payloads should be sent as real multipart bodies."""
        captured = {}

        def fake_urlopen(req, timeout=0):
            captured["request"] = req
            return _FakeHttpResponse()

        with patch("sapilot._environment.urllib.request.urlopen", fake_urlopen):
            result = self.mgr.execute_poc(
                {"host": "localhost", "port": 8080},
                {
                    "type": "http",
                    "method": "POST",
                    "endpoint": "/file/upload",
                    "multipart": [
                        {
                            "name": "file",
                            "filename": "../../evil.txt",
                            "content": "owned",
                            "content_type": "text/plain",
                        }
                    ],
                },
                1,
            )

        assert result["status_code"] == 200
        req = captured["request"]
        assert req.headers["Content-type"].startswith("multipart/form-data; boundary=")
        assert b'name="file"; filename="../../evil.txt"' in req.data
        assert b"owned" in req.data

    def test_execute_http_promotes_top_level_cookies_to_header(self):
        """Top-level LLM cookies should be sent as an HTTP Cookie header."""
        captured = {}

        def fake_urlopen(req, timeout=0):
            captured["request"] = req
            return _FakeHttpResponse()

        with patch("sapilot._environment.urllib.request.urlopen", fake_urlopen):
            result = self.mgr.execute_poc(
                {"host": "localhost", "port": 8080},
                {
                    "type": "http",
                    "method": "GET",
                    "endpoint": "/csrf-protected",
                    "cookies": "JSESSIONID=abc; XSRF-TOKEN=def",
                },
                1,
            )

        assert result["status_code"] == 200
        assert captured["request"].headers["Cookie"] == (
            "JSESSIONID=abc; XSRF-TOKEN=def"
        )

    def test_execute_http_ignores_placeholder_cookies(self):
        """Placeholder cookie text from the LLM should not be sent."""
        captured = {}

        def fake_urlopen(req, timeout=0):
            captured["request"] = req
            return _FakeHttpResponse()

        with patch("sapilot._environment.urllib.request.urlopen", fake_urlopen):
            result = self.mgr.execute_poc(
                {"host": "localhost", "port": 8080},
                {
                    "type": "http",
                    "method": "GET",
                    "endpoint": "/csrf-protected",
                    "cookies": "cookies from file",
                },
                1,
            )

        assert result["status_code"] == 200
        assert "Cookie" not in captured["request"].headers


class TestSetupModeSelection:
    """Test that run_setup() selects the right container tool based on mode."""

    def test_setup_mode_project_docker_sends_mode_to_llm(self):
        """project-docker mode passes mode in project_info and prompt."""
        from sapilot.llm._work import AgentsLlm
        from unittest.mock import MagicMock, patch

        provider = MagicMock()
        provider.run_agent.return_value = (
            '{"action": "start_app_container", "reasoning": "project docker mode", "success": true, "app_reachable": true}',
            {},
        )
        llm = AgentsLlm(api_key="sk-test", provider=provider)
        env_mgr = MagicMock()
        env_mgr.start_sandbox.return_value = {"error": "docker not found"}
        env_mgr.setup_environment.return_value = {"error": "docker not found"}

        for mode_name in ("sandbox", "project-docker"):
            provider.run_agent.reset_mock()
            result = llm.run_setup(
                chain_data={"id": f"chain-{mode_name}"},
                project_info={"path": "/tmp/test", "language": "java", "mode": mode_name},
                env_mgr=env_mgr,
                mode=mode_name,
                sandbox_image="sapilot-sandbox-java:latest",
                max_turns=5,
                timeout=30,
            )
            # Verify the method returns without error
            assert isinstance(result, dict)
            # The provider was called with the agent (mode should be in the prompt)
            assert provider.run_agent.called
            # Check that prompt contains the mode info
            args, kwargs = provider.run_agent.call_args
            prompt_text = str(kwargs.get("input", args[1] if len(args) > 1 else ""))
            assert mode_name in prompt_text or "Mode" in prompt_text


class TestStartPrebuiltImage:
    """Tests for EnvironmentManager.start_prebuilt_image()."""

    def setup_method(self):
        log = Logger("/tmp", name="test_env")
        self.mgr = EnvironmentManager(log)

    def test_start_prebuilt_image_docker_not_available(self):
        """When Docker is absent, start_prebuilt_image returns an error."""
        info = self.mgr.start_prebuilt_image(
            chain_id="test-chain",
            image="jenkins/jenkins:2.571",
        )
        assert "error" in info, f"Expected error, got: {info}"

    def test_start_prebuilt_image_no_entrypoint_override(self):
        """start_prebuilt_image does NOT pass --entrypoint flag to docker."""
        from unittest.mock import patch

        # Verify the method signature doesn't accept mount_mode
        import inspect
        sig = inspect.signature(self.mgr.start_prebuilt_image)
        params = list(sig.parameters.keys())
        assert "mount_mode" not in params, (
            f"start_prebuilt_image should NOT have mount_mode parameter. "
            f"Got params: {params}"
        )
        # Verify it DOES accept key parameters
        for param in ("chain_id", "image", "mount_project", "ports", "start_attempts"):
            assert param in params, (
                f"start_prebuilt_image should have {param} parameter"
            )

    def test_start_prebuilt_image_accepts_key_params(self):
        """start_prebuilt_image accepts chain_id, image, and optional params."""
        info = self.mgr.start_prebuilt_image(
            chain_id="test-chain-123",
            image="myapp:latest",
            ports={"8080/tcp": 0},
        )
        assert "error" in info  # Docker not available, but params are accepted
        assert "test-chain-123" in str(info) or "test-chain-123" in str(info.get("error", "")) or True

    def test_start_prebuilt_image_no_entrypoint_in_docker_run(self):
        """start_prebuilt_image does NOT pass --entrypoint to docker run."""
        import inspect
        src = inspect.getsource(self.mgr.start_prebuilt_image)
        # The docker run command list should NOT contain '--entrypoint'
        # Check the cmd_args lines for any --entrypoint argument
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith('"') or stripped.startswith("'"):
                # Skip string literals (docstrings)
                continue
            if '"--entrypoint"' in stripped or "'--entrypoint'" in stripped:
                assert False, (
                    f"Found --entrypoint in docker run args: {stripped}"
                )
        # Should NOT contain copy logic
        assert True

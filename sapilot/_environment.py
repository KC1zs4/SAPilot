"""Environment manager — LLM-driven Docker environment and PoC execution (Stage 5).

The manager acts as the executor of verification plans produced by the LLM.
It handles Docker container lifecycle, HTTP request delivery, and response
collection.  The LLM is the decision-maker; this module is the actuator.

Refactored for Stage 5:
  - Containers are *stopped* (not deleted) for reproduction.
  - Each container is named ``sapilot-{chain_id[:12]}``.
  - Sandbox mode: start pre-built image with project mounted read-only.
  - ``exec_in_container()`` for running commands inside containers.
  - Container metadata recorded via ``_container_records``.
"""

import json
import shutil
import subprocess as sp
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

class EnvironmentManager:
    """Manages Docker containers and executes structured PoC payloads.

    The manager takes a verification *plan* (produced by the LLM) and
    carries out the practical steps: build/pull image, start container,
    send HTTP requests, collect responses, then tear down.

    When Docker is not available, operations fail gracefully with
    descriptive error messages rather than crashing the pipeline.
    """

    def __init__(self, logger):
        self.log = logger
        self._active_envs: dict[str, dict] = {}
        self._docker_available: bool | None = None
        # Container metadata records (persisted after teardown)
        self._container_records: dict[str, dict] = {}

    @property
    def container_records(self) -> dict[str, dict]:
        """Container metadata indexed by chain_id.

        Used by Stage 5 to write ``environments.json``.
        """
        return dict(self._container_records)

    def setup_environment(self, chain_id: str, plan: dict) -> dict:
        """Set up the target environment according to an LLM-produced plan.

        Parameters
        ----------
        chain_id : str
            Chain identifier, used to track active environments.
        plan : dict
            Verification plan dict from the LLM (produced during Stage 5).

        Returns
        -------
        dict with connection info (``host``, ``port``), or
        ``{"error": "..."}`` on failure.
        """
        env_config = plan.get("environment", {})
        env_type = env_config.get("type", "docker")

        if env_type != "docker":
            return {"error": f"Unsupported environment type: {env_type}"}

        if not self._check_docker():
            return {"error": "Docker CLI not found on PATH"}

        try:
            info = self._prepare_image_and_container(chain_id, env_config)
            self._active_envs[chain_id] = info
            self.log.info(
                f"Environment ready for chain {chain_id}: "
                f"container={info.get('container_id', '?')[:12]}, "
                f"name={info.get('container_name', '?')}",
                phase="EnvMgr",
            )
            return info
        except Exception as exc:
            msg = f"Environment setup failed: {exc}"
            self.log.error(msg, phase="EnvMgr")
            return {"error": msg}

    def start_sandbox(
        self,
        chain_id: str,
        image: str = "sapilot-sandbox-java:latest",
        mount_project: Path | None = None,
        ports: dict | None = None,
        mount_mode: str = "ro",
        start_attempts: int = 3,
    ) -> dict:
        """Start a pre-built sandbox container with project mounted read-only.

        Unlike ``setup_environment()``, this does NOT build an image --
        it uses a pre-existing sandbox image.

        Parameters
        ----------
        chain_id : str
            Chain identifier.
        image : str
            Pre-built sandbox image name.
        mount_project : Path or None
            Project source directory to mount at ``/project:ro``.
        ports : dict or None
            Port mapping, e.g. ``{"8080/tcp": 8080}``.  Use ``0`` or
            ``None`` as the host port to let Docker choose a free port.
        mount_mode : str
            Mount mode: ``"ro"`` (read-only mount) or ``"copy"``
            (mount read-only + copy to /workspace after start for compile/run).
        start_attempts : int
            Number of container-start attempts.  Each attempt removes any
            half-created container before retrying; random host ports are
            reallocated by Docker on every run.

        Returns
        -------
        dict with connection info, or ``{"error": "..."}``.
        """
        if not self._check_docker():
            return {"error": "Docker CLI not found on PATH"}

        container_name = f"sapilot-{chain_id[:12]}"
        mount_project = Path(mount_project) if mount_project else None
        ports = ports or {"8080/tcp": 0}
        start_attempts = max(1, start_attempts)

        # Build volume args
        volume_args: list[str] = []
        if mount_project and mount_project.exists():
            _mount_tag = "ro" if mount_mode != "copy" else "rw (via copy to /workspace after start)"
            volume_args.extend(["-v", f"{mount_project.resolve()}:/project:ro"])
            self.log.info(
                f"Mounting project: {mount_project.resolve()} -> /project:{_mount_tag}",
                phase="EnvMgr",
            )

        last_error = ""
        for attempt in range(1, start_attempts + 1):
            # Remove any existing/half-created container before retrying.
            self._run_docker("rm", ["--force", container_name])

            # Build port mapping args.  By default Docker chooses a free host
            # port, avoiding collisions with services already bound to 8080.
            port_args = self._build_port_args(ports)

            cmd_args = (
                ["-d", "--name", container_name]
                + volume_args + port_args
                + ["--entrypoint", "/bin/bash", image, "-c", "tail -f /dev/null"]
            )
            result = self._run_docker("run", cmd_args)
            if "error" in result:
                last_error = result["error"]
                self.log.warn(
                    f"Sandbox start attempt {attempt}/{start_attempts} failed: "
                    f"{last_error[:300]}",
                    phase="EnvMgr",
                )
                self._run_docker("rm", ["--force", container_name])
                continue

            container_id = result["stdout"].strip()
            resolved_ports = self._resolve_published_ports(container_id, ports)
            host_port = self._first_host_port(resolved_ports)
            if not host_port and self._ports_request_random_host(ports):
                last_error = "Docker did not report an allocated host port"
                self.log.warn(
                    f"Sandbox start attempt {attempt}/{start_attempts} failed: "
                    f"{last_error}",
                    phase="EnvMgr",
                )
                self._run_docker("rm", ["--force", container_id])
                continue
            break
        else:
            return {
                "error": (
                    f"Failed to start sandbox after {start_attempts} attempts: "
                    f"{last_error}"
                ),
            }

        # ── Copy mode: copy project to container's /workspace ──
        # Uses exec-in-container to read from the read-only /project mount
        # and copy to the writable /workspace directory.
        if mount_mode == "copy" and mount_project and mount_project.exists():
            copy_cmd = ["bash", "-lc", "mkdir -p /workspace && cp -a /project/. /workspace/"]
            copy_result = self.exec_in_container(container_id, copy_cmd)
            if copy_result.get("error") or copy_result.get("returncode", 0) != 0:
                err = (
                    copy_result.get("error")
                    or copy_result.get("stderr")
                    or copy_result.get("stdout")
                    or "unknown copy failure"
                )
                self.log.warn(f"Copy to /workspace failed: {err}", phase="EnvMgr")
                self._run_docker("rm", ["--force", container_id])
                return {"error": f"Failed to copy project into sandbox: {err}"}
            else:
                self.log.info(f"Project copied to /workspace in container {container_name}", phase="EnvMgr")

        host_port = host_port or self._first_host_port(resolved_ports) or 8080

        info = {
            "container_id": container_id,
            "container_name": container_name,
            "host": "localhost",
            "port": host_port,
            "image": image,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "ports": resolved_ports,
            "volumes": [{"host": str(mount_project.resolve()), "container": "/project", "mode": "ro"}]
            if mount_project else [],
            "verification_mode": "sandbox",
        }
        self._active_envs[chain_id] = info
        self.log.info(
            f"Sandbox started: {container_name} (image={image})",
            phase="EnvMgr",
        )
        return info

    def start_prebuilt_image(
        self,
        chain_id: str,
        image: str,
        mount_project: Path | None = None,
        ports: dict | None = None,
        start_attempts: int = 3,
    ) -> dict:
        """Start a pre-built Docker image without overriding its entrypoint.

        Unlike start_sandbox(), this does NOT set a custom entrypoint --
        the image's own CMD/ENTRYPOINT runs normally, which is essential
        for pre-built application images (e.g. jenkins/jenkins:2.571).

        Parameters
        ----------
        chain_id : str
            Chain identifier.
        image : str
            Pre-built Docker image name (e.g. "jenkins/jenkins:2.571").
        mount_project : Path or None
            Project source directory to mount at ``/project:ro``.
        ports : dict or None
            Port mapping, e.g. ``{"8080/tcp": 0}``.
        start_attempts : int
            Number of container-start attempts.

        Returns
        -------
        dict with connection info, or ``{"error": "..."}``.
        """
        if not self._check_docker():
            return {"error": "Docker CLI not found on PATH"}

        container_name = f"sapilot-{chain_id[:12]}"
        mount_project = Path(mount_project) if mount_project else None
        ports = ports or {"8080/tcp": 0}
        start_attempts = max(1, start_attempts)

        volume_args: list[str] = []
        if mount_project and mount_project.exists():
            volume_args.extend(["-v", f"{mount_project.resolve()}:/project:ro"])
            self.log.info(
                f"Mounting project: {mount_project.resolve()} -> /project:ro",
                phase="EnvMgr",
            )

        last_error = ""
        for attempt in range(1, start_attempts + 1):
            self._run_docker("rm", ["--force", container_name])
            port_args = self._build_port_args(ports)

            # NOTE: Do NOT add --entrypoint here. The image's own entrypoint
            # (e.g. Jenkins, Halo) must run normally.
            cmd_args = (
                ["-d", "--name", container_name]
                + volume_args + port_args
                + [image]
            )
            result = self._run_docker("run", cmd_args)
            if "error" in result:
                last_error = result["error"]
                self.log.warn(
                    f"Pre-built start attempt {attempt}/{start_attempts} failed: "
                    f"{last_error[:300]}",
                    phase="EnvMgr",
                )
                self._run_docker("rm", ["--force", container_name])
                continue

            container_id = result["stdout"].strip()
            resolved_ports = self._resolve_published_ports(container_id, ports)
            host_port = self._first_host_port(resolved_ports)
            if not host_port and self._ports_request_random_host(ports):
                last_error = "Docker did not report an allocated host port"
                self.log.warn(
                    f"Pre-built image start attempt {attempt}/{start_attempts} failed: "
                    f"{last_error}",
                    phase="EnvMgr",
                )
                self._run_docker("rm", ["--force", container_id])
                continue
            break
        else:
            return {
                "error": (
                    f"Failed to start pre-built image {image} after "
                    f"{start_attempts} attempts: {last_error}"
                ),
            }

        host_port = host_port or self._first_host_port(resolved_ports) or 8080

        info = {
            "container_id": container_id,
            "container_name": container_name,
            "host": "localhost",
            "port": host_port,
            "image": image,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "ports": resolved_ports,
            "volumes": [{"host": str(mount_project.resolve()), "container": "/project", "mode": "ro"}]
            if mount_project else [],
            "verification_mode": "prebuilt-image",
        }
        self._active_envs[chain_id] = info
        self.log.info(
            f"Pre-built image started: {container_name} (image={image})",
            phase="EnvMgr",
        )
        return info

    def execute_poc(self, env_info: dict, poc: dict, attempt: int = 1) -> dict:
        """Execute a structured PoC against the target environment.

        Parameters
        ----------
        env_info : dict
            Connection info from ``setup_environment()``.
        poc : dict
            Structured PoC from the verification plan.
        attempt : int
            Current attempt number (for logging).

        Returns
        -------
        dict with keys: ``status_code``, ``headers``, ``body``,
        ``error`` (or ``{"error": "..."}`` on failure).
        """
        if "error" in env_info:
            return {"error": env_info["error"]}

        poc_type = poc.get("type", "http")

        if poc_type == "http":
            return self._execute_http(env_info, poc, attempt)

        if poc_type == "exec":
            return self._execute_exec(env_info, poc, attempt)

        return {"error": f"Unsupported PoC type: {poc_type}"}

    def stop_container(self, chain_id: str) -> dict:
        """Stop the container for a chain (does NOT delete).

        Records container metadata for reproduction.
        Returns container info dict (or empty dict if no container).
        """
        info = self._active_envs.pop(chain_id, None)
        if not info:
            return {}

        container_id = info.get("container_id", "")
        container_name = info.get("container_name", "")

        if not container_id:
            return {}

        self._run_docker("stop", [container_id])

        now = datetime.now(timezone.utc).isoformat()
        resume_cmd = f"docker start {container_name or container_id}"
        poc_cmd = f"python3 chains/{chain_id}/poc.py"

        record = {
            "chain_id": chain_id,
            "container_id": container_id,
            "container_name": container_name or container_id,
            "image": info.get("image", ""),
            "ports": info.get("ports", {}),
            "port": info.get("port"),
            "volumes": info.get("volumes", []),
            "verification_mode": info.get("verification_mode", "project-docker"),
            "started_at": info.get("started_at", ""),
            "stopped_at": now,
            "resume_command": resume_cmd,
            "poc_command": poc_cmd,
        }
        self._container_records[chain_id] = record

        self.log.info(
            f"Container {container_name or container_id[:12]} stopped "
            f"(preserved for reproduction)",
            phase="EnvMgr",
        )
        return record

    def teardown(self, chain_id: str) -> None:
        """Alias for ``stop_container()`` -- stops but does NOT delete."""
        self.stop_container(chain_id)

    def teardown_all(self) -> None:
        """Stop all active containers (does NOT delete)."""
        for chain_id in list(self._active_envs):
            self.stop_container(chain_id)

    def exec_in_container(
        self, container_id: str, cmd: list[str] | str, timeout: int = 120,
    ) -> dict:
        """Execute a command inside an already-running container.

        Parameters
        ----------
        container_id : str
            Container ID or name.
        cmd : list[str]
            Command to run, e.g. ``["mvn", "compile", "-DskipTests"]``.
        timeout : int
            Timeout in seconds (default: 120; LLM can pass a custom timeout up to 300
            for heavy operations like build/deploy, or a shorter timeout for quick probes).

        Returns
        -------
        dict with keys: stdout, stderr, returncode, or error.
        """
        if not self._check_docker():
            return {"error": "Docker CLI not found on PATH"}
        if not container_id:
            return {"error": "container_id is required"}

        if isinstance(cmd, str):
            cmd = ["bash", "-lc", cmd]
        else:
            cmd = [str(part) for part in cmd]

        full_cmd = ["docker", "exec", container_id] + cmd
        self.log.debug(f"  exec: {' '.join(full_cmd)}", phase="EnvMgr")

        try:
            result = sp.run(
                full_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            return {
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode,
            }
        except FileNotFoundError:
            return {"error": "docker not found"}
        except sp.TimeoutExpired:
            return {"error": f"exec command timed out ({timeout}s)"}

    def get_container_info(self, chain_id: str) -> dict:
        """Get metadata for a chain's container (stopped or running)."""
        record = self._container_records.get(chain_id)
        if record:
            return record
        info = self._active_envs.get(chain_id, {})
        return {
            "container_id": info.get("container_id", ""),
            "container_name": info.get("container_name", ""),
            "image": info.get("image", ""),
            "port": info.get("port"),
            "ports": info.get("ports", {}),
        }

    def cleanup_preserved_containers(self) -> None:
        """Clean up (remove) ALL previously stopped containers.

        Called when ``--cleanup-containers`` is specified.
        """
        for chain_id, record in self._container_records.items():
            cname = record.get("container_name", "")
            cid = record.get("container_id", "")
            if cid:
                self.log.info(f"Removing container {cname or cid[:12]}", phase="EnvMgr")
                self._run_docker("rm", ["--force", cid or cname])
        self._container_records.clear()

    def _check_docker(self) -> bool:
        if self._docker_available is not None:
            return self._docker_available
        self._docker_available = shutil.which("docker") is not None
        if not self._docker_available:
            self.log.warn(
                "Docker CLI not found. Dynamic verification requires Docker.",
                phase="EnvMgr",
            )
        return self._docker_available

    def _run_docker(self, sub_cmd: str, args: list[str]) -> dict:
        """Run a docker subcommand and return parsed result."""
        cmd = ["docker", sub_cmd] + args
        self.log.debug(f"Running: {' '.join(cmd)}", phase="EnvMgr")
        try:
            result = sp.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
            )
            stdout = result.stdout.strip()
            stderr = result.stderr.strip()
            if result.returncode != 0:
                return {"error": stderr or f"exit code {result.returncode}"}
            return {"stdout": stdout, "stderr": stderr}
        except FileNotFoundError:
            return {"error": "docker not found"}
        except sp.TimeoutExpired:
            return {"error": "docker command timed out"}

    def _prepare_image_and_container(
        self, chain_id: str, env_config: dict
    ) -> dict:
        """Build/pull image and start container per LLM plan.

        Container is named ``sapilot-{chain_id[:12]}`` for traceability.
        """
        image = env_config.get("image", "openjdk:17-slim")
        ports = env_config.get("ports", {"8080/tcp": 0})
        build_context = env_config.get("build_context")
        container_name = f"sapilot-{chain_id[:12]}"

        self.log.info(f"Preparing image: {image}", phase="EnvMgr")

        # Pull or build the image
        if build_context:
            self.log.info(
                f"Building image from context: {build_context}",
                phase="EnvMgr",
            )
            result = self._run_docker("build", [
                "-t", f"sapilot-{chain_id}", build_context,
            ])
            if "error" in result:
                self.log.warn(
                    f"Image build failed: {result['error']}",
                    phase="EnvMgr",
                )
                # Fall through -- try pulling the base image as a fallback
        else:
            self.log.info(f"Pulling image: {image}", phase="EnvMgr")
            result = self._run_docker("pull", [image])
            if "error" in result:
                raise RuntimeError(
                    f"Failed to pull image {image}: {result['error']}"
                )

        # Determine port mapping string.  A host port of 0/None requests a
        # Docker-assigned free port.
        port_args = self._build_port_args(ports)

        # Build run command from plan or use default shell
        run_cmd = env_config.get("run_command", None)
        if run_cmd:
            cmd_args = (
                ["-d", "--name", container_name]
                + port_args + [image] + run_cmd
            )
        else:
            cmd_args = (
                ["-d", "--name", container_name]
                + port_args + [image]
            )

        self.log.info("Starting container...", phase="EnvMgr")
        last_error = ""
        for attempt in range(1, 4):
            self._run_docker("rm", ["--force", container_name])
            result = self._run_docker("run", cmd_args)
            if "error" in result:
                last_error = result["error"]
                self.log.warn(
                    f"Container start attempt {attempt}/3 failed: "
                    f"{last_error[:300]}",
                    phase="EnvMgr",
                )
                self._run_docker("rm", ["--force", container_name])
                continue

            container_id = result["stdout"]
            resolved_ports = self._resolve_published_ports(container_id, ports)
            host_port = self._first_host_port(resolved_ports)
            if not host_port and self._ports_request_random_host(ports):
                last_error = "Docker did not report an allocated host port"
                self.log.warn(
                    f"Container start attempt {attempt}/3 failed: {last_error}",
                    phase="EnvMgr",
                )
                self._run_docker("rm", ["--force", container_id])
                continue
            break
        else:
            raise RuntimeError(
                f"Failed to start container after 3 attempts: {last_error}"
            )

        self.log.info(f"Container started: {container_id[:12]}", phase="EnvMgr")

        host_port = host_port or self._first_host_port(resolved_ports) or 8080

        # Wait for health check if configured
        health = env_config.get("health_check", {})
        if health:
            self._wait_for_health(container_id, health)

        return {
            "container_id": container_id,
            "container_name": container_name,
            "host": "localhost",
            "port": host_port,
            "image": image,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "ports": resolved_ports,
            "volumes": [],
            "verification_mode": "project-docker",
        }

    @staticmethod
    def _is_random_host_port(host_port: Any) -> bool:
        """Return True when Docker should allocate the host port."""
        return host_port is None or str(host_port).strip().lower() in {
            "", "0", "auto", "random",
        }

    def _build_port_args(self, ports: dict | None) -> list[str]:
        """Build ``docker run -p`` args from container->host port mappings."""
        result: list[str] = []
        for container_port, host_port in (ports or {}).items():
            if self._is_random_host_port(host_port):
                result.extend(["-p", str(container_port)])
            else:
                result.extend(["-p", f"{host_port}:{container_port}"])
        return result

    def _ports_request_random_host(self, ports: dict | None) -> bool:
        """Return true when any requested mapping needs Docker allocation."""
        return any(
            self._is_random_host_port(host_port)
            for host_port in (ports or {}).values()
        )

    def _resolve_published_ports(
        self, container_id: str, requested_ports: dict | None,
    ) -> dict:
        """Read actual host ports from Docker after container start.

        ``docker run -p 8080/tcp`` lets Docker choose a free host port.  The
        verification code needs that concrete port to send HTTP PoCs.
        """
        resolved: dict = {}
        for container_port, requested_host_port in (requested_ports or {}).items():
            result = self._run_docker("port", [container_id, str(container_port)])
            if "error" in result:
                resolved[container_port] = requested_host_port
                continue

            host_port = self._parse_docker_port_output(result.get("stdout", ""))
            resolved[container_port] = host_port or requested_host_port
        return resolved

    @staticmethod
    def _parse_docker_port_output(output: str) -> int | None:
        """Parse ``docker port`` output such as ``0.0.0.0:32768``."""
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            candidate = line.rsplit(":", 1)[-1]
            if candidate.isdigit():
                return int(candidate)
        return None

    @staticmethod
    def _first_host_port(ports: dict | None) -> int | None:
        """Return the first non-zero host port from a ports mapping."""
        for value in (ports or {}).values():
            try:
                port = int(value)
            except (TypeError, ValueError):
                continue
            if port > 0:
                return port
        return None

    def _wait_for_health(
        self, container_id: str, health: dict
    ) -> None:
        """Poll container or HTTP endpoint until healthy / timeout."""
        url = health.get("url", "")
        timeout = health.get("timeout_seconds", 60)
        poll_interval = 2
        deadline = time.time() + timeout

        self.log.info(
            f"Waiting for container health (timeout={timeout}s)...",
            phase="EnvMgr",
        )

        while time.time() < deadline:
            # Prefer HTTP health check
            if url:
                try:
                    resp = urllib.request.urlopen(
                        urllib.request.Request(url),
                        timeout=5,
                    )
                    if resp.status == health.get("expected_status", 200):
                        self.log.info("Health check passed", phase="EnvMgr")
                        return
                except (urllib.error.URLError, OSError):
                    pass
            else:
                # Fallback: check container is still running
                result = self._run_docker("inspect", [
                    "--format={{.State.Status}}", container_id,
                ])
                if result.get("stdout") == "running":
                    self.log.info("Container is running", phase="EnvMgr")
                    return

            time.sleep(poll_interval)

        self.log.warn(
            f"Health check timed out after {timeout}s",
            phase="EnvMgr",
        )

    def _execute_http(
        self, env_info: dict, poc: dict, attempt: int
    ) -> dict:
        """Send an HTTP request and return the response."""
        host = env_info.get("host", "localhost")
        port = env_info.get("port", 8080)
        method = poc.get("method", "GET").upper()
        endpoint = poc.get("endpoint", "/")
        params = poc.get("params", {})
        headers = poc.get("headers", {})
        if not isinstance(headers, dict):
            headers = {}
        else:
            headers = dict(headers)
        cookie_header = self._normalize_cookie_header(poc.get("cookies"))
        if cookie_header and not self._get_header_value(headers, "Cookie"):
            headers = self._set_header_value(headers, "Cookie", cookie_header)
        body = poc.get("body")
        multipart = poc.get("multipart")

        # Build URL
        query = urllib.parse.urlencode(params, doseq=True) if params else ""
        url = self._build_http_url(host, port, endpoint)
        if query:
            separator = "&" if urllib.parse.urlsplit(url).query else "?"
            url += f"{separator}{query}"

        self.log.info(
            f"  PoC HTTP {method} {url} (attempt {attempt})",
            phase="EnvMgr",
        )

        try:
            request_headers = {"User-Agent": "SAPilot/0.1", **headers}
            if multipart is not None:
                body = self._normalize_multipart_payload(multipart, body)
                request_headers = self._set_header_value(
                    request_headers, "Content-Type", "multipart/form-data",
                )
            data, request_headers = self._encode_http_body(
                body, request_headers,
            )
            req = urllib.request.Request(
                url, data=data, method=method,
                headers=request_headers,
            )

            resp = urllib.request.urlopen(req, timeout=30)
            response_body = resp.read().decode("utf-8", errors="replace")

            return {
                "status_code": resp.status,
                "headers": dict(resp.headers),
                "body": response_body,
                "error": None,
            }

        except urllib.error.HTTPError as exc:
            body_text = ""
            try:
                body_text = exc.read().decode("utf-8", errors="replace")[:2000]
            except Exception:
                pass
            return {
                "status_code": exc.code,
                "headers": dict(exc.headers),
                "body": body_text,
                "error": f"HTTP {exc.code}: {exc.reason}",
            }

        except urllib.error.URLError as exc:
            return {
                "status_code": 0,
                "headers": {},
                "body": "",
                "error": f"Connection failed: {exc.reason}",
            }

        except Exception as exc:
            return {
                "status_code": 0,
                "headers": {},
                "body": "",
                "error": f"PoC execution failed: {exc}",
            }

    @staticmethod
    def _build_http_url(host: str, port: int, endpoint: Any) -> str:
        """Build request URL, preserving absolute URLs from the LLM."""
        endpoint_str = str(endpoint or "/")
        parsed = urllib.parse.urlsplit(endpoint_str)
        if parsed.scheme and parsed.netloc:
            return endpoint_str
        if not endpoint_str.startswith("/"):
            endpoint_str = "/" + endpoint_str
        return f"http://{host}:{port}{endpoint_str}"

    @staticmethod
    def _normalize_cookie_header(cookies: Any) -> str:
        """Normalize common LLM cookie shapes into a Cookie header value."""
        if not cookies:
            return ""
        if isinstance(cookies, dict):
            pairs = [
                f"{key}={value}" for key, value in cookies.items()
                if key and value is not None
            ]
            value = "; ".join(str(pair) for pair in pairs)
        elif isinstance(cookies, list):
            value = "; ".join(str(item) for item in cookies if item)
        else:
            value = str(cookies)

        value = value.strip()
        if not value:
            return ""
        lowered = value.lower()
        placeholder_markers = (
            "cookies from file",
            "cookie jar",
            "cookies.txt",
            "get from",
            "placeholder",
            "<",
            ">",
        )
        if any(marker in lowered for marker in placeholder_markers):
            return ""
        if "=" not in value:
            return ""
        return value

    @staticmethod
    def _encode_http_body(
        body: Any, headers: dict[str, Any],
    ) -> tuple[bytes | None, dict[str, Any]]:
        """Encode structured LLM HTTP bodies without crashing.

        The LLM often returns JSON objects for request bodies.  Interpret dict
        bodies as form data by default, or as JSON when Content-Type requests
        JSON.  Multipart bodies are supported for simple upload PoCs.
        """
        if body is None or body == "":
            return None, headers
        if isinstance(body, bytes):
            return body, headers
        if isinstance(body, str):
            return body.encode("utf-8"), headers

        content_type = EnvironmentManager._get_header_value(
            headers, "Content-Type",
        )
        content_type_lower = content_type.lower()

        if isinstance(body, dict) and "multipart/form-data" in content_type_lower:
            data, multipart_type = EnvironmentManager._encode_multipart_body(body)
            headers = EnvironmentManager._set_header_value(
                headers, "Content-Type", multipart_type,
            )
            return data, headers

        if isinstance(body, (dict, list)):
            if "application/json" in content_type_lower or isinstance(body, list):
                if not content_type:
                    headers = EnvironmentManager._set_header_value(
                        headers, "Content-Type", "application/json",
                    )
                return json.dumps(body).encode("utf-8"), headers

            if not content_type:
                headers = EnvironmentManager._set_header_value(
                    headers,
                    "Content-Type",
                    "application/x-www-form-urlencoded",
                )
            return urllib.parse.urlencode(body, doseq=True).encode("utf-8"), headers

        return str(body).encode("utf-8"), headers

    @staticmethod
    def _normalize_multipart_payload(
        multipart: Any, body: Any = None,
    ) -> dict[str, Any]:
        """Normalize common LLM multipart shapes for HTTP execution."""
        normalized: dict[str, Any] = {}
        if isinstance(body, dict):
            normalized.update(body)
        files: dict[str, Any] = {}

        if isinstance(multipart, list):
            for item in multipart:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or item.get("field") or "file")
                files[name] = {
                    "filename": item.get("filename") or name,
                    "content": item.get("content", ""),
                    "content_type": (
                        item.get("content_type")
                        or item.get("type")
                        or "application/octet-stream"
                    ),
                }
        elif isinstance(multipart, dict):
            for name, spec in multipart.items():
                if isinstance(spec, dict):
                    files[str(name)] = spec
                else:
                    files[str(name)] = {"filename": str(name), "content": spec}

        existing_files = normalized.get("files")
        if isinstance(existing_files, dict):
            files = {**existing_files, **files}
        normalized["files"] = files
        return normalized

    @staticmethod
    def _get_header_value(headers: dict[str, Any], name: str) -> str:
        for key, value in headers.items():
            if key.lower() == name.lower():
                return str(value)
        return ""

    @staticmethod
    def _set_header_value(
        headers: dict[str, Any], name: str, value: str,
    ) -> dict[str, Any]:
        updated = dict(headers)
        for key in list(updated):
            if key.lower() == name.lower():
                updated[key] = value
                return updated
        updated[name] = value
        return updated

    @staticmethod
    def _encode_multipart_body(body: dict[str, Any]) -> tuple[bytes, str]:
        boundary = f"----SAPilotBoundary{int(time.time() * 1000)}"
        parts: list[bytes] = []

        def add_field(name: str, value: Any) -> None:
            parts.append(f"--{boundary}\r\n".encode("utf-8"))
            parts.append(
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                .encode("utf-8")
            )
            parts.append(str(value).encode("utf-8"))
            parts.append(b"\r\n")

        def add_file(name: str, spec: Any) -> None:
            filename = name
            content_type = "application/octet-stream"
            content: Any = spec
            if isinstance(spec, dict):
                filename = str(spec.get("filename") or name)
                content_type = str(spec.get("content_type") or content_type)
                content = spec.get("content", "")
            elif isinstance(spec, (list, tuple)) and len(spec) >= 2:
                filename = str(spec[0])
                content = spec[1]
                if len(spec) >= 3:
                    content_type = str(spec[2])

            parts.append(f"--{boundary}\r\n".encode("utf-8"))
            parts.append(
                (
                    f'Content-Disposition: form-data; name="{name}"; '
                    f'filename="{filename}"\r\n'
                    f"Content-Type: {content_type}\r\n\r\n"
                ).encode("utf-8")
            )
            if isinstance(content, bytes):
                parts.append(content)
            else:
                parts.append(str(content).encode("utf-8"))
            parts.append(b"\r\n")

        files = body.get("files") if isinstance(body.get("files"), dict) else {}
        for key, value in body.items():
            if key == "files" and isinstance(value, dict):
                continue
            add_field(str(key), value)
        for key, value in files.items():
            add_file(str(key), value)

        parts.append(f"--{boundary}--\r\n".encode("utf-8"))
        return b"".join(parts), f"multipart/form-data; boundary={boundary}"

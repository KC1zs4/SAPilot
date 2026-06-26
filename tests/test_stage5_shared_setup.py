import json
from pathlib import Path
from unittest.mock import patch

from sapilot._config import Config
from sapilot._logging import Logger
from sapilot.pipeline._dynamic_verification import DynamicVerificationStage
from sapilot._state import ChainRecord, StateStore


class FakeStage5Llm:
    def __init__(self):
        self.setup_chain_ids: list[str] = []
        self.verify_chain_ids: list[str] = []

    def decide_verification_mode(self, project_path="", language="java"):
        return "sandbox"

    def run_setup(self, chain_data, **kwargs):
        self.setup_chain_ids.append(chain_data["id"])
        return {
            "success": True,
            "container_id": "container-123",
            "container_name": "sapilot-chainaaaaaaaa",
            "image": "sapilot-sandbox-java:latest",
            "host": "localhost",
            "port": 18080,
            "ports": {"8080/tcp": 18080},
            "started_at": "2026-06-23T00:00:00+00:00",
            "verification_mode": "sandbox",
        }

    def run_verify(self, chain_data, **kwargs):
        self.verify_chain_ids.append(chain_data["id"])
        return {
            "success": True,
            "vulnerability_confirmed": True,
            "chain_status": "verified",
            "confidence": 0.9,
            "evidence": f"verified {chain_data['id']}",
            "attempt_details": [
                {
                    "attempt": 1,
                    "success": True,
                    "status_code": 200,
                    "confidence": 0.9,
                    "evidence": "runtime evidence",
                }
            ],
            "control_events": [],
        }


class FakeEnvMgr:
    def __init__(self):
        self.stopped_chain_ids: list[str] = []

    def stop_container(self, chain_id: str):
        self.stopped_chain_ids.append(chain_id)
        return {
            "chain_id": chain_id,
            "container_id": "container-123",
            "container_name": "sapilot-chainaaaaaaaa",
            "image": "sapilot-sandbox-java:latest",
            "host": "localhost",
            "port": 18080,
            "ports": {"8080/tcp": 18080},
            "verification_mode": "sandbox",
            "started_at": "2026-06-23T00:00:00+00:00",
            "stopped_at": "2026-06-23T00:01:00+00:00",
            "resume_command": "docker start sapilot-chainaaaaaaaa",
        }

    def get_container_info(self, chain_id: str):
        return {}


def _chain(chain_id: str) -> ChainRecord:
    source = {
        "api_name": "HttpServletRequest.getParameter",
        "file": "src/main/java/App.java",
        "line": 5,
    }
    sink = {
        "api_name": "FileInputStream",
        "file": "src/main/java/App.java",
        "line": 8,
    }
    return ChainRecord(
        source=source,
        sink=sink,
        path=[source, sink],
        cwe_id="022",
        status="analyzed",
        harm_score=7.0,
        poc_draft="Read an attacker-controlled file path.",
        is_vulnerable=True,
        poc_plan={"payload": {"method": "GET", "endpoint": "/file"}},
        record_id=chain_id,
    )


def test_stage5_reuses_setup_for_multiple_chains(tmp_path: Path):
    project = tmp_path / "project"
    source_dir = project / "src/main/java"
    source_dir.mkdir(parents=True)
    (source_dir / "App.java").write_text(
        """
class App {
  String file(javax.servlet.http.HttpServletRequest request) throws Exception {
    String name = request.getParameter("name");
    return new java.io.FileInputStream(name).toString();
  }
}
""".strip()
    )

    config = Config(
        project_path=project,
        cwe_id="022",
        output_dir=str(tmp_path / "output"),
        stages=[5],
        verification_mode="sandbox",
        sandbox_image="sapilot-sandbox-java:latest",
        top_n_stage5=2,
    )
    config.save()

    state = StateStore(config.project_dir, config.workspace_dir)
    chains = [_chain("chainaaaaaaaa"), _chain("chainbbbbbbbb")]
    state.save_chains(chains)

    config.stage4_dir.mkdir(parents=True, exist_ok=True)
    plans = [
        {
            "chain_id": chain.id,
            "is_vulnerable": True,
            "verification_priority": 100,
            "priority_label": "Critical",
        }
        for chain in chains
    ]
    (config.stage4_dir / "poc_plans.json").write_text(json.dumps(plans))

    fake_llm = FakeStage5Llm()
    fake_env = FakeEnvMgr()
    log = Logger(config.workspace_dir / "logs", name="test_stage5")

    with patch.object(DynamicVerificationStage, "_build_llm", return_value=fake_llm):
        stage = DynamicVerificationStage(config, log, state)
    stage._env_mgr = fake_env
    stage.run(top_n=2)

    assert fake_llm.setup_chain_ids == ["chainaaaaaaaa"]
    assert fake_llm.verify_chain_ids == ["chainaaaaaaaa", "chainbbbbbbbb"]
    assert fake_env.stopped_chain_ids == ["chainaaaaaaaa"]

    for chain in chains:
        chain_dir = config.stage5_dir / "chains" / chain.id
        assert (chain_dir / "vuln_report.md").exists()
        assert (chain_dir / "poc.py").exists()

    envs = state.load_verification_environments()
    assert [env.chain_id for env in envs] == ["chainaaaaaaaa", "chainbbbbbbbb"]
    assert {env.container_name for env in envs} == {"sapilot-chainaaaaaaaa"}
    assert envs[1].poc_command == "python3 chains/chainbbbbbbbb/poc.py"

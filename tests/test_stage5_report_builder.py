"""Tests for Stage 5 report artifact generation."""

from sapilot._state import ChainRecord
from sapilot.pipeline._verification_report import _generate_poc_script


def test_generated_poc_script_is_valid_python_and_not_optimistic():
    chain = ChainRecord(
        source={"api_name": "source", "file": "A.java", "line": 1},
        sink={"api_name": "sink", "file": "A.java", "line": 2},
        path=[],
        cwe_id="022",
        record_id="chain-report",
        poc_plan={
            "payload": {
                "type": "http",
                "method": "POST",
                "endpoint": "/upload",
                "multipart": [{
                    "name": "file",
                    "filename": "../../evil.txt",
                    "content": "owned",
                    "content_type": "text/plain",
                }],
            },
            "success_criteria": {"indicators": ["owned"]},
        },
    )

    script = _generate_poc_script(chain, {"host": "localhost", "port": 18080})

    compile(script, "poc.py", "exec")
    assert 'method = "POST"' in script
    assert "requests.request(" in script
    assert "Received non-empty response" not in script
    assert '"../../evil.txt"' in script


def test_report_contains_harm_assessment_section():
    """Verify that the generated vuln_report includes the ## 3. Harm Assessment section."""
    from pathlib import Path
    import tempfile
    from sapilot._state import ChainRecord
    from sapilot.pipeline._verification_report import write_chain_artifacts

    chain = ChainRecord(
        source={"api_name": "TestSource.foo", "file": "A.java", "line": 10},
        sink={"api_name": "TestSink.bar", "file": "B.java", "line": 20},
        path=[{"file": "A.java", "line": 15, "message": "propagation"}],
        cwe_id="022",
        record_id="chain-harm-test",
        poc_plan={
            "payload": {"method": "GET", "endpoint": "/test"},
            "success_criteria": {"indicators": ["evidence_text"]},
        },
    )

    verify_result = {
        "success": True,
        "vulnerability_confirmed": True,
        "confidence": 0.9,
        "evidence": "Runtime evidence text",
        "chain_status": "verified",
        "boundary_assessment": "The attacker model assumes an unauthenticated user.",
        "authorized_baseline": "Normal request returns 403.",
        "reproduction_conditions": "Test env at localhost:8080",
        "reproduction_steps": "Step 1: Send GET /test",
        "attempt_details": [],
    }

    container_info = {
        "host": "localhost",
        "port": 8080,
        "base_url": "http://localhost:8080",
        "container_id": "abc123",
        "container_name": "sapilot-test",
        "ports": {"8080/tcp": 8080},
        "verification_mode": "sandbox",
    }

    chain_dir = Path(tempfile.mkdtemp())
    write_chain_artifacts(
        chain_dir=chain_dir,
        chain=chain,
        project_path=Path("/tmp/test-project"),
        verify_result=verify_result,
        container_info=container_info,
    )

    report_path = chain_dir / "vuln_report.md"
    assert report_path.exists(), "vuln_report.md should be written"

    report_text = report_path.read_text()
    assert "## 3. Harm Assessment" in report_text, (
        "Report must contain ## 3. Harm Assessment section"
    )
    assert "## 2. Data Flow Analysis" in report_text
    assert "## 4. CVSS 3.1 Severity Assessment" in report_text, (
        "CVSS must be section 4 after Harm Assessment"
    )
    assert "## 6. Proof of Concept" in report_text
    assert "## 7. Verification Artifacts" in report_text
    assert "## 8. Remediation" in report_text
    assert "## 9. References" in report_text
    assert "No dynamic harm assessment was performed" in report_text, (
        "Fallback message should appear when llm_reviewer is None"
    )

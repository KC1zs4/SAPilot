"""Tests for output modules (PoC)."""

from sapilot._state import ChainRecord


class TestComputePriority:
    """compute_priority logic."""

    def test_critical(self):
        from sapilot.pipeline._output import compute_priority
        p, label = compute_priority(True, 8.0)
        assert p == 100
        assert label == "Critical"

    def test_high(self):
        from sapilot.pipeline._output import compute_priority
        p, label = compute_priority(True, 5.0)
        assert p == 50
        assert label == "High"

    def test_medium(self):
        from sapilot.pipeline._output import compute_priority
        p, label = compute_priority(True, 2.0)
        assert p == 25
        assert label == "Medium"

    def test_none(self):
        from sapilot.pipeline._output import compute_priority
        p, label = compute_priority(False, 7.0)
        assert p == 0
        assert label == "None"

    def test_boundary_critical(self):
        from sapilot.pipeline._output import compute_priority
        p, _ = compute_priority(True, 7.0)
        assert p == 100

    def test_boundary_high(self):
        from sapilot.pipeline._output import compute_priority
        p, _ = compute_priority(True, 4.0)
        assert p == 50


class TestGeneratePerChainReport:
    """Per-chain vulnerability report generation."""

    def test_vulnerable_report(self):
        from sapilot.pipeline._output import generate_per_chain_report
        from sapilot._state import ChainRecord
        c = ChainRecord(
            source={"api_name": "HttpServletRequest.getParameter",
                    "file": "C.java", "line": 15},
            sink={"api_name": "FileInputStream.FileInputStream",
                  "file": "C.java", "line": 42},
            path=[{"file": "C.java", "line": 15},
                  {"file": "C.java", "line": 42}],
            cwe_id="022", status="analyzed",
            is_vulnerable=True, harm_score=7.5,
            poc_draft="## Steps\n1. Send request",
        )
        report = generate_per_chain_report(c, explanation="Test", priority=50, priority_label="High")
        assert "CWE-022" in report
        assert "Yes" in report
        assert "HttpServletRequest.getParameter" in report

    def test_non_vulnerable_report(self):
        from sapilot.pipeline._output import generate_per_chain_report
        from sapilot._state import ChainRecord
        c = ChainRecord(
            source={}, sink={}, path=[], cwe_id="022",
            status="analyzed", is_vulnerable=False, harm_score=0.0)
        report = generate_per_chain_report(c, explanation="None", priority=0, priority_label="None")
        assert "No" in report

    def test_report_with_poc_plan_annotations(self):
        from sapilot.pipeline._output import generate_per_chain_report
        from sapilot._state import ChainRecord
        plan = {"payload": {"method": "GET", "endpoint": "/download",
                            "params": {"file": "../../../etc/passwd"}},
                "success_criteria": {"indicators": ["root:"]},
                "annotations": "Test annotation"}
        c = ChainRecord(
            source={}, sink={}, path=[], cwe_id="022",
            status="analyzed", is_vulnerable=True, harm_score=7.5,
            poc_draft="## PoC\nTest", poc_plan=plan,
        )
        report = generate_per_chain_report(c, explanation="", priority=100, priority_label="Critical")
        assert "/download" in report



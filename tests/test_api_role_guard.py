from sapilot.cwe._guard import sink_conflicts_with_target_cwe
from sapilot._state import ApiRecord


def test_printwriter_sink_conflicts_with_cwe_022():
    api = ApiRecord(
        api_name="java.io.PrintWriter.println",
        signature="void println(String)",
        location={"file": "HtmlRenderer.java", "line": 39},
        package="java.io",
        class_name="PrintWriter",
        method_name="println",
    )

    conflicts, other_cwes = sink_conflicts_with_target_cwe(api, "022")

    assert conflicts is True
    assert "079" in other_cwes


def test_printwriter_sink_allowed_for_cwe_079():
    api = ApiRecord(
        api_name="java.io.PrintWriter.println",
        signature="void println(String)",
        location={"file": "HtmlRenderer.java", "line": 39},
        package="java.io",
        class_name="PrintWriter",
        method_name="println",
    )

    conflicts, other_cwes = sink_conflicts_with_target_cwe(api, "079")

    assert conflicts is False
    assert "079" in other_cwes


def test_unknown_custom_sink_is_not_downgraded_by_registry_guard():
    api = ApiRecord(
        api_name="com.example.CustomSink.write",
        signature="void write(String)",
        location={"file": "CustomSink.java", "line": 10},
        package="com.example",
        class_name="CustomSink",
        method_name="write",
    )

    conflicts, other_cwes = sink_conflicts_with_target_cwe(api, "022")

    assert conflicts is False
    assert other_cwes == set()

"""Tests for CodeQL SARIF result post-processing."""

from pathlib import Path

from sapilot.pipeline._codeql_modeling import CodeqlResultProcessor
from sapilot._state import ApiRecord


def _make_project_with_sink_line(project: Path) -> str:
    source_file = "src/main/java/com/testcwe/util/HtmlRenderer.java"
    path = project / source_file
    path.parent.mkdir(parents=True)
    path.write_text(
        "\n".join(
            [
                "package com.testcwe.util;",
                "class HtmlRenderer {",
                "  void render(java.io.PrintWriter writer, String html) {",
                "    writer.println(html);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    return source_file


def test_filter_trivial_sinks_removes_unclassified_println(tmp_path):
    sink_file = _make_project_with_sink_line(tmp_path)
    paths = [
        {
            "source": {"file": "Controller.java", "line": 1},
            "sink": {"file": sink_file, "line": 4},
            "nodes": [{"file": sink_file, "line": 4}],
        }
    ]

    filtered = CodeqlResultProcessor.filter_trivial_sinks(
        paths,
        project_path=tmp_path,
        classified_apis=[],
    )

    assert filtered == []


def test_filter_trivial_sinks_keeps_classified_cwe_sink(tmp_path):
    sink_file = _make_project_with_sink_line(tmp_path)
    paths = [
        {
            "source": {"file": "Controller.java", "line": 1},
            "sink": {"file": sink_file, "line": 4},
            "nodes": [{"file": sink_file, "line": 4}],
        }
    ]
    classified_sink = ApiRecord(
        api_name="java.io.PrintWriter.println",
        signature="void println(String)",
        location={"file": sink_file, "line": 4},
        package="java.io",
        class_name="PrintWriter",
        method_name="println",
        classification="sink",
    )

    filtered = CodeqlResultProcessor.filter_trivial_sinks(
        paths,
        project_path=tmp_path,
        classified_apis=[classified_sink],
    )

    assert filtered == paths


def test_filter_trivial_sinks_keeps_classified_sink_method_at_other_location(
    tmp_path,
):
    sink_file = _make_project_with_sink_line(tmp_path)
    paths = [
        {
            "source": {"file": "Controller.java", "line": 1},
            "sink": {"file": sink_file, "line": 4},
            "nodes": [{"file": sink_file, "line": 4}],
        }
    ]
    classified_sink = ApiRecord(
        api_name="java.io.PrintWriter.println",
        signature="void println(String)",
        location={
            "file": "src/main/java/com/testcwe/cwe022/FileController.java",
            "line": 27,
        },
        package="java.io",
        class_name="PrintWriter",
        method_name="println",
        classification="sink",
    )

    filtered = CodeqlResultProcessor.filter_trivial_sinks(
        paths,
        project_path=tmp_path,
        classified_apis=[classified_sink],
    )

    assert filtered == paths

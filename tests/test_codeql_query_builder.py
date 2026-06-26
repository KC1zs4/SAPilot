"""Tests for dynamic CodeQL query generation."""

from types import SimpleNamespace

from sapilot.codeql._query_builder import CodeqlQueryBuilder


def test_build_source_qll_supports_web_entry_parameters():
    api = SimpleNamespace(
        package="com.example",
        class_name="UserController",
        method_name="pageList",
        kind="web_entry_param",
        param_index=2,
    )

    qll = CodeqlQueryBuilder.build_source_qll([api])

    assert "src.asParameter()" in qll
    assert "m.getParameter(2)" in qll
    assert 'hasQualifiedName("com.example", "UserController")' in qll


def test_build_sink_qll_supports_web_response_returns():
    api = SimpleNamespace(
        package="com.example",
        class_name="UserController",
        method_name="pageList",
        kind="web_response_return",
        sink_args=[],
        param_names=[],
    )

    qll = CodeqlQueryBuilder.build_sink_qll([api])

    assert "ReturnStmt ret" in qll
    assert "ret.getEnclosingCallable() = m" in qll
    assert "snk.asExpr() = ret.getExpr()" in qll


def test_build_extension_yml_uses_parameter_and_return_paths_for_web_boundaries():
    source = SimpleNamespace(
        package="com.example",
        class_name="UserController",
        method_name="pageList",
        kind="web_entry_param",
        param_index=2,
    )
    sink = SimpleNamespace(
        package="com.example",
        class_name="UserController",
        method_name="pageList",
        kind="web_response_return",
    )

    yml = CodeqlQueryBuilder.build_extension_yml([source], [sink], "079")

    assert "Parameter[2]" in yml
    assert "ReturnValue" in yml
    assert "cwe-079" in yml

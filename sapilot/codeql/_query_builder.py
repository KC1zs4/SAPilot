"""Dynamic CodeQL query-file generator.

Generates ``MySources.qll``, ``MySinks.qll``, ``MySummaries.qll``, and
``specs.model.yml`` from LLM-classified API records, then assembles them
into a runnable CodeQL query pack.
"""

import math
from pathlib import Path

# Language-specific QL import blocks.
# When adding a new language, add its import block here.
_QL_IMPORTS: dict[str, str] = {
    "java": (
        "import java\n"
        "import semmle.code.java.dataflow.DataFlow\n"
        "private import semmle.code.java.dataflow.ExternalFlow"
    ),
}

_QL_SOURCE_TEMPLATE = """\
{ql_imports}

predicate isLLMSource(DataFlow::Node src) {{
{body}
}}
"""

_QL_SINK_TEMPLATE = """\
{ql_imports}

predicate isLLMSink(DataFlow::Node snk) {{
{body}
}}
"""

_QL_STEP_TEMPLATE = """\
{ql_imports}

predicate isLLMStep(DataFlow::Node prev, DataFlow::Node next) {{
{body}
}}
"""

SOURCE_CALL_BODY_ENTRY = """\
    (
        src.asExpr().(Call).getCallee().getName() = "{method}" and
        exists(RefType t |
            t.hasQualifiedName("{package}", "{class_name}") and
            t.getASupertype*() = src.asExpr().(Call).getCallee().getDeclaringType()
        )
    )"""

SOURCE_PARAMETER_BODY_ENTRY = """\
    exists(Method m |
        m.getName() = "{method}" and
        m.getDeclaringType().hasQualifiedName("{package}", "{class_name}") and
        m.getParameter({param_index}) = src.asParameter()
    )"""

SINK_BODY_ENTRY = """\
    exists(Call c |
        (snk.asExpr() = c.getAnArgument() or snk.asExpr() = c.getQualifier()) and
        c.getCallee().getName() = "{method}" and
        exists(RefType t |
            t.hasQualifiedName("{package}", "{class_name}") and
            t.getASupertype*() = c.getCallee().getDeclaringType()
        )
    )"""

SINK_BODY_ENTRY_WITH_ARGS = """\
    exists(Call c |
        c.getCallee().getName() = "{method}" and
        exists(RefType t |
            t.hasQualifiedName("{package}", "{class_name}") and
            t.getASupertype*() = c.getCallee().getDeclaringType()
        ) and
        ({arg_conditions})
    )"""

SINK_RETURN_BODY_ENTRY = """\
    exists(Method m, ReturnStmt ret |
        m.getName() = "{method}" and
        m.getDeclaringType().hasQualifiedName("{package}", "{class_name}") and
        ret.getEnclosingCallable() = m and
        snk.asExpr() = ret.getExpr()
    )"""

SUMMARY_BODY_ENTRY = """\
    exists(Call c |
        (c.getArgument(_) = prev.asExpr() or c.getQualifier() = prev.asExpr()) and
        c.getCallee().getDeclaringType()
            .hasQualifiedName("{package}", "{class_name}") and
        c.getCallee().getName() = "{method}" and
        c = next.asExpr()
    )"""

MAX_PREDICATE_ENTRIES = 300

QL_PART_PREDICATE = """\
predicate isLLM{kind}Part{part_id}(DataFlow::Node {node}) {{
{body}
}}
"""

CALL_QL_PART = "isLLM{kind}Part{part_id}({node})"

SINK_ARG_NAME_ENTRY = """c.getArgument({arg_id}) = snk.asExpr().(Argument)"""
SINK_ARG_THIS_ENTRY = """c.getQualifier() = snk.asExpr()"""

EXTENSION_YML_TEMPLATE = """\
extensions:
  - addsTo:
      pack: codeql/java-all
      extensible: sinkModel
    data:
{sinks}
  - addsTo:
      pack: codeql/java-all
      extensible: sourceModel
    data:
{sources}
"""

EXTENSION_SOURCE_ENTRY = """\
      - ["{package}", "{class_name}", True, "{method}", "", "", "ReturnValue", "{tag}", "manual"]"""

EXTENSION_SOURCE_PARAMETER_ENTRY = """\
      - ["{package}", "{class_name}", True, "{method}", "", "", "Parameter[{param_index}]", "{tag}", "manual"]"""

EXTENSION_SINK_ENTRY = """\
      - ["{package}", "{class_name}", True, "{method}", "", "", "Argument[0]", "{tag}", "manual"]"""

EXTENSION_SINK_RETURN_ENTRY = """\
      - ["{package}", "{class_name}", True, "{method}", "", "", "ReturnValue", "{tag}", "manual"]"""

QLPACK_YML = """\
name: sapilot-queries
version: 0.1.0
dependencies:
  codeql/java-all: "*"
"""


class CodeqlQueryBuilder:
    """Build CodeQL query files from LLM-classified API records."""

    @staticmethod
    def _get_ql_imports(language: str = "java") -> str:
        """Return QL import block for the given language."""
        imports = _QL_IMPORTS.get(language)
        if not imports:
            raise ValueError(
                f"Unsupported language '{language}' for QL generation. "
                f"Available: {list(_QL_IMPORTS)}"
            )
        return imports

    @staticmethod
    def _build_entries_with_subsetting(
        entries: list[str],
        kind: str,
        node_var: str,
    ) -> str:
        if not entries:
            return "1 = 0"
        if len(entries) > MAX_PREDICATE_ENTRIES:
            num_batches = math.ceil(len(entries) / MAX_PREDICATE_ENTRIES)
            calls: list[str] = []
            parts: list[str] = []
            for i in range(num_batches):
                batch = entries[i * MAX_PREDICATE_ENTRIES : (i + 1) * MAX_PREDICATE_ENTRIES]
                part_body = "\n    or\n".join(batch)
                parts.append(QL_PART_PREDICATE.format(
                    kind=kind, part_id=i, node=node_var, body=part_body,
                ))
                calls.append(CALL_QL_PART.format(
                    kind=kind, part_id=i, node=node_var,
                ))
            body = "\n    or\n".join(calls)
            additional = "\n\n".join(parts)
            return body + "\n\n" + additional
        return "\n    or\n".join(entries)

    @staticmethod
    def build_source_qll(
        classified_sources: list,
        language: str = "java",
    ) -> str:
        if not classified_sources:
            return _QL_SOURCE_TEMPLATE.format(
                ql_imports=CodeqlQueryBuilder._get_ql_imports(language),
                body="1 = 0",
            )
        ql_imports = CodeqlQueryBuilder._get_ql_imports(language)
        entries = []
        for api in classified_sources:
            pkg = getattr(api, "package", None) or ""
            cls = getattr(api, "class_name", None) or ""
            method = getattr(api, "method_name", None) or ""
            if getattr(api, "kind", None) == "web_entry_param":
                param_index = getattr(api, "param_index", None)
                if isinstance(param_index, int):
                    entries.append(
                        SOURCE_PARAMETER_BODY_ENTRY.format(
                            method=method, package=pkg, class_name=cls,
                            param_index=param_index,
                        )
                    )
            else:
                entries.append(
                    SOURCE_CALL_BODY_ENTRY.format(
                        method=method, package=pkg, class_name=cls,
                    )
                )
        body = CodeqlQueryBuilder._build_entries_with_subsetting(
            entries, "Source", "src",
        )
        return _QL_SOURCE_TEMPLATE.format(ql_imports=ql_imports, body=body)

    @staticmethod
    def build_sink_qll(
        classified_sinks: list,
        language: str = "java",
    ) -> str:
        if not classified_sinks:
            return _QL_SINK_TEMPLATE.format(
                ql_imports=CodeqlQueryBuilder._get_ql_imports(language),
                body="1 = 0",
            )
        ql_imports = CodeqlQueryBuilder._get_ql_imports(language)
        entries = []
        for api in classified_sinks:
            pkg = getattr(api, "package", None) or ""
            cls = getattr(api, "class_name", None) or ""
            method = getattr(api, "method_name", None) or ""
            sink_args = getattr(api, "sink_args", None) or []
            param_names = getattr(api, "param_names", None) or []

            if getattr(api, "kind", None) == "web_response_return":
                entries.append(
                    SINK_RETURN_BODY_ENTRY.format(
                        method=method, package=pkg, class_name=cls,
                    )
                )
            elif sink_args and param_names:
                arg_conditions: list[str] = []
                for arg_name in sink_args:
                    if arg_name == "this":
                        arg_conditions.append(SINK_ARG_THIS_ENTRY)
                    elif arg_name in param_names:
                        pos = param_names.index(arg_name)
                        arg_conditions.append(
                            SINK_ARG_NAME_ENTRY.format(arg_id=pos),
                        )
                if arg_conditions:
                    entries.append(
                        SINK_BODY_ENTRY_WITH_ARGS.format(
                            method=method, package=pkg, class_name=cls,
                            arg_conditions=" or ".join(arg_conditions),
                        )
                    )
                else:
                    entries.append(
                        SINK_BODY_ENTRY.format(
                            method=method, package=pkg, class_name=cls,
                        )
                    )
            else:
                entries.append(
                    SINK_BODY_ENTRY.format(
                        method=method, package=pkg, class_name=cls,
                    )
                )
        body = CodeqlQueryBuilder._build_entries_with_subsetting(
            entries, "Sink", "snk",
        )
        return _QL_SINK_TEMPLATE.format(ql_imports=ql_imports, body=body)

    @staticmethod
    def build_summary_qll(
        classified_propagators: list,
        language: str = "java",
    ) -> str:
        ql_imports = CodeqlQueryBuilder._get_ql_imports(language)
        if not classified_propagators:
            return _QL_STEP_TEMPLATE.format(ql_imports=ql_imports, body="1 = 0")
        entries = []
        for api in classified_propagators:
            pkg = getattr(api, "package", None) or ""
            cls = getattr(api, "class_name", None) or ""
            method = getattr(api, "method_name", None) or ""
            entries.append(
                SUMMARY_BODY_ENTRY.format(
                    method=method, package=pkg, class_name=cls,
                )
            )
        body = CodeqlQueryBuilder._build_entries_with_subsetting(
            entries, "Step", "prev, next",
        )
        return _QL_STEP_TEMPLATE.format(ql_imports=ql_imports, body=body)

    @staticmethod
    def build_extension_yml(
        classified_sources: list,
        classified_sinks: list,
        cwe_id: str,
    ) -> str:
        cwe_tag = f"cwe-{cwe_id}" if cwe_id else "security"
        source_lines = []
        for api in classified_sources:
            pkg = getattr(api, "package", None) or ""
            cls = getattr(api, "class_name", None) or ""
            method = getattr(api, "method_name", None) or ""
            if getattr(api, "kind", None) == "web_entry_param":
                param_index = getattr(api, "param_index", None)
                if isinstance(param_index, int):
                    source_lines.append(
                        EXTENSION_SOURCE_PARAMETER_ENTRY.format(
                            package=pkg, class_name=cls, method=method,
                            param_index=param_index, tag=cwe_tag,
                        )
                    )
            else:
                source_lines.append(
                    EXTENSION_SOURCE_ENTRY.format(
                        package=pkg, class_name=cls, method=method, tag=cwe_tag,
                    )
                )
        sink_lines = []
        for api in classified_sinks:
            pkg = getattr(api, "package", None) or ""
            cls = getattr(api, "class_name", None) or ""
            method = getattr(api, "method_name", None) or ""
            if getattr(api, "kind", None) == "web_response_return":
                sink_lines.append(
                    EXTENSION_SINK_RETURN_ENTRY.format(
                        package=pkg, class_name=cls, method=method, tag=cwe_tag,
                    )
                )
            else:
                sink_lines.append(
                    EXTENSION_SINK_ENTRY.format(
                        package=pkg, class_name=cls, method=method, tag=cwe_tag,
                    )
                )
        return EXTENSION_YML_TEMPLATE.format(
            sources="\n".join(source_lines),
            sinks="\n".join(sink_lines),
        )

    @staticmethod
    def write_query_pack(
        output_dir: Path,
        source_qll: str,
        sink_qll: str,
        summary_qll: str,
        extension_yml: str,
    ) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "qlpack.yml").write_text(QLPACK_YML)
        (output_dir / "MySources.qll").write_text(source_qll)
        (output_dir / "MySinks.qll").write_text(sink_qll)
        (output_dir / "MySummaries.qll").write_text(summary_qll)
        (output_dir / "specs.model.yml").write_text(extension_yml)
        return output_dir

"""Tests for the API candidate filtering module."""

from pathlib import Path

from sapilot.pipeline._api_extract_filter import ApiFilter


# Java-specific blacklist (matches what JavaLanguage provides)
_JAVA_BLACKLIST: set[str] = {
    "java.util.String",
    "java.util.LinkedList",
    "java.util.List",
    "java.util.EnumSet",
    "java.io.PrintStream",
}

# Java trivial types (matches what JavaLanguage.trivial_return_types provides)
_JAVA_TRIVIAL_TYPES: set[str] = {
    "void", "int", "long", "short", "byte", "char",
    "float", "double", "boolean",
    "Integer", "Boolean", "Long", "Short", "Byte",
    "Character", "Float", "Double", "Object",
}


class TestApiFilter:
    """Verify each filter rule individually and the chain as a whole."""

    def setup_method(self):
        self.filter = ApiFilter(
            project_path=Path("/tmp/project"),
            blacklist=_JAVA_BLACKLIST,
            trivial_types=_JAVA_TRIVIAL_TYPES,
        )

    # ── Records used across tests ─────────────────────────────────

    @staticmethod
    def _make(package: str = "com.example", cls: str = "Foo", method: str = "bar",
              return_type: str = "String", param_types: str = "HttpServletRequest",
              is_static: str = "false", file: str = "src/main/App.java",
              line: str = "10") -> dict:
        return {
            "package": package,
            "class": cls,
            "method": method,
            "return_type": return_type,
            "parameter_types": param_types,
            "is_static": is_static,
            "file": file,
            "line": line,
        }

    # ── _not_in_test_dir ──────────────────────────────────────────

    def test_rejects_test_dir(self):
        r = self._make(file="src/test/AppTest.java")
        assert not self.filter._not_in_test_dir(r)

    def test_accepts_main_dir(self):
        r = self._make(file="src/main/java/App.java")
        assert self.filter._not_in_test_dir(r)

    def test_accepts_root_src(self):
        r = self._make(file="com/example/App.java")
        assert self.filter._not_in_test_dir(r)

    # ── _not_blacklisted ──────────────────────────────────────────

    def test_blacklisted_java_util_String(self):
        r = self._make(package="java.util", cls="String")
        assert not self.filter._not_blacklisted(r)

    def test_blacklisted_java_io_PrintStream(self):
        r = self._make(package="java.io", cls="PrintStream")
        assert not self.filter._not_blacklisted(r)

    def test_common_library_passes(self):
        r = self._make(package="javax.servlet.http", cls="HttpServletRequest")
        assert self.filter._not_blacklisted(r)

    # ── _has_non_trivial_return ───────────────────────────────────

    def test_void_return_rejected(self):
        r = self._make(return_type="void")
        assert not self.filter._has_non_trivial_return(r)

    def test_primitive_return_rejected(self):
        r = self._make(return_type="int")
        assert not self.filter._has_non_trivial_return(r)

    def test_java_boxed_return_rejected(self):
        r = self._make(return_type="Integer")
        assert not self.filter._has_non_trivial_return(r)

    def test_string_return_accepted(self):
        r = self._make(return_type="String")
        assert self.filter._has_non_trivial_return(r)

    def test_complex_return_accepted(self):
        r = self._make(return_type="List<String>")
        assert self.filter._has_non_trivial_return(r)

    # ── _has_non_trivial_params ───────────────────────────────────

    def test_nonstatic_always_passes(self):
        r = self._make(is_static="false", param_types="int")
        assert self.filter._has_non_trivial_params(r)

    def test_static_with_trivial_params_rejected(self):
        r = self._make(is_static="true", param_types="int;boolean")
        assert not self.filter._has_non_trivial_params(r)

    def test_static_with_trivial_java_boxed_params_rejected(self):
        r = self._make(is_static="true", param_types="Integer;Boolean")
        assert not self.filter._has_non_trivial_params(r)

    def test_static_with_nontrivial_params_accepted(self):
        r = self._make(is_static="true", param_types="String;HttpServletRequest")
        assert self.filter._has_non_trivial_params(r)

    def test_static_empty_params_rejected(self):
        r = self._make(is_static="true", param_types="")
        assert not self.filter._has_non_trivial_params(r)

    # ── OR semantics (params OR return) ───────────────────────────

    def test_void_return_nonstatic_passes(self):
        """Non-static with void return: passes via params check."""
        r = self._make(return_type="void", is_static="false")
        result = self.filter.apply([r])
        assert len(result) == 1

    def test_prune_return_static_trivial_params(self):
        """Static, void return, trivial params → pruned."""
        r = self._make(return_type="void", is_static="true", param_types="int")
        result = self.filter.apply([r])
        assert len(result) == 0

    def test_string_return_static_trivial_params_passes(self):
        """Static, String return, trivial params: passes via return check."""
        r = self._make(return_type="String", is_static="true", param_types="int")
        result = self.filter.apply([r])
        assert len(result) == 1

    # ── Deduplication ─────────────────────────────────────────────

    def test_deduplicate_by_package_class_method_params(self):
        records = [
            self._make(package="a.b", cls="X", method="f", param_types="String"),
            self._make(package="a.b", cls="X", method="f", param_types="String"),
            self._make(package="a.b", cls="X", method="f", param_types="int"),
        ]
        n = len(ApiFilter._deduplicate(records))
        assert n == 2  # first two are identical → one removed

    def test_apply_full_pipeline(self):
        filter_with_bl = ApiFilter(
            project_path=Path("/tmp/project"),
            blacklist=_JAVA_BLACKLIST,
            trivial_types=_JAVA_TRIVIAL_TYPES,
        )
        records = [
            # Should pass all checks
            self._make(package="javax.servlet", cls="HttpServletRequest",
                       method="getParameter", return_type="String",
                       param_types="String", is_static="false"),
            # Blacklisted
            self._make(package="java.util", cls="String", method="format"),
            # Test directory
            self._make(package="com.test", cls="Helper",
                       file="src/test/HelperTest.java"),
            # Static with trivial params and trivial return
            self._make(package="com.example", cls="Util", method="id",
                       return_type="int", is_static="true", param_types="int"),
        ]
        result = filter_with_bl.apply(records)
        assert len(result) == 1
        assert result[0]["method"] == "getParameter"

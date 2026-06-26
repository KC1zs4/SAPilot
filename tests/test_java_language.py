"""Tests for Java language support."""

import tempfile
from pathlib import Path

from sapilot.languages._java import JavaLanguage


class TestJavaLanguage:
    def setup_method(self):
        self.lang = JavaLanguage()

    def test_name(self):
        assert self.lang.name == "java"

    def test_extensions(self):
        assert ".java" in self.lang.source_extensions

    def test_codeql_create_cmd(self):
        cmd = self.lang.get_codeql_create_cmd(Path("/project"), Path("/db"))
        assert cmd[0] == "codeql"
        assert "database" in cmd
        assert "create" in cmd

    def test_extract_api_usages_empty_without_codeql(self):
        with tempfile.TemporaryDirectory() as td:
            project = Path(td)
            # Without runner/db, CodeQL is unavailable.
            apis = self.lang.extract_api_usages(project, None, None)
            assert apis == []

    def test_enrich_call_record(self):
        raw = {
            "package": "javax.servlet.http",
            "class": "HttpServletRequest",
            "method": "getParameter",
            "return_type": "String",
            "parameter_types": "String",
            "param_names": "name",
            "is_static": "false",
            "file": "src/main/Controller.java",
            "line": "42",
            "location_str": "src/main/Controller.java:42:5:42:45",
            "internal_signature": "(String)String",
            "doc": "Gets the value of a request parameter",
        }
        enriched = self.lang._enrich_call_record(raw)
        assert enriched["api_name"] == "javax.servlet.http.HttpServletRequest.getParameter"
        assert enriched["signature"] == "String getParameter(String)"
        assert enriched["location"]["file"] == "src/main/Controller.java"
        assert enriched["location"]["line"] == 42
        assert enriched["is_static"] == "false"
        # New fields
        assert enriched["param_names"] == ["name"]
        assert enriched["location_str"] == "src/main/Controller.java:42:5:42:45"
        assert enriched["internal_signature"] == "(String)String"
        assert enriched["doc"] == "Gets the value of a request parameter"

    def test_enrich_spring_web_entry_param_record(self):
        raw = {
            "kind": "web_entry_param",
            "framework": "spring-mvc",
            "package": "com.example",
            "class": "UserController",
            "method": "pageList",
            "return_type": "Map<String,Object>",
            "parameter_types": "int;int;String;int",
            "param_names": "start;length;username;role",
            "is_static": "false",
            "param_index": "2",
            "param_name": "username",
            "param_type": "String",
            "file": "src/main/java/com/example/UserController.java",
            "line": "53",
            "location_str": "src/main/java/com/example/UserController.java:53",
            "internal_signature": "pageList(int,int,String,int)",
            "doc": "",
        }

        enriched = self.lang._enrich_web_record(raw)

        assert enriched["api_name"] == (
            "com.example.UserController.pageList.param[2]:username"
        )
        assert enriched["kind"] == "web_entry_param"
        assert enriched["framework"] == "spring-mvc"
        assert enriched["location"]["line"] == 53
        assert enriched["param_names"] == ["start", "length", "username", "role"]

    def test_enrich_spring_web_response_return_record(self):
        raw = {
            "kind": "web_response_return",
            "framework": "spring-mvc",
            "package": "com.example",
            "class": "UserController",
            "method": "pageList",
            "return_type": "Map<String,Object>",
            "parameter_types": "int;int;String;int",
            "param_names": "start;length;username;role",
            "is_static": "false",
            "param_index": "",
            "param_name": "",
            "param_type": "",
            "file": "src/main/java/com/example/UserController.java",
            "line": "64",
            "location_str": "src/main/java/com/example/UserController.java:64",
            "internal_signature": "pageList(int,int,String,int)",
            "doc": "",
        }

        enriched = self.lang._enrich_web_record(raw)

        assert enriched["api_name"] == "com.example.UserController.pageList.return"
        assert "Spring MVC @ResponseBody return value" in enriched["signature"]
        assert enriched["location"]["line"] == 64

    def test_discover_project_packages(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "src/main/java/com/foo").mkdir(parents=True)
            (td / "src/main/java/com/foo/A.java").write_text("package com.foo;\n")
            (td / "src/main/java/com/bar").mkdir(parents=True)
            (td / "src/main/java/com/bar/B.java").write_text("package com.bar;\n")
            packages = self.lang._discover_project_packages(td)
            assert "com.foo" in packages
            assert "com.bar" in packages

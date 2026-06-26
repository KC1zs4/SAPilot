"""Tests for StateStore."""

import tempfile
from pathlib import Path

from sapilot._state import (
    ApiClassificationCache,
    ApiRecord,
    ChainRecord,
    VerificationRecord,
    StateStore,
)


class TestApiRecord:
    def test_create_and_serialize(self):
        r = ApiRecord(
            api_name="Foo.bar",
            signature="void bar(String s)",
            location={"file": "Foo.java", "line": 42},
        )
        d = r.to_dict()
        assert d["api_name"] == "Foo.bar"
        assert d["status"] == "extracted"
        # Extended fields should be absent when None
        assert "package" not in d

        loaded = ApiRecord.from_dict(d)
        assert loaded.api_name == "Foo.bar"
        assert loaded.id == r.id
        assert loaded.package is None

    def test_extended_fields_roundtrip(self):
        r = ApiRecord(
            api_name="com.example.Foo.bar",
            signature="String bar(HttpServletRequest req)",
            location={"file": "Foo.java", "line": 42},
            package="com.example",
            class_name="Foo",
            method_name="bar",
            return_type="String",
            parameter_types=["HttpServletRequest"],
            is_static=False,
            modifiers=["public"],
            kind="call_site",
            annotations=["@RequestMapping"],
            framework="spring-mvc",
            param_index=2,
            param_name="username",
            param_type="String",
        )
        d = r.to_dict()
        assert d["package"] == "com.example"
        assert d["kind"] == "call_site"
        assert d["is_static"] is False
        assert d["framework"] == "spring-mvc"
        assert d["param_index"] == 2

        loaded = ApiRecord.from_dict(d)
        assert loaded.package == "com.example"
        assert loaded.class_name == "Foo"
        assert loaded.method_name == "bar"
        assert loaded.return_type == "String"
        assert loaded.parameter_types == ["HttpServletRequest"]
        assert loaded.is_static is False
        assert loaded.modifiers == ["public"]
        assert loaded.kind == "call_site"
        assert loaded.annotations == ["@RequestMapping"]
        assert loaded.framework == "spring-mvc"
        assert loaded.param_index == 2
        assert loaded.param_name == "username"
        assert loaded.param_type == "String"
        assert loaded.id == r.id

    def test_extended_fields_backward_compat(self):
        old_json = '''{
            "id": "abc123",
            "api_name": "Foo.bar",
            "signature": "void bar()",
            "location": {"file": "F.java", "line": 1},
            "status": "extracted",
            "extracted_at": "2026-01-01T00:00:00+00:00"
        }'''
        loaded = ApiRecord.from_dict(__import__("json").loads(old_json))
        assert loaded.api_name == "Foo.bar"
        assert loaded.package is None
        assert loaded.class_name is None

    def test_classification_cwe_id_roundtrip(self):
        r = ApiRecord(
            api_name="java.lang.Runtime.exec",
            signature="Process exec(String)",
            location={"file": "CommandExecutor.java", "line": 38},
            status="classified",
            classification="sink",
            classification_confidence=0.95,
            classification_reasoning="command execution sink",
            classification_cwe_id="078",
        )
        d = r.to_dict()
        assert d["classification_cwe_id"] == "078"

        loaded = ApiRecord.from_dict(d)
        assert loaded.classification == "sink"
        assert loaded.classification_cwe_id == "078"


class TestChainRecord:
    def test_create_and_serialize(self):
        r = ChainRecord(
            source={"api_name": "Source.get"},
            sink={"api_name": "Sink.exec"},
            path=[{"file": "A.java", "line": 1}],
            cwe_id="078",
        )
        d = r.to_dict()
        assert d["cwe_id"] == "078"
        assert d["status"] == "modeled"

        loaded = ChainRecord.from_dict(d)
        assert loaded.cwe_id == "078"
        assert loaded.id == r.id


class TestVerificationRecord:
    def test_create_and_serialize(self):
        r = VerificationRecord(
            chain_id="abc123",
            attempt=1,
            success=True,
            output="OK",
        )
        d = r.to_dict()
        assert d["success"] is True

        loaded = VerificationRecord.from_dict(d)
        assert loaded.success is True
        assert loaded.chain_id == "abc123"


class TestStateStore:
    def test_roundtrip_apis(self):
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            records = [
                ApiRecord("Foo.bar", "void bar()", {"file": "f.java", "line": 1}),
                ApiRecord("Baz.qux", "int qux()", {"file": "f.java", "line": 5}),
            ]
            store.save_apis(records)
            loaded = store.load_apis()
            assert len(loaded) == 2
            assert loaded[0].api_name == "Foo.bar"

    def test_roundtrip_chains(self):
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            chains = [
                ChainRecord(
                    source={"api_name": "S"},
                    sink={"api_name": "K"},
                    path=[],
                    cwe_id="078",
                )
            ]
            store.save_chains(chains)
            loaded = store.load_chains()
            assert len(loaded) == 1
            assert loaded[0].cwe_id == "078"

    def test_empty_loads(self):
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td))
            assert store.load_apis() == []
            assert store.load_chains() == []
            assert store.load_verifications() == []


class TestApiClassificationCache:
    def test_cache_is_scoped_by_cwe(self):
        with tempfile.TemporaryDirectory() as td:
            cache = ApiClassificationCache(Path(td))
            api = ApiRecord(
                api_name="java.io.File.length",
                signature="long length()",
                location={"file": "FileContentReader.java", "line": 26},
                package="java.io",
                class_name="File",
                method_name="length",
            )

            api.classification = "sink"
            api.classification_confidence = 0.95
            api.classification_reasoning = "filesystem path use"
            api.sink_args = ["file"]
            cache.update([api], "022")

            api.classification = "irrelevant"
            api.classification_confidence = 0.9
            api.classification_reasoning = "not command execution"
            api.sink_args = []
            cache.update([api], "078")

            assert cache.lookup(api, "022")["classification"] == "sink"
            assert cache.lookup(api, "022")["sink_args"] == ["file"]
            assert cache.lookup(api, "078")["classification"] == "irrelevant"

    def test_legacy_unscoped_entries_are_not_reused(self):
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td)
            api = ApiRecord(
                api_name="java.lang.Runtime.exec",
                signature="Process exec(String command)",
                location={"file": "CommandExecutor.java", "line": 38},
                package="java.lang",
                class_name="Runtime",
                method_name="exec",
                parameter_types=["String"],
            )
            legacy_key = "java.lang:Runtime:exec:String"
            (cache_dir / "api_classifications.json").write_text(
                __import__("json").dumps({
                    legacy_key: {
                        "classification": "irrelevant",
                        "confidence": 0.9,
                        "reasoning": "old CWE-022 cache entry",
                    }
                })
            )

            cache = ApiClassificationCache(cache_dir)
            assert cache.lookup(api, "078") is None


class TestApiRecordSinkArgs:
    """ApiRecord sink_args field serialization."""

    def test_sink_args_defaults_to_none(self):
        """ApiRecord without sink_args has sink_args=None."""
        r = ApiRecord("a.b.c", "sig()", {"file": "x", "line": 1})
        assert r.sink_args is None

    def test_sink_args_roundtrip(self):
        """sink_args survives to_dict → from_dict."""
        r = ApiRecord(
            "a.b.c", "sig()", {"file": "x", "line": 1},
            sink_args=["param1", "param2"],
        )
        d = r.to_dict()
        r2 = ApiRecord.from_dict(d)
        assert r2.sink_args == ["param1", "param2"]

    def test_sink_args_not_in_dict_when_none(self):
        """sink_args is omitted from dict when None (backward compat)."""
        r = ApiRecord("a.b.c", "sig()", {"file": "x", "line": 1})
        d = r.to_dict()
        assert "sink_args" not in d

    def test_sink_args_empty_list_roundtrip(self):
        """Empty list is a valid sink_args value."""
        r = ApiRecord(
            "a.b.c", "sig()", {"file": "x", "line": 1}, sink_args=[],
        )
        d = r.to_dict()
        r2 = ApiRecord.from_dict(d)
        assert r2.sink_args == []

    def test_sink_args_backward_compat(self):
        """Old records without sink_args field load correctly."""
        d = {
            "id": "abc123",
            "api_name": "test.foo",
            "signature": "void foo()",
            "location": {"file": "f.java", "line": 1},
            "status": "extracted",
        }
        r = ApiRecord.from_dict(d)
        assert r.sink_args is None


class TestChainRecordNewFields:
    """ChainRecord is_vulnerable + poc_plan serialization."""

    def test_is_vulnerable_true(self):
        from sapilot._state import ChainRecord
        c = ChainRecord(source={"api_name": "A"}, sink={"api_name": "B"},
                        path=[], cwe_id="078", is_vulnerable=True, harm_score=7.5)
        d = c.to_dict()
        assert d["is_vulnerable"] is True
        c2 = ChainRecord.from_dict(d)
        assert c2.is_vulnerable is True
        assert c2.harm_score == 7.5

    def test_is_vulnerable_false(self):
        from sapilot._state import ChainRecord
        c = ChainRecord(source={}, sink={}, path=[], cwe_id="078",
                        is_vulnerable=False, harm_score=0.0)
        d = c.to_dict()
        assert d["is_vulnerable"] is False
        c2 = ChainRecord.from_dict(d)
        assert c2.is_vulnerable is False

    def test_is_vulnerable_none_absent(self):
        from sapilot._state import ChainRecord
        d = ChainRecord(source={}, sink={}, path=[], cwe_id="078").to_dict()
        assert "is_vulnerable" not in d

    def test_poc_plan_dict(self):
        from sapilot._state import ChainRecord
        plan = {"payload": {"method": "GET", "endpoint": "/test"},
                "success_criteria": {"indicators": ["root:"]}}
        c = ChainRecord(source={}, sink={}, path=[], cwe_id="078", poc_plan=plan)
        d = c.to_dict()
        assert d["poc_plan"]["payload"]["method"] == "GET"
        c2 = ChainRecord.from_dict(d)
        assert c2.poc_plan["payload"]["endpoint"] == "/test"

    def test_poc_plan_none_absent(self):
        from sapilot._state import ChainRecord
        d = ChainRecord(source={}, sink={}, path=[], cwe_id="078").to_dict()
        assert "poc_plan" not in d

    def test_target_cwe_fields_roundtrip(self):
        from sapilot._state import ChainRecord
        c = ChainRecord(
            source={}, sink={}, path=[], cwe_id="022",
            is_vulnerable=False,
            matches_target_cwe=False,
            observed_weakness="CWE-079",
        )
        d = c.to_dict()
        assert d["matches_target_cwe"] is False
        assert d["observed_weakness"] == "CWE-079"
        c2 = ChainRecord.from_dict(d)
        assert c2.matches_target_cwe is False
        assert c2.observed_weakness == "CWE-079"

    def test_backward_compat_no_new_fields(self):
        from sapilot._state import ChainRecord
        old = {"source": {}, "sink": {}, "path": [], "cwe_id": "078"}
        c = ChainRecord.from_dict(old)
        assert c.is_vulnerable is None
        assert c.poc_plan is None
        assert c.matches_target_cwe is None
        assert c.observed_weakness is None

    def test_exploitation_prerequisites_roundtrip(self):
        """exploitation_prerequisites dict serializes correctly."""
        from sapilot._state import ChainRecord
        prereq = {
            "description": "No authentication required. Endpoint is publicly accessible.",
            "network_position": "Remote"
        }
        c = ChainRecord(source={}, sink={}, path=[], cwe_id="078",
                        exploitation_prerequisites=prereq)
        d = c.to_dict()
        assert d["exploitation_prerequisites"] == prereq
        c2 = ChainRecord.from_dict(d)
        assert c2.exploitation_prerequisites == prereq

    def test_exploitation_prerequisites_none_absent(self):
        """exploitation_prerequisites=None does not appear in dict."""
        from sapilot._state import ChainRecord
        d = ChainRecord(source={}, sink={}, path=[], cwe_id="078").to_dict()
        assert "exploitation_prerequisites" not in d

    def test_poc_steps_roundtrip(self):
        """poc_steps list of dicts serializes correctly."""
        from sapilot._state import ChainRecord
        steps = [
            {"step": 1, "action": "Send request",
             "detail": "POST /exploit with payload",
             "expected_outcome": "HTTP 200"},
        ]
        c = ChainRecord(source={}, sink={}, path=[], cwe_id="078", poc_steps=steps)
        d = c.to_dict()
        assert d["poc_steps"] == steps
        c2 = ChainRecord.from_dict(d)
        assert c2.poc_steps == steps

    def test_poc_steps_empty_absent(self):
        """Empty poc_steps list does not appear in dict."""
        from sapilot._state import ChainRecord
        d = ChainRecord(source={}, sink={}, path=[], cwe_id="078").to_dict()
        assert "poc_steps" not in d

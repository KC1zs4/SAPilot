"""Tests for CWE registry."""

from sapilot.cwe._guard import normalize_cwe_id
from sapilot.cwe._registry import CweRegistry
from sapilot.cwe._descriptor import CweDescriptor


class TestCweRegistry:
    def setup_method(self):
        self.registry = CweRegistry()

    def test_known_cwes(self):
        for cwe_id in ["022", "078", "079"]:
            desc = self.registry.get(cwe_id)
            assert desc.cwe_id == cwe_id
            assert desc.name

    def test_get_with_prefix(self):
        desc = self.registry.get("CWE-078")
        assert desc.cwe_id == "078"

    def test_normalize_cwe_id_ignores_leading_zeroes_for_comparison(self):
        assert normalize_cwe_id("CWE-079") == normalize_cwe_id("CWE-79")
        assert normalize_cwe_id("079") == normalize_cwe_id("79")

    def test_unknown_cwe_raises(self):
        try:
            self.registry.get("999")
            assert False, "Should have raised"
        except KeyError:
            pass

    def test_list_ids(self):
        ids = self.registry.list_ids()
        assert "022" in ids
        assert len(ids) >= 3

    def test_register_custom(self):
        custom = CweDescriptor(
            cwe_id="999",
            name="Test CWE",
            description="For testing",
        )
        self.registry.register(custom)
        assert self.registry.get("999").name == "Test CWE"

    def test_list_all(self):
        all_desc = self.registry.list_all()
        assert len(all_desc) >= 3

    def test_to_dict(self):
        desc = self.registry.get("078")
        d = desc.to_dict()
        assert d["cwe_id"] == "078"
        assert "sources" in d
        assert "sinks" in d

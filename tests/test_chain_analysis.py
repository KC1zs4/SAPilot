"""Tests for Stage 4 chain analysis — function-level path deduplication.

The dedup collapses consecutive duplicate function names, so that:
  [doGet, doGet, doGet, exec, exec] => [doGet, exec]
"""

import hashlib
import json

from sapilot._state import ChainRecord
from sapilot.pipeline._chain_analysis import _resolve_func_start_line


def _func_path_signature(chain: ChainRecord, functions: list[dict]) -> str:
    """Compute collapsed function-level path signature."""
    path = chain.path or [chain.source, chain.sink]
    steps = []
    prev = None
    for n in path:
        k = _resolve_func_start_line(n, functions)
        if k != prev:
            steps.append(k)
        prev = k
    return hashlib.sha256(json.dumps(steps, sort_keys=True).encode()).hexdigest()


_FUNCTIONS = [
    {"file": "A.java", "name": "doGet",      "start_line": "5",  "end_line": "40"},
    {"file": "B.java", "name": "exec",        "start_line": "10", "end_line": "50"},
    {"file": "C.java", "name": "safeRender",  "start_line": "5",  "end_line": "30"},
    {"file": "C.java", "name": "transform",   "start_line": "31", "end_line": "60"},
    {"file": "D.java", "name": "validate",    "start_line": "5",  "end_line": "30"},
]


class TestChainFuncPathDedup:
    """Dedup collapses consecutive duplicate functions."""

    def test_identical_paths_same_signature(self):
        """Two chains with same functions in path should have same signature."""
        chain_a = ChainRecord(
            source={"api_name": "getParameter", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[
                {"file": "A.java", "line": 10, "message": "getParameter"},
                {"file": "A.java", "line": 15, "message": "concat"},
                {"file": "B.java", "line": 30, "message": "exec"},
            ],
            cwe_id="078",
        )
        chain_b = ChainRecord(
            source={"api_name": "getParameter", "file": "A.java", "line": 12},
            sink={"api_name": "exec", "file": "B.java", "line": 35},
            path=[
                {"file": "A.java", "line": 12, "message": "getParameter"},
                {"file": "A.java", "line": 18, "message": "concat"},
                {"file": "B.java", "line": 35, "message": "exec"},
            ],
            cwe_id="078",
        )
        assert _func_path_signature(chain_a, _FUNCTIONS) == _func_path_signature(chain_b, _FUNCTIONS)

    def test_different_functions_different_signature(self):
        """Same source/sink functions but different intermediate functions."""
        chain_a = ChainRecord(
            source={"api_name": "getParameter", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[{"file": "A.java", "line": 10}, {"file": "B.java", "line": 30}],
            cwe_id="078",
        )
        chain_b = ChainRecord(
            source={"api_name": "getParameter", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[
                {"file": "A.java", "line": 10},
                {"file": "C.java", "line": 35},
                {"file": "B.java", "line": 30},
            ],
            cwe_id="078",
        )
        assert _func_path_signature(chain_a, _FUNCTIONS) != _func_path_signature(chain_b, _FUNCTIONS)

    def test_empty_path_fallback_to_source_sink(self):
        """Empty path uses source and sink as signature (function-level)."""
        chain_a = ChainRecord(
            source={"api_name": "getParameter", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[], cwe_id="078",
        )
        chain_b = ChainRecord(
            source={"api_name": "getParameter", "file": "A.java", "line": 15},
            sink={"api_name": "exec", "file": "B.java", "line": 35},
            path=[], cwe_id="078",
        )
        assert _func_path_signature(chain_a, _FUNCTIONS) == _func_path_signature(chain_b, _FUNCTIONS)

    def test_different_source_sink_kept_separate(self):
        """Chains with different source or sink functions differ."""
        chain_a = ChainRecord(
            source={"api_name": "getParameter", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[], cwe_id="078",
        )
        chain_b = ChainRecord(
            source={"api_name": "safeGet", "file": "C.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[], cwe_id="078",
        )
        assert _func_path_signature(chain_a, _FUNCTIONS) != _func_path_signature(chain_b, _FUNCTIONS)

    def test_consecutive_duplicates_collapsed(self):
        """Different numbers of consecutive same-function steps collapse to same key."""
        chain_a = ChainRecord(
            source={"api_name": "getParam", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[
                {"file": "A.java", "line": 10},
                {"file": "A.java", "line": 15},
                {"file": "A.java", "line": 20},
                {"file": "D.java", "line": 10},
                {"file": "D.java", "line": 15},
                {"file": "B.java", "line": 30},
            ],
            cwe_id="078",
        )
        chain_b = ChainRecord(
            source={"api_name": "getParam", "file": "A.java", "line": 12},
            sink={"api_name": "exec", "file": "B.java", "line": 42},
            path=[
                {"file": "A.java", "line": 12},
                {"file": "D.java", "line": 10},
                {"file": "B.java", "line": 42},
            ],
            cwe_id="078",
        )
        assert _func_path_signature(chain_a, _FUNCTIONS) == _func_path_signature(chain_b, _FUNCTIONS)

    def test_different_intermediate_order_not_collapsed(self):
        """Different collapsed function sequences remain distinct."""
        chain_a = ChainRecord(
            source={"api_name": "getParam", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[
                {"file": "A.java", "line": 10},
                {"file": "D.java", "line": 10},
                {"file": "A.java", "line": 20},
                {"file": "B.java", "line": 30},
            ],
            cwe_id="078",
        )
        chain_b = ChainRecord(
            source={"api_name": "getParam", "file": "A.java", "line": 10},
            sink={"api_name": "exec", "file": "B.java", "line": 30},
            path=[
                {"file": "A.java", "line": 10},
                {"file": "A.java", "line": 20},
                {"file": "D.java", "line": 10},
                {"file": "B.java", "line": 30},
            ],
            cwe_id="078",
        )
        assert _func_path_signature(chain_a, _FUNCTIONS) != _func_path_signature(chain_b, _FUNCTIONS)


class TestContiguousSubseq:
    """Test _is_contiguous_subseq helper."""

    def test_exact_match(self):
        """Same-size lists return False (not strictly shorter)."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert not _is_contiguous_subseq(["a", "b"], ["a", "b"])

    def test_empty_shorter(self):
        """Empty shorter returns False."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert not _is_contiguous_subseq([], ["a", "b"])

    def test_contiguous_subseq_at_start(self):
        """Shorter appears at the start."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert _is_contiguous_subseq(["a", "b"], ["a", "b", "c", "d"])

    def test_contiguous_subseq_in_middle(self):
        """Shorter appears in the middle."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert _is_contiguous_subseq(["b", "c"], ["a", "b", "c", "d"])

    def test_contiguous_subseq_at_end(self):
        """Shorter appears at the end."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert _is_contiguous_subseq(["c", "d"], ["a", "b", "c", "d"])

    def test_non_contiguous_is_false(self):
        """Same elements but not contiguous returns False."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert not _is_contiguous_subseq(["a", "c"], ["a", "b", "c", "d"])

    def test_reversed_order_is_false(self):
        """Reversed order returns False."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert not _is_contiguous_subseq(["d", "c"], ["a", "b", "c", "d"])

    def test_no_match(self):
        """Completely different returns False."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert not _is_contiguous_subseq(["x", "y"], ["a", "b", "c", "d"])

    def test_single_element_contiguous(self):
        """Single element anywhere in longer is contiguous."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        assert _is_contiguous_subseq(["c"], ["a", "b", "c", "d"])

    def test_repeated_function_contiguous(self):
        """Collapsed functions (no consecutive duplicates) work normally."""
        from sapilot.pipeline._chain_analysis import _is_contiguous_subseq
        # After collapse: [doGet, validate, exec]
        longer = ["A.java:5", "D.java:5", "B.java:10"]
        assert _is_contiguous_subseq(["D.java:5", "B.java:10"], longer)
        assert not _is_contiguous_subseq(["B.java:10", "D.java:5"], longer)


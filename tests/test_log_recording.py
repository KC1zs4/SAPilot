"""Tests for LLM log recording — hooks, error handler, session logging.

Tests the metadata fields (duration_ms, model, retry_count, error) that are
written to ``logs/llm/`` files, ensuring they survive both success and failure
paths.  No real API calls — all tests are pure unit tests.
"""

import json
import asyncio
import tempfile
from pathlib import Path

from sapilot.llm._provider import (
    _max_turns_handler,
    _RecordingRunHooks,
)
from agents.run_error_handlers import RunErrorHandlerResult

from sapilot.llm._interaction import log_agent_session


class TestMaxTurnsHandler:
    """_max_turns_handler returns the expected RunErrorHandlerResult."""

    def test_returns_result(self):
        result = _max_turns_handler(None)
        assert isinstance(result, RunErrorHandlerResult)
        import json
        parsed = json.loads(result.final_output)
        assert parsed["vulnerability_confirmed"] is False
        assert parsed["chain_status"] == "failed"
        assert parsed["reasoning"] == "max_turns_exceeded"
        assert result.include_in_history is False


class TestRecordingRunHooks:
    """_RecordingRunHooks correctly captures tool calls and supports sharing."""

    def test_init_default(self):
        hooks = _RecordingRunHooks()
        assert hooks.recorded_turns == []

    def test_init_with_shared_list(self):
        shared = [{"type": "existing"}]
        hooks = _RecordingRunHooks(shared_list=shared)
        assert hooks.recorded_turns is shared

    def test_copy_with_shares_list(self):
        shared = [{"type": "existing"}]
        hooks = _RecordingRunHooks(shared_list=shared)
        copy = hooks.copy_with()
        assert copy.recorded_turns is shared

    def test_on_tool_start_records_tool_call(self):
        hooks = _RecordingRunHooks()

        class MockToolCall:
            name = "test_tool"
            input = '{"arg1":"val1"}'
            call_id = "call_001"

        asyncio.run(hooks.on_tool_start(None, None, MockToolCall()))
        assert len(hooks.recorded_turns) == 1
        entry = hooks.recorded_turns[0]
        assert entry["type"] == "tool_call_item"
        assert entry["tool_name"] == "test_tool"
        assert entry["arguments"] == '{"arg1":"val1"}'
        assert entry["call_id"] == "call_001"

    def test_on_tool_end_records_output(self):
        hooks = _RecordingRunHooks()

        class MockToolCall:
            name = "my_tool"
            call_id = "call_002"

        asyncio.run(hooks.on_tool_end(None, None, MockToolCall(), "output_text"))
        assert len(hooks.recorded_turns) == 1
        entry = hooks.recorded_turns[0]
        assert entry["type"] == "tool_call_output_item"
        assert entry["tool_name"] == "my_tool"
        assert entry["output"] == "output_text"

    def test_on_tool_end_truncates_long_output(self):
        hooks = _RecordingRunHooks()

        class MockToolCall:
            name = "big_tool"
            call_id = "call_003"

        long_output = "x" * 500000
        asyncio.run(hooks.on_tool_end(None, None, MockToolCall(), long_output))
        entry = hooks.recorded_turns[0]
        assert len(entry["output"]) <= 200000


class TestLogAgentSession:
    """log_agent_session writes all metadata fields correctly."""

    def test_all_fields_written(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = log_agent_session(
                tmpdir,
                agent_name="TestAgent",
                stage="Stage X",
                session_id="sid001",
                input_prompt="an input",
                instructions="some instructions",
                turns=[{"type": "tool_call_item", "tool_name": "t"}],
                final_output="out",
                usage={"total_tokens": 10},
                error=None,
                duration_ms=1234,
                model="test-model-v1",
                retry_count=2,
            )
            assert path is not None
            with open(path) as f:
                data = json.load(f)
            assert data["agent"] == "TestAgent"
            assert data["duration_ms"] == 1234
            assert data["model"] == "test-model-v1"
            assert data["retry_count"] == 2
            assert "error" not in data
            assert data["input"] == "an input"
            assert data["instructions"] == "some instructions"

    def test_error_field_written(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = log_agent_session(
                tmpdir,
                agent_name="ErrorAgent",
                error="Something went wrong",
                duration_ms=500,
                retry_count=1,
            )
            with open(path) as f:
                data = json.load(f)
            assert data["error"] == "Something went wrong"
            assert data["duration_ms"] == 500
            assert data["retry_count"] == 1
            assert "model" not in data  # no model passed

    def test_truncation_handles_large_input(self):
        """Very long strings are truncated."""
        with tempfile.TemporaryDirectory() as tmpdir:
            large = "x" * 300000
            path = log_agent_session(
                tmpdir,
                agent_name="TruncAgent",
                input_prompt=large,
                error="trunc test",
            )
            with open(path) as f:
                data = json.load(f)
            # Should be truncated to ~250000
            assert len(data["input"]) <= 251000

"""Tests for DeepSeek thinking mode configuration and injection."""

from sapilot.llm._provider import _patch_thinking


class TestThinkingPatch:
    """Verify the _patch_thinking utility function."""

    def test_function_exists(self):
        assert callable(_patch_thinking)

    def test_patch_returns_client(self):
        """Should return the same client passed in."""
        class FakeCompletions:
            async def original_create(self, *args, **kwargs):
                return {}
            create = original_create

        class FakeChat:
            completions = FakeCompletions()

        class FakeClient:
            chat = FakeChat()

        client = FakeClient()
        result = _patch_thinking(client, "high")
        assert result is client

    def test_patch_adds_wrapped_attribute(self):
        """@wraps should add __wrapped__ pointing to the original."""
        class FakeCompletions:
            async def original_create(self, *args, **kwargs):
                return {}
            create = original_create

        class FakeChat:
            completions = FakeCompletions()

        class FakeClient:
            chat = FakeChat()

        client = FakeClient()
        _patch_thinking(client, "high")
        wrapped = getattr(client.chat.completions.create, "__wrapped__", None)
        assert wrapped is not None, "__wrapped__ should exist"
        assert wrapped.__name__ == "original_create"

    def test_closure_captures_strength(self):
        """The wrapper closure should capture the thinking strength string."""
        class FakeCompletions:
            async def dummy(self, *args, **kwargs):
                return {}
            create = dummy

        class FakeChat:
            completions = FakeCompletions()

        class FakeClient:
            chat = FakeChat()

        client = FakeClient()
        _patch_thinking(client, "ultra")
        create = client.chat.completions.create
        closure = create.__closure__
        assert closure is not None, "patched function should have closure"
        cell_values = [c.cell_contents for c in closure]
        string_vals = [v for v in cell_values if isinstance(v, str)]
        assert "ultra" in string_vals, f"Expected 'ultra' in closure, got {string_vals}"
        assert len(string_vals) > 0, "Should capture at least the strength string"

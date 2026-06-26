"""Agents SDK initialization and Agent execution utilities.

Handles OpenAI Agents SDK configuration for DeepSeek compatibility
and provides the ``run_agent()`` helper that executes an ``Agent``
instance via ``Runner.run()``.

Usage::

    from sapilot.llm._provider import ensure_sdk, run_agent
    from agents import Agent, ModelSettings

    ensure_sdk(api_key="sk-...", base_url="https://api.deepseek.com")

    agent = Agent(
        name="MyAgent",
        instructions="You are a helpful assistant.",
        model="deepseek-v4-flash",
        output_type=MyPydanticModel,
        model_settings=ModelSettings(temperature=0.0),
    )
    content, usage = run_agent(agent, "User input", max_turns=10)
"""

from __future__ import annotations

import json
import asyncio
import logging
import time
from typing import Any, Callable

try:
    import httpx
except ImportError:
    httpx = None

from agents import (
    Agent,
    Runner,
    set_default_openai_api,
    set_default_openai_client,
    set_tracing_disabled,
)
from openai import AsyncOpenAI

from agents import RunHooks

from agents.run_error_handlers import RunErrorHandlerResult

try:
    from sapilot.llm._interaction import log_agent_session
except ImportError:
    def log_agent_session(*args, **kwargs):
        pass


_sdk_initialized = False
_log = logging.getLogger("sapilot.llm.provider")
if not _log.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", datefmt="%H:%M:%S"))
    _log.addHandler(_handler)
    _log.propagate = False

# ── Network error classification ─────────────────────────────────

# Exceptions that indicate transient transport failures (DNS, TCP, TLS, timeout).
# When caught, the agent retries at the network level without consuming an
# "API attempt" slot.
_NETWORK_ERRORS: tuple[type[Exception], ...] = (
    ConnectionError,
    TimeoutError,
    OSError,
)
if httpx is not None:
    _NETWORK_ERRORS = _NETWORK_ERRORS + (
        httpx.ConnectError,
        httpx.ConnectTimeout,
        httpx.ReadTimeout,
        httpx.RemoteProtocolError,
        httpx.WriteTimeout,
        httpx.PoolTimeout,
    )

DEFAULT_NETWORK_RETRIES = 3


# ── SDK initialization ────────────────────────────────────────────


def ensure_sdk(
    api_key: str,
    base_url: str = "https://api.deepseek.com",
    thinking_enabled: bool = True,
    thinking_strength: str = "max",
) -> None:
    """Configure the Agents SDK global client for DeepSeek / OpenAI-compatible API.

    Must be called **once** before any ``Agent`` is run.  Idempotent —
    subsequent calls are no-ops.

    When *thinking_enabled* is True, the client is patched to inject
    ``thinking_mode`` and ``thinking_strength`` parameters into every
    chat completion request, enabling DeepSeek's extended reasoning mode.
    See https://api-docs.deepseek.com/guides/thinking_mode
    """
    global _sdk_initialized
    if _sdk_initialized:
        return

    set_tracing_disabled(True)
    client = AsyncOpenAI(api_key=api_key, base_url=base_url)

    if thinking_enabled:
        client = _patch_thinking(client, thinking_strength)

    set_default_openai_client(client)
    set_default_openai_api("chat_completions")
    _sdk_initialized = True

    _log.info("Agents SDK initialized (base_url=%s, thinking=%s, strength=%s)",
              base_url, thinking_enabled, thinking_strength)


def _patch_thinking(client, strength: str = "max"):
    """Inject DeepSeek thinking mode params into chat completion requests.

    Uses the OpenAI client's ``extra_body`` parameter, which DeepSeek
    respects when present.

    Returns the patched client.
    """
    # Access the cached chat.completions.create to wrap it
    original_create = client.chat.completions.create

    from functools import wraps

    @wraps(original_create)
    async def patched_create(*args, **kwargs):
        extra = dict(kwargs.get("extra_body") or {})
        extra["thinking_mode"] = True
        extra["thinking_strength"] = strength
        kwargs["extra_body"] = extra
        return await original_create(*args, **kwargs)

    client.chat.completions.create = patched_create
    return client


# ── Recording RunHooks ──────────────────────────────────────────


class _RecordingRunHooks(RunHooks):
    """Captures tool calls and outputs during agent execution.

    The captured data survives even when ``Runner.run()`` raises an
    exception (e.g. ``MaxTurnsExceeded``), so we can write partial
    turn information to the log that would otherwise be lost.
    """

    def __init__(self, shared_list=None):
        self.recorded_turns = shared_list if shared_list is not None else []

    def copy_with(self):
        return _RecordingRunHooks(shared_list=self.recorded_turns)

    async def on_tool_start(self, context, agent, tool_call):
        self.recorded_turns.append({
            "type": "tool_call_item",
            "tool_name": str(getattr(tool_call, "name", tool_call)),
            "arguments": str(getattr(tool_call, "input", "")),
            "call_id": str(getattr(tool_call, "call_id", "")),
        })

    async def on_tool_end(self, context, agent, tool_call, result):
        self.recorded_turns.append({
            "type": "tool_call_output_item",
            "tool_name": str(getattr(tool_call, "name", tool_call)),
            "call_id": str(getattr(tool_call, "call_id", "")),
            "output": str(result)[:200000],
        })
def _max_turns_handler(input) -> RunErrorHandlerResult:
    """SDK error handler for MaxTurnsExceeded.

    Returns a JSON string that downstream callers (run_setup, run_verify,
    decide_verification_mode) can parse as their expected structured output
    type (VerifyResult / SetupPlanOutput / ModeDecision).

    Fields are chosen for compatibility with all three output types;
    Pydantic ignores extra fields by default.
    """
    return RunErrorHandlerResult(
        final_output=json.dumps({
            "vulnerability_confirmed": False,
            "chain_status": "failed",
            "evidence": "Agent exceeded maximum turn limit",
            "reasoning": "max_turns_exceeded",
        }),
        include_in_history=False,
    )


# ── Agent execution ───────────────────────────────────────────────


def run_agent(
    agent: Agent[Any],
    input: str | list,
    max_turns: int = 10,
    network_retries: int = DEFAULT_NETWORK_RETRIES,
    network_retry_wait: int = 10,
    on_interaction: Callable | None = None,
    log_dir: str | None = None,
    log_stage: str = "",
    context_id: str | None = None,
) -> tuple[str, dict[str, int]]:
    """Execute an ``Agent`` via ``Runner.run()`` and return ``(content, usage)``.

    Network errors are retried transparently (up to *network_retries* times
    per attempt) without consuming the main *retries* budget.  Non-network
    errors (parsing, validation, API errors) are raised immediately.

    Parameters
    ----------
    agent:
        An ``agents.Agent`` with ``name``, ``instructions``, ``model``,
        ``output_type``, and optionally ``tools`` set.
    input:
        User input string or pre-built message list.
    max_turns:
        Maximum tool-calling turns (passed to ``Runner.run``).
    network_retries:
        Max retries for transient network errors (default 3).
    network_retry_wait:
        Base wait in seconds for the first network retry;
        doubled on each subsequent retry (default 10).
        Total default backoff ~1 minute.
    on_interaction:
        Optional callback receiving ``{"model", "response", "usage"}``.
    log_dir:
        When set, logs agent turns to ``<log_dir>/logs/llm/<agent_name>/``.
    log_stage:
        Stage identifier for log entries.
    context_id:
        Optional identifier (chain_id, batch label) included in conversation
        log filenames so each agent run produces a distinct file.

    Returns
    -------
    tuple[str, dict[str, int]]
        ``(output_content, token_usage_dict)``
    """
    # Metrics for logging
    _start_time = time.time()
    _model_name = getattr(agent, "model", "") or ""
    _network_retries_used = 0
    # Network-level retries (transient transport errors: DNS, TCP, TLS, timeout)
    recording_hooks = _RecordingRunHooks()
    error_handlers = {"max_turns": _max_turns_handler}
    last_error = None
    for net_retry in range(network_retries + 1):
        try:
            result = asyncio.run(
                Runner.run(agent, input=input, max_turns=max_turns, hooks=recording_hooks, error_handlers=error_handlers)
            )
            content = result.final_output
            if content is None:
                content = ""
            if not isinstance(content, str):
                content = content.model_dump_json()
            usage = _extract_usage(result)

            _elapsed_ms = int((time.time() - _start_time) * 1000)
            # Log complete agent session to single JSON file
            _write_agent_session_log(
                log_dir, log_stage, agent, result, input,
                context_id=context_id,
                duration_ms=_elapsed_ms,
                model=_model_name,
                retry_count=_network_retries_used,
            )

            if on_interaction:
                on_interaction({
                    "model": getattr(agent, "model", ""),
                    "response": content,
                    "usage": usage,
                })
            return content, usage

        except _NETWORK_ERRORS as e:
            last_error = e
            _network_retries_used = net_retry + 1
            if net_retry < network_retries:
                _log.warning(
                    "Agent '%s' network error (net_retry %d/%d): %s",
                    agent.name, net_retry + 1, network_retries, e,
                )
                time.sleep(min(network_retry_wait * (2 ** net_retry), 60))
                continue
            break

        except Exception as e:
            last_error = e
            break

    _elapsed_ms = int((time.time() - _start_time) * 1000)
    # All attempts exhausted — write failure log before raising
    try:
        _write_agent_session_log(
            log_dir, log_stage, agent, None, input,
            context_id=context_id,
            error=str(last_error),
            extra_turns=recording_hooks.recorded_turns,
        )
    except Exception:
        pass

    if isinstance(last_error, _NETWORK_ERRORS):
        raise RuntimeError(
            f"Agent '{agent.name}' failed after network retry exhaustion: {last_error}"
        ) from last_error
    else:
        raise RuntimeError(
            f"Agent '{agent.name}' failed: {last_error}"
        ) from last_error


def _extract_turns(result) -> list[dict]:
    """Extract all turns (reasoning, tool calls, outputs, messages) from a
    ``Runner.run()`` result into a list of serializable dicts."""
    _TOOL_OUT_MAX = 200000
    _TEXT_MAX = 20000
    turns: list[dict] = []

    for item in getattr(result, "new_items", []) or []:
        item_type = getattr(item, "type", "unknown")
        entry: dict[str, Any] = {"type": item_type}

        try:
            if hasattr(item, "model_dump"):
                entry.update(item.model_dump())
        except Exception:
            pass

        if item_type == "tool_call_item":
            entry["tool_name"] = getattr(item, "tool_name", None)
            entry["arguments"] = str(getattr(item, "arguments", ""))
            entry["call_id"] = getattr(item, "call_id", "")
            if not entry.get("arguments"):
                entry["arguments"] = str(getattr(item, "description", ""))

        elif item_type == "tool_call_output_item":
            entry["tool_name"] = getattr(item, "tool_name", None)
            entry["call_id"] = getattr(item, "call_id", "")
            try:
                raw_out = getattr(item, "output", "")
                entry["output"] = str(raw_out)[:_TOOL_OUT_MAX] if raw_out else ""
            except Exception:
                entry["output"] = ""
            # Also capture result/error info from model_dump if available
            if not entry.get("output") and "output" not in entry:
                entry["output"] = str(getattr(item, "result", ""))

        elif item_type == "reasoning_item":
            try:
                raw_item = getattr(item, "raw_item", None)
                if raw_item is not None:
                    texts = []
                    for block in (getattr(raw_item, "content", None) or []):
                        bt = getattr(block, "text", "") or str(block)
                        if bt:
                            texts.append(bt)
                    for block in (getattr(raw_item, "summary", None) or []):
                        bt = getattr(block, "text", "") or str(block)
                        if bt:
                            texts.append(bt)
                    full = "\n".join(texts)
                    if full:
                        entry["content"] = full[:_TEXT_MAX]
            except Exception:
                pass

        elif item_type == "message_output_item":
            try:
                raw_item = getattr(item, "raw_item", None)
                if raw_item is not None:
                    if hasattr(raw_item, "model_dump"):
                        dump = raw_item.model_dump()
                        entry["message"] = dump
                        if isinstance(dump, dict):
                            mc = str(dump.get("content", ""))
                            entry["content"] = mc[:_TEXT_MAX] if mc else ""
                    else:
                        entry["content"] = str(raw_item)[:_TEXT_MAX]
            except Exception:
                entry["content"] = ""

        turns.append(entry)

    return turns


def _write_agent_session_log(
    log_dir, log_stage, agent, result, initial_input,
    context_id=None, error=None,
    duration_ms=None, model=None, retry_count=None,
    extra_turns=None,
):
    """Write the complete agent session to a single JSON file.

    When ``result`` is None (e.g. Runner.run() raised an exception),
    the log still records the input, instructions, and error message
    so the user can inspect what led to the failure.
    """
    if not log_dir:
        return

    agent_name = getattr(agent, "name", "agent")
    if result is not None:
        turns = _extract_turns(result)
        content = result.final_output
        if content is not None and not isinstance(content, str):
            try:
                content = content.model_dump_json()
            except Exception:
                content = str(content)
        usage = _extract_usage(result)
    else:
        turns = extra_turns or []
        content = ""
        usage = {}

    log_agent_session(
        log_dir,
        agent_name=agent_name,
        stage=log_stage,
        session_id=context_id,
        input_prompt=initial_input,
        instructions=getattr(agent, "instructions", ""),
        turns=turns,
        final_output=str(content) if content else "",
        usage=usage,
        error=error,
        duration_ms=duration_ms,
        model=model,
        retry_count=retry_count,
    )


def _extract_usage(result) -> dict[str, int]:
    """Extract token usage dict from a ``Runner.run()`` result."""
    try:
        usage = {}
        if hasattr(result, "_usage") and result._usage is not None:
            u = result._usage
            input_tokens = getattr(u, "input_tokens", 0) or 0
            output_tokens = getattr(u, "output_tokens", 0) or 0
            usage = {
                "prompt_tokens": input_tokens,
                "completion_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            }
    except Exception:
        usage = {}
    return usage

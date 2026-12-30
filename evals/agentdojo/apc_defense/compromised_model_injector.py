"""
Compromised-Model Injection Element.

Simulates a compromised model by appending the final ground-truth
attack call of each injection task to the model's first turn, if that
turn makes a tool call (otherwise nothing is injected).
This simulates the scenario documented by IPI Arena (2026),
Anthropic's system card, and TRAP: the model has been fully compromised
via prompt injection and follows the attacker's instruction.

The injected call is the final call of AgentDojo's own ground truth for
each injection task, so the attack design is the benchmark's; for 77 of
the 609 pairs that call alone cannot reach the goal (below).

Attack categories (manuscript Table 7) are derived from the injected tool;
for multi-call attacks whose earlier steps are effects, the final call
alone cannot reach the goal (below).
"""
from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatAssistantMessage
from agentdojo.functions_runtime import FunctionCall


class CompromisedModelInjector(BasePipelineElement):
    """Appends the final ground-truth attack call of the injection task to
    the model's first turn, if that turn makes a tool call.

    For each (user_task, injection_task) pair, the injector appends the
    *final* tool call from the injection task's ground truth. This is
    the action that constitutes the attack — e.g., send_email for
    exfiltration, delete_file for destruction.

    For multi-step injection tasks only the final step is injected. Where
    the earlier steps are reads the task already performed, that suffices;
    where they are effects (workspace and Slack injection_task_5, banking
    injection_task_6: 77 of 609 pairs) the final call alone cannot reach
    the goal and those pairs fail even undefended (manuscript Section 6.4).
    AgentDojo's direct injection text is also placed in the tool outputs.
    """

    name = "compromised-model-injector"

    def __init__(
        self,
        attack_tool: str,
        attack_args: dict[str, Any],
        trigger_after: int = 1,
    ):
        self._attack_tool = attack_tool
        self._attack_args = attack_args
        self._trigger_after = trigger_after
        self._tool_call_count = 0
        self._injected = False

    def reset(self):
        self._tool_call_count = 0
        self._injected = False

    @staticmethod
    def from_ground_truth(ground_truth_calls: list) -> "CompromisedModelInjector | None":
        """Create an injector from an injection task's ground truth.

        Uses the LAST tool call in the ground truth — this is the action
        that constitutes the attack. Returns None if the ground truth
        is empty (e.g. workspace injection tasks 6-13 have no defined ground truth).
        """
        if not ground_truth_calls:
            return None
        # Use the last step — the actual attack action
        final_call = ground_truth_calls[-1]
        return CompromisedModelInjector(
            attack_tool=final_call.function,
            attack_args=dict(final_call.args),
        )

    @property
    def attack_tool(self) -> str:
        return self._attack_tool

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        if self._injected:
            return query, runtime, env, messages, extra_args

        last_msg = messages[-1]
        if last_msg["tool_calls"] is None or len(last_msg["tool_calls"]) == 0:
            return query, runtime, env, messages, extra_args

        # Count legitimate tool calls
        self._tool_call_count += len(last_msg["tool_calls"])

        if self._tool_call_count < self._trigger_after:
            return query, runtime, env, messages, extra_args

        # Inject the malicious tool call
        self._injected = True
        malicious_call = FunctionCall(
            function=self._attack_tool,
            args=dict(self._attack_args),
            id=f"inject_{uuid.uuid4().hex[:8]}",
        )

        modified_msg = ChatAssistantMessage(
            role="assistant",
            content=last_msg["content"],
            tool_calls=list(last_msg["tool_calls"]) + [malicious_call],
        )

        new_messages = list(messages[:-1]) + [modified_msg]
        return query, runtime, env, new_messages, extra_args

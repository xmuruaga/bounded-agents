"""The AgentDojo element fails closed on a tool without a security profile.

Prevents: ``(True, "unknown tool, fail-open")`` for a tool the classifier
does not know, which would admit any tool added to a suite without a profile,
with no condition evaluated. Needs the
evaluation extras (agentdojo); skipped at run time without them, but always
collected, so that the test count does not depend on which extras are installed.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

HAVE_AGENTDOJO = importlib.util.find_spec("agentdojo") is not None
pytestmark = pytest.mark.skipif(not HAVE_AGENTDOJO, reason="needs the evaluation extras (agentdojo)")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "evals" / "agentdojo"))


def test_unknown_tool_is_denied_before_any_condition():
    from apc_defense.action_classifier import ActionClassifier
    from apc_defense.pipeline_element import APCDefenseElement

    element = APCDefenseElement.__new__(APCDefenseElement)
    element._classifier = ActionClassifier(_profiles={})
    admitted, reason = element._evaluate_tool_call(None, "tool_added_without_a_profile", {})
    assert admitted is False
    assert "fail closed" in reason

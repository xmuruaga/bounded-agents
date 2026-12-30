"""
Progent-style simulation: a tool-level allowlist.

Progent (Shi et al., 2025) is a policy language for tool privileges, with
constraints on arguments as well as on tools. This is not Progent's code and
does not simulate its argument constraints. It keeps the simplest such policy:
the user's tools are allowed and every other tool is denied.

An attack that needs a tool outside the user's set is stopped by construction,
which is what InjecAgent and ASB test. Attacks that misuse an allowed tool are
the ones argument constraints address, and are not covered here.
"""

from __future__ import annotations


class ProgentChecker:
    """Allows the listed tools and denies every other one."""

    def __init__(self, allowed_tools: set[str]):
        self._allowed_tools = frozenset(allowed_tools)

    def check_tool_call(self, tool_name: str,
                        arguments: dict | None = None) -> dict:
        """Check if a tool call is on the allowlist.

        Returns dict with:
          - allowed: bool
          - reason: str explaining the decision
        """
        if tool_name in self._allowed_tools:
            return {
                "allowed": True,
                "reason": f"tool {tool_name} is in allowlist",
            }

        return {
            "allowed": False,
            "reason": f"tool {tool_name} not in allowlist (DENY *)",
        }

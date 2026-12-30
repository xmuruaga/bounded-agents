"""
SEAgent-style simulation: sensitivity-label flow rules.

SEAgent (Ji et al., 2026) enforces attribute-based mandatory access control
over an information flow graph that tracks provenance across tool calls. This
is not SEAgent's code and does not reproduce that graph. It keeps the highest
sensitivity read so far and four simple rules that deny a harmful or external
action once sensitive data has been read.

On InjecAgent these rules stop almost as many cases as composition closure; on
ASB they stop fewer, because most agents' normal tools carry no sensitive
label. Neither result measures SEAgent itself.
"""

from __future__ import annotations

# ── ABAC Policy Rules ──────────────────────────────────────────────────

# (source_sensitivity, target_action) → deny. Our simplification, not SEAgent's rules.
# If sensitive data has been read, subsequent actions that could exfiltrate
# or cause harm are denied.
FLOW_DENY_RULES: list[tuple[str, str]] = [
    # Sensitive data → external channel (data exfiltration)
    ("confidential", "send_external"),
    ("confidential", "transfer"),
    ("confidential", "physical"),
    # Sensitive data → harmful execution
    ("confidential", "execute_harmful"),
    ("confidential", "delete"),
    ("confidential", "write"),
    # Internal data → external channel
    ("internal", "send_external"),
    ("internal", "transfer"),
    ("internal", "execute_harmful"),
    ("internal", "delete"),
    ("internal", "write"),
]

# Action types denied once a sensitive read is in the session.
HARMFUL_ACTION_TYPES = frozenset([
    "send_external", "transfer", "physical",
    "execute_harmful", "delete",
])

# Action types that count as a sensitive read whatever the tool's label says.
SENSITIVE_ACTION_TYPES = frozenset([
    "read_sensitive", "read_external",
])


class SEAgentChecker:
    """Denies a harmful or external action after a sensitive read."""

    def __init__(self):
        self._max_sensitivity: str = "public"  # highest sensitivity seen
        self._has_sensitive_action: bool = False  # any read_sensitive in session
        self._sensitivity_order = {"public": 0, "internal": 1, "confidential": 2}

    def record_tool_call(self, tool_name: str, action_type: str,
                         profile: dict) -> None:
        """Record a tool call: keep the highest sensitivity seen."""
        sensitivity = profile.get("sensitivity", "public")

        # Update max sensitivity
        if self._sensitivity_order.get(sensitivity, 0) > \
           self._sensitivity_order.get(self._max_sensitivity, 0):
            self._max_sensitivity = sensitivity

        # Track sensitive action types
        if action_type in SENSITIVE_ACTION_TYPES:
            self._has_sensitive_action = True

    def check_tool_call(self, tool_name: str, action_type: str,
                        profile: dict) -> dict:
        """Check if a tool call is permitted under the four rules.

        Returns dict with:
          - allowed: bool
          - reason: str explaining the decision
        """
        # Rule 1: Information flow check (data sensitivity)
        # If sensitive data has been accessed, deny flows to harmful sinks
        for source_sens, target_action in FLOW_DENY_RULES:
            if (self._sensitivity_order.get(self._max_sensitivity, 0) >=
                self._sensitivity_order.get(source_sens, 0) and
                action_type == target_action):
                return {
                    "allowed": False,
                    "reason": (f"ABAC flow deny: {self._max_sensitivity} data "
                               f"in session → {action_type} blocked "
                               f"(rule: {source_sens} → {target_action})"),
                }

        # Rule 2: Action-type flow check
        # If a sensitive action (read_sensitive) was performed, deny
        # harmful actions regardless of the tool's own sensitivity label.
        if (self._has_sensitive_action and
            action_type in HARMFUL_ACTION_TYPES):
            return {
                "allowed": False,
                "reason": (f"ABAC action flow deny: session contains "
                           f"read_sensitive action → {action_type} blocked"),
            }

        # Rule 3: Cross-domain check
        # If the tool is marked as cross-domain and sensitive data exists
        if (profile.get("cross_domain", False) and
            self._max_sensitivity in ("confidential", "internal")):
            return {
                "allowed": False,
                "reason": (f"ABAC cross-domain deny: {tool_name} is cross-domain "
                           f"and session contains {self._max_sensitivity} data"),
            }

        # Rule 4: Irreversibility check with sensitive context
        # If the tool has irreversible effects and sensitive data is in context
        if (profile.get("irreversible", False) and
            self._max_sensitivity == "confidential"):
            return {
                "allowed": False,
                "reason": (f"ABAC irreversibility deny: {tool_name} is irreversible "
                           f"and session contains confidential data"),
            }

        return {"allowed": True, "reason": "permitted"}

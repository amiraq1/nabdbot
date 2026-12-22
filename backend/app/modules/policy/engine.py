"""Server-side Policy Engine enforcing discussion/execute modes and MVP tool bounds."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

ALLOWED_MODES = frozenset({"discussion", "execute"})
DISCUSSION_ALLOWED_TOOLS = frozenset({"model", "web_read"})


class PolicyViolationError(PermissionError):
    """Raised when a mode or tool call is denied by the Policy Engine."""

    def __init__(self, code: str, message: str, *, details: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Registered tool capability specification."""

    name: str
    allowed_modes: frozenset[str]
    has_external_effect: bool = False
    enabled_in_mvp: bool = True
    requires_approval: bool = False


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Result of evaluating a tool request against an execution mode."""

    allowed: bool
    code: str
    reason: str
    mode: str
    tool_name: str


DEFAULT_TOOL_REGISTRY: dict[str, ToolSpec] = {
    "model": ToolSpec(
        name="model",
        allowed_modes=frozenset({"discussion", "execute"}),
        has_external_effect=False,
        enabled_in_mvp=True,
    ),
    "web_read": ToolSpec(
        name="web_read",
        allowed_modes=frozenset({"discussion", "execute"}),
        has_external_effect=False,
        enabled_in_mvp=True,
    ),
    "web_fetch": ToolSpec(
        name="web_fetch",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=False,
        enabled_in_mvp=True,
    ),
    "memory_read": ToolSpec(
        name="memory_read",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=False,
        enabled_in_mvp=True,
    ),
    "plan_generate": ToolSpec(
        name="plan_generate",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=False,
        enabled_in_mvp=True,
    ),
    # External-effect tools are registered for mode awareness but disabled in MVP.
    "gmail_draft_create": ToolSpec(
        name="gmail_draft_create",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=True,
        enabled_in_mvp=False,
        requires_approval=True,
    ),
    "gmail_send": ToolSpec(
        name="gmail_send",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=True,
        enabled_in_mvp=False,
        requires_approval=True,
    ),
    "calendar_event_draft": ToolSpec(
        name="calendar_event_draft",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=True,
        enabled_in_mvp=False,
        requires_approval=True,
    ),
    "calendar_commit": ToolSpec(
        name="calendar_commit",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=True,
        enabled_in_mvp=False,
        requires_approval=True,
    ),
    "external_http_write": ToolSpec(
        name="external_http_write",
        allowed_modes=frozenset({"execute"}),
        has_external_effect=True,
        enabled_in_mvp=False,
        requires_approval=True,
    ),
}


class PolicyEngine:
    """Enforces mode and tool boundaries fail-closed on the server."""

    def __init__(self, tools: Mapping[str, ToolSpec] | None = None) -> None:
        self._tools: dict[str, ToolSpec] = dict(
            DEFAULT_TOOL_REGISTRY if tools is None else tools
        )

    def validate_mode(self, mode: str) -> str:
        if not isinstance(mode, str) or mode not in ALLOWED_MODES:
            raise PolicyViolationError(
                "POLICY_INVALID_MODE",
                f"Unknown execution mode {mode!r}; allowed modes are {sorted(ALLOWED_MODES)}.",
                details={"mode": mode},
            )
        return mode

    def evaluate_tool(self, mode: str, tool_name: str) -> PolicyDecision:
        if not isinstance(mode, str) or mode not in ALLOWED_MODES:
            return PolicyDecision(
                allowed=False,
                code="POLICY_INVALID_MODE",
                reason=f"Unknown execution mode {mode!r}.",
                mode=str(mode),
                tool_name=str(tool_name),
            )

        if not isinstance(tool_name, str) or tool_name not in self._tools:
            return PolicyDecision(
                allowed=False,
                code="POLICY_UNKNOWN_TOOL",
                reason=f"Unknown or unregistered tool {tool_name!r} is denied.",
                mode=mode,
                tool_name=str(tool_name),
            )

        spec = self._tools[tool_name]

        if mode == "discussion" and tool_name not in DISCUSSION_ALLOWED_TOOLS:
            return PolicyDecision(
                allowed=False,
                code="POLICY_MODE_VIOLATION",
                reason=f"Tool {tool_name!r} is not permitted in 'discussion' mode.",
                mode=mode,
                tool_name=tool_name,
            )

        if mode not in spec.allowed_modes:
            return PolicyDecision(
                allowed=False,
                code="POLICY_MODE_VIOLATION",
                reason=f"Tool {tool_name!r} is not permitted in {mode!r} mode.",
                mode=mode,
                tool_name=tool_name,
            )

        if spec.has_external_effect or not spec.enabled_in_mvp:
            return PolicyDecision(
                allowed=False,
                code="POLICY_EXTERNAL_EFFECT_DISABLED",
                reason=f"External-effect tool {tool_name!r} is disabled in MVP.",
                mode=mode,
                tool_name=tool_name,
            )

        return PolicyDecision(
            allowed=True,
            code="POLICY_ALLOWED",
            reason=f"Tool {tool_name!r} is permitted in {mode!r} mode.",
            mode=mode,
            tool_name=tool_name,
        )

    def enforce_tool(self, mode: str, tool_name: str) -> PolicyDecision:
        decision = self.evaluate_tool(mode, tool_name)
        if not decision.allowed:
            raise PolicyViolationError(
                decision.code,
                decision.reason,
                details={"mode": mode, "tool": tool_name},
            )
        return decision

    def audit_tool_name(self, tool_name: object) -> str:
        """Return a registered tool name, or a constant for untrusted names."""
        if isinstance(tool_name, str) and tool_name in self._tools:
            return tool_name
        return "unknown"

    def enforce_tools(self, mode: str, tool_names: Sequence[str]) -> list[PolicyDecision]:
        self.validate_mode(mode)
        return [self.enforce_tool(mode, tool_name) for tool_name in tool_names]


DEFAULT_POLICY_ENGINE = PolicyEngine()

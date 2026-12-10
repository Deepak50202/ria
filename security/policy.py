"""The policy engine: the gatekeeper between the AI and your system.

Key idea: the LLM only *proposes* a tool call. This plain Python code,
which an attacker can't talk into anything, decides whether it runs.
Week 5 adds spoken confirmation and a PIN for tier 2 tools.
"""
from dataclasses import dataclass

from tools.registry import TOOLS


@dataclass
class Decision:
    allowed: bool
    reason: str


def check(tool_name: str) -> Decision:
    tool = TOOLS.get(tool_name)
    if tool is None:
        # The model asked for a tool that doesn't exist (a hallucination, or
        # an injection attempt). Deny by default.
        return Decision(False, f"unknown tool '{tool_name}'")
    if tool.tier == 0:
        return Decision(True, "read-only tool")
    if tool.tier == 1:
        return Decision(True, "external lookup")
    return Decision(False, "system-changing tools need confirmation (not built yet)")

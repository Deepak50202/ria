"""The list of tools RIA is allowed to use.

Each tool has a risk tier, which the policy engine checks before running it:
  0 = read-only, runs freely
  1 = contacts an outside service (week 3+)
  2 = changes the system, needs confirmation + PIN (week 5+)

The description and parameters are what Gemini sees. Gemini uses them to
decide which tool fits your question, so clear descriptions matter as much
as the code.
"""
from dataclasses import dataclass, field
from typing import Any, Callable

from tools import network


@dataclass
class Tool:
    name: str
    description: str
    func: Callable[..., Any]
    tier: int
    parameters: dict = field(default_factory=lambda: {"type": "object", "properties": {}})

    def declaration(self) -> dict:
        """The JSON Schema description sent to the LLM."""
        return {"name": self.name, "description": self.description, "parameters_json_schema": self.parameters}


TOOLS: dict[str, Tool] = {
    t.name: t
    for t in [
        Tool(
            name="list_listening_ports",
            description=(
                "List network ports on this laptop that are open and waiting for "
                "incoming connections, with the program that owns each one. Use for "
                "questions about open ports or what could be reached from the network."
            ),
            func=network.list_listening_ports,
            tier=0,
        ),
        Tool(
            name="list_active_connections",
            description=(
                "List current outgoing and established network connections: which "
                "program on this laptop is talking to which remote IP address and port. "
                "Use for questions like 'what is connected to the internet?'"
            ),
            func=network.list_active_connections,
            tier=0,
            parameters={
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "Max connections to return (default 25)."}
                },
            },
        ),
    ]
}

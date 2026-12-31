"""The list of tools RIA is allowed to use.

Each tool has a risk tier, which the policy engine checks before running it:
  0 = read-only, runs freely
  1 = contacts an outside service, runs freely but says so on screen
  2 = changes the system, needs confirmation + PIN (week 5+)

The description and parameters are what Gemini sees. Gemini uses them to
decide which tool fits your question, so clear descriptions matter as much
as the code.
"""
from dataclasses import dataclass, field
from typing import Any, Callable

from tools import logins, network, processes, threats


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
        Tool(
            name="check_suspicious_programs",
            description=(
                "Check the programs running on this Mac right now for warning signs of "
                "malware: fake macOS names, unusual locations, dangerous commands and "
                "missing developer signatures. Use for questions like 'is anything "
                "suspicious running?', 'do I have a virus?' or 'is my Mac hacked?'"
            ),
            func=processes.check_suspicious_programs,
            tier=0,
        ),
        Tool(
            name="list_running_programs",
            description=(
                "List the names of apps and programs running right now that are not part "
                "of macOS. Use for 'what is running?' It does not judge whether they are "
                "safe; use check_suspicious_programs for that."
            ),
            func=processes.list_running_programs,
            tier=0,
            parameters={
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "Max names to return (default 40)."}
                },
            },
        ),
        Tool(
            name="check_failed_logins",
            description=(
                "Check this Mac's log for failed logins: wrong passwords or Touch ID on the "
                "lock screen, wrong admin passwords, and failed logins from other computers. "
                "Use for 'were there any failed logins?', 'did someone try to get into my "
                "Mac?' or 'is anyone guessing my password?'"
            ),
            func=logins.check_failed_logins,
            tier=0,
            parameters={
                "type": "object",
                "properties": {
                    "hours": {"type": "integer",
                              "description": "How many hours to look back, 1 to 168 (default 24)."}
                },
            },
        ),
        Tool(
            name="check_known_bad_addresses",
            description=(
                "Compare the internet addresses this computer is connected to right now with "
                "public lists of known malicious addresses. Use for 'is my Mac talking to any "
                "known bad addresses?', 'is anything connected to a hacker?' or 'are my "
                "connections safe?'"
            ),
            func=threats.check_known_bad_addresses,
            tier=1,
        ),
    ]
}

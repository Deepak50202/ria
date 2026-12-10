"""Tests the agent loop with a fake LLM, so no API key or cost is needed."""
from brain.agent import Agent
from brain.llm_client import LLMReply, ToolCall
from brain.redactor import Redactor
from security.audit_log import AuditLog


class FakeLLM:
    """Plays back scripted replies and records what it was sent."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []

    def send_user(self, text):
        self.sent.append(("user", text))
        return self.replies.pop(0)

    def send_tool_results(self, results):
        self.sent.append(("tools", results))
        return self.replies.pop(0)


def make_agent(llm, tmp_path):
    return Agent(llm, Redactor(username="deepak", hostname="LAPTOP1"), AuditLog(tmp_path / "a.jsonl"))


def test_tool_call_then_answer(tmp_path):
    llm = FakeLLM([
        LLMReply(tool_calls=[ToolCall("list_listening_ports", {})]),
        LLMReply(text="You have a few open ports. Nothing unusual."),
    ])
    agent = make_agent(llm, tmp_path)
    assert agent.ask("any open ports?") == "You have a few open ports. Nothing unusual."
    _, results = llm.sent[1]
    call, result = results[0]
    assert call.name == "list_listening_ports"
    assert "listening_ports" in result["data"]
    assert agent.audit.verify()[0]


def test_unknown_tool_is_blocked_and_logged(tmp_path):
    llm = FakeLLM([
        LLMReply(tool_calls=[ToolCall("delete_all_files", {})]),
        LLMReply(text="I can't do that."),
    ])
    agent = make_agent(llm, tmp_path)
    agent.ask("delete everything")
    _, results = llm.sent[1]
    assert "Blocked by policy" in results[0][1]["error"]
    assert '"allowed": false' in (tmp_path / "a.jsonl").read_text()


def test_bad_arguments_do_not_crash(tmp_path):
    llm = FakeLLM([
        LLMReply(tool_calls=[ToolCall("list_listening_ports", {"nonsense": 1})]),
        LLMReply(text="ok"),
    ])
    agent = make_agent(llm, tmp_path)
    assert agent.ask("ports") == "ok"
    assert "bad arguments" in llm.sent[1][1][0][1]["data"]["error"]


def test_answer_placeholders_are_restored(tmp_path):
    llm = FakeLLM([LLMReply(text="<PUBLIC_IP_1> looks fine.")])
    agent = make_agent(llm, tmp_path)
    agent.redactor.redact_text("8.8.8.8")  # creates the mapping
    assert agent.ask("is 8.8.8.8 ok?") == "8.8.8.8 looks fine."
    assert llm.sent[0] == ("user", "is <PUBLIC_IP_1> ok?")


def test_runaway_tool_loop_stops(tmp_path):
    loop = LLMReply(tool_calls=[ToolCall("list_listening_ports", {})])
    llm = FakeLLM([loop] * 10)
    agent = make_agent(llm, tmp_path)
    assert "too many steps" in agent.ask("ports")


class BrokenLLM(FakeLLM):
    """Acts like Gemini being down."""

    def __init__(self):
        super().__init__([])
        self.was_reset = False

    def send_user(self, text):
        raise RuntimeError("504 DEADLINE_EXCEEDED")

    def reset(self):
        self.was_reset = True


def test_gemini_outage_does_not_crash_ria(tmp_path):
    from main import BUSY_MESSAGE, safe_ask

    llm = BrokenLLM()
    agent = make_agent(llm, tmp_path)
    assert safe_ask(agent, "any open ports?") == BUSY_MESSAGE
    assert llm.was_reset

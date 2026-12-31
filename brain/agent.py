"""The agent loop: question -> (tool calls)* -> answer.

This is where the pieces meet: redaction, the LLM, the policy engine, the
tools and the audit log. Note what the audit log records: which tools ran
and whether they were allowed, but not your spoken words (privacy).
"""
import json
import time

from brain.prompts import UNTRUSTED_NOTE
from brain.redactor import Redactor
from security import policy
from security.audit_log import AuditLog
from tools.registry import TOOLS

MAX_RESULT_CHARS = 6000  # keep tool output small: cheaper, faster, harder to flood


class Agent:
    def __init__(self, llm, redactor: Redactor, audit: AuditLog, max_tool_rounds: int = 4):
        self.llm = llm
        self.redactor = redactor
        self.audit = audit
        self.max_tool_rounds = max_tool_rounds

    def run_tool(self, name: str, args: dict) -> dict:
        decision = policy.check(name)
        self.audit.append("tool_request", tool=name, args=args, allowed=decision.allowed, reason=decision.reason)
        if not decision.allowed:
            return {"error": f"Blocked by policy: {decision.reason}"}
        start = time.perf_counter()
        try:
            result = TOOLS[name].func(**args)
        except TypeError as e:  # the model sent arguments the tool doesn't accept
            result = {"error": f"bad arguments: {e}"}
        except Exception as e:  # never let one tool crash the assistant
            result = {"error": f"{type(e).__name__}: {e}"}
        self.audit.append("tool_result", tool=name, ok="error" not in result,
                          ms=round((time.perf_counter() - start) * 1000))
        # Some details, like full file paths, are for your eyes only. They are
        # printed here and removed, so they never reach Gemini.
        for line in result.pop("screen_only", []):
            print(f"  [{line}]")
        text = json.dumps(result)
        if len(text) > MAX_RESULT_CHARS:
            result = {"truncated": True, "partial": text[:MAX_RESULT_CHARS]}
        return {"note": UNTRUSTED_NOTE, "data": self.redactor.redact(result)}

    def ask(self, question: str) -> str:
        reply = self.llm.send_user(self.redactor.redact_text(question))
        for _ in range(self.max_tool_rounds):
            if not reply.tool_calls:
                break
            results = [(call, self.run_tool(call.name, call.args)) for call in reply.tool_calls]
            reply = self.llm.send_tool_results(results)
        else:
            if reply.tool_calls:
                return "Sorry, that took too many steps. Please try a simpler question."
        return self.redactor.restore(reply.text.strip()) or "Sorry, I don't have an answer for that."

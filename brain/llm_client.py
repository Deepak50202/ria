"""Talks to Gemini. Everything Gemini-specific lives in this one file.

Function calling, step by step:
  1. We send your question plus the tool descriptions.
  2. Gemini replies either with text (done) or a function call, e.g.
     list_active_connections(limit=10).
  3. We run that function ourselves (after the policy check) and send the
     result back.
  4. Gemini reads the result and writes the final answer.

Gemini never runs anything itself. It only asks.

The Agent only uses send_user() and send_tool_results(), so a local model
(Ollama) can be added later as another class with the same two methods.
"""
import time
from dataclasses import dataclass, field

from google import genai
from google.genai import errors, types

# Gemini's free tier sometimes stalls for 30+ seconds on a request that
# normally takes 1-2 s. A retry usually comes back fast, so we give up on
# a call after this long and try once more instead of waiting forever.
# The SDK also sends this limit to Google, which then answers
# "504 DEADLINE_EXCEEDED" itself, so that counts as a timeout too.
REQUEST_TIMEOUT_MS = 30_000
RETRY_PAUSE_S = 2


def _is_temporary(error: Exception) -> bool:
    """True for errors where waiting a moment and retrying can help."""
    if isinstance(error, errors.ServerError):  # 5xx: 500, 503 busy, 504 deadline
        return True
    if isinstance(error, errors.ClientError) and error.code == 429:  # rate limited
        return True
    # The SDK's HTTP library raises its own ReadTimeout/ConnectTimeout
    # classes, so we check the name instead of importing that library.
    return "Timeout" in type(error).__name__


@dataclass
class ToolCall:
    name: str
    args: dict
    id: str | None = None


@dataclass
class LLMReply:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class GeminiClient:
    def __init__(self, api_key: str, model: str, system_prompt: str, tool_declarations: list[dict],
                 thinking_level: str | None = "low"):
        if not api_key:
            raise ValueError("GEMINI_API_KEY is missing. Copy .env.example to .env and add your key.")
        self.client = genai.Client(
            api_key=api_key, http_options=types.HttpOptions(timeout=REQUEST_TIMEOUT_MS)
        )
        self.model = model
        self.config = types.GenerateContentConfig(
            system_instruction=system_prompt,
            tools=[types.Tool(function_declarations=[types.FunctionDeclaration(**d) for d in tool_declarations])],
            # We run tools ourselves so the policy engine can check each call.
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
            temperature=0.2,  # low = more factual, less creative
            # Newer Gemini models "think" before answering. More thinking = smarter
            # but slower. RIA's tasks are simple, so low thinking keeps replies fast.
            thinking_config=types.ThinkingConfig(thinking_level=thinking_level) if thinking_level else None,
        )
        self.history: list[types.Content] = []

    def reset(self) -> None:
        self.history = []

    def _call_gemini(self):
        return self.client.models.generate_content(
            model=self.model, contents=self.history, config=self.config
        )

    def _generate(self) -> LLMReply:
        try:
            response = self._call_gemini()
        except Exception as error:
            if not _is_temporary(error):
                raise
            print("  (Gemini is slow, trying again...)")
            time.sleep(RETRY_PAUSE_S)
            response = self._call_gemini()  # one retry; a second timeout is raised
        content = response.candidates[0].content
        self.history.append(content)  # keep Gemini's turn so the conversation has memory
        reply = LLMReply()
        for part in content.parts or []:
            if part.function_call:
                fc = part.function_call
                reply.tool_calls.append(ToolCall(name=fc.name, args=dict(fc.args or {}), id=fc.id))
            elif part.text:
                reply.text += part.text
        return reply

    def send_user(self, text: str) -> LLMReply:
        self.history.append(types.Content(role="user", parts=[types.Part.from_text(text=text)]))
        return self._generate()

    def send_tool_results(self, results: list[tuple[ToolCall, dict]]) -> LLMReply:
        parts = [
            types.Part.from_function_response(name=call.name, response=result, id=call.id)
            for call, result in results
        ]
        self.history.append(types.Content(role="user", parts=parts))
        return self._generate()

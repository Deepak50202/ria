"""RIA's main loop.

Run with voice:          python main.py
Run by typing instead:   python main.py --text
Check the audit log:     python main.py --verify-log
See available models:    python main.py --list-models

Each stage prints how long it took, so you can see where latency comes from.
"""
import argparse
import time

from config import PROJECT_ROOT, load_config

EXIT_WORDS = {"goodbye", "exit", "quit", "stop listening"}
BUSY_MESSAGE = "Sorry, Gemini is busy right now. Please ask again."


def safe_ask(agent, question: str) -> str:
    """Ask the agent, but never let a Gemini outage crash RIA."""
    try:
        return agent.ask(question)
    except Exception as error:
        print(f"  (Gemini error: {error})")
        # The failed question may be half-written into the chat history;
        # start fresh so the next question isn't confused by it.
        reset = getattr(agent.llm, "reset", None)
        if reset:
            reset()
        return BUSY_MESSAGE


def build_agent(cfg: dict):
    from brain.agent import Agent
    from brain.llm_client import GeminiClient
    from brain.prompts import SYSTEM_PROMPT
    from brain.redactor import Redactor
    from security.audit_log import AuditLog
    from tools.registry import TOOLS

    llm = GeminiClient(
        api_key=cfg["gemini_api_key"],
        model=cfg["llm"]["model"],
        system_prompt=SYSTEM_PROMPT,
        tool_declarations=[t.declaration() for t in TOOLS.values()],
        thinking_level=cfg["llm"].get("thinking_level"),
    )
    return Agent(
        llm=llm,
        redactor=Redactor(enabled=cfg["security"]["redact"]),
        audit=AuditLog(PROJECT_ROOT / cfg["security"]["audit_log_path"]),
        max_tool_rounds=cfg["llm"]["max_tool_rounds"],
    )


def timed(label: str, fn, *args):
    start = time.perf_counter()
    result = fn(*args)
    print(f"  [{label}: {time.perf_counter() - start:.2f}s]")
    return result


def text_loop(agent) -> None:
    print("RIA text mode. Type a question, or 'exit' to quit.")
    while True:
        question = input("\nYou: ").strip()
        if not question:
            continue
        if question.lower() in EXIT_WORDS:
            break
        # Gemini can take a while on the free tier, so show we're working on it.
        print("RIA is thinking...")
        answer = timed("gemini + tools", safe_ask, agent, question)
        print(f"RIA: {answer}")


def voice_loop(agent, cfg: dict) -> None:
    from voice.audio import beep
    from voice.listener import Listener
    from voice.stt import SpeechToText
    from voice.tts import TextToSpeech
    from voice.wakeword import EnterTrigger, WakeWordTrigger

    print("Loading speech models (the first run downloads them)...")
    sr = cfg["listener"]["sample_rate"]
    if cfg["wake"]["mode"] == "wakeword":
        trigger = WakeWordTrigger(cfg["wake"]["model"], cfg["wake"]["threshold"], sr)
    else:
        trigger = EnterTrigger()
    listener = Listener(cfg["listener"])
    stt = SpeechToText(cfg["stt"])
    tts = TextToSpeech(cfg["tts"], PROJECT_ROOT)
    tts.speak("RIA is ready.")

    while True:
        trigger.wait()
        # The beep plays after the mic is open, so your first words aren't cut off.
        audio = timed("listening", listener.record, lambda: beep(sr))
        if audio is None:
            print("  (didn't hear anything)")
            continue
        text = timed("speech-to-text", stt.transcribe, audio)
        del audio  # data minimization: the recording is gone once transcribed
        print(f"You: {text}")
        if not text:
            continue
        if any(word in text.lower() for word in EXIT_WORDS):
            tts.speak("Goodbye.")
            break
        print("RIA is thinking...")
        answer = timed("gemini + tools", safe_ask, agent, text)
        print(f"RIA: {answer}")
        timed("text-to-speech", tts.speak, answer)


def main() -> None:
    parser = argparse.ArgumentParser(description="RIA voice security assistant")
    parser.add_argument("--text", action="store_true", help="type questions instead of speaking")
    parser.add_argument("--verify-log", action="store_true", help="check the audit log for tampering")
    parser.add_argument("--list-models", action="store_true", help="show Gemini models your key can use")
    args = parser.parse_args()
    cfg = load_config()

    if args.verify_log:
        from security.audit_log import AuditLog

        ok, message = AuditLog(PROJECT_ROOT / cfg["security"]["audit_log_path"]).verify()
        print(("OK: " if ok else "TAMPERED: ") + message)
        return

    if args.list_models:
        from google import genai

        client = genai.Client(api_key=cfg["gemini_api_key"])
        print("Models your key can use for chat (put one in config.yaml under llm.model):")
        for m in client.models.list():
            if "generateContent" in (m.supported_actions or []):
                print("  " + m.name.removeprefix("models/"))
        return

    agent = build_agent(cfg)
    if args.text:
        text_loop(agent)
    else:
        voice_loop(agent, cfg)


if __name__ == "__main__":
    main()

"""Speech-to-text with faster-whisper, running fully on your laptop.

faster-whisper is OpenAI's Whisper model re-implemented with CTranslate2,
which makes it several times faster on a CPU. "int8" means the model's
weights are stored as 8-bit numbers instead of 32-bit: 4x less memory and
faster, with only a tiny accuracy loss. This is called quantization.
"""
import re

import numpy as np
from faster_whisper import WhisperModel


# Whisper doesn't know the name "RIA", so it writes what it sounds like.
# The initial prompt hints at the right spelling, and this catches the rest.
# It's a word list, not a sentence: Whisper tends to skip words that repeat
# its prompt, so a prompt like "Hey RIA" could make it drop your "Hi RIA".
NAME_HINT = "Vocabulary: RIA, ports, connections, firewall."
MISHEARD_NAME = re.compile(r"\b(Oria|Ria|Rhea)\b", re.IGNORECASE)


def fix_name(text: str) -> str:
    return MISHEARD_NAME.sub("RIA", text)


class SpeechToText:
    def __init__(self, cfg: dict):
        # Downloads the model on first run (base.en is about 150 MB).
        self.model = WhisperModel(cfg["model_size"], device="cpu", compute_type=cfg["compute_type"])
        self.beam_size = cfg["beam_size"]

    def transcribe(self, audio: np.ndarray) -> str:
        segments, _info = self.model.transcribe(
            audio,
            beam_size=self.beam_size,
            language="en",
            # Whisper "hallucinates" on silence or background noise (e.g. "OK. OK. OK.").
            # These three settings are the standard defenses:
            vad_filter=True,                   # cut out non-speech parts first
            condition_on_previous_text=False,  # stop one wrong guess from repeating
            no_speech_threshold=0.6,
            initial_prompt=NAME_HINT,         # teaches Whisper how "RIA" is spelled
        )
        # Drop segments the model itself thinks are probably not speech.
        kept = [seg.text.strip() for seg in segments if seg.no_speech_prob < 0.6]
        return fix_name(" ".join(kept).strip())

"""Text-to-speech with Piper, a fast local neural voice.

Piper splits text into sentences and synthesizes one audio chunk per
sentence, so we can start playing the first sentence while the next is
still being generated.
"""
import re
from pathlib import Path

from piper_tts import PiperVoice

from voice.audio import play


# Speech engines read an unknown all-caps word letter by letter or guess:
# Piper said "RIA" as "ar-eye-ay", which sounds like "Oria". Spelled "Ria",
# it says REE-uh (phonemes: r-EE-uh), which is the name we want.
SAY_AS = {"RIA": "Ria"}


def fix_pronunciation(text: str) -> str:
    for word, spoken in SAY_AS.items():
        text = re.sub(rf"\b{word}\b", spoken, text)
    return text


class TextToSpeech:
    def __init__(self, cfg: dict, project_root: Path):
        voice_path = project_root / cfg["voice_path"]
        if not voice_path.exists():
            raise FileNotFoundError(
                f"Piper voice not found at {voice_path}. "
                "Run: python -m piper_tts.download_voices en_US-lessac-medium --download-dir models"
            )
        self.voice = PiperVoice.load(str(voice_path))

    def speak(self, text: str) -> None:
        for chunk in self.voice.synthesize(fix_pronunciation(text)):
            play(chunk.audio_int16_array, chunk.sample_rate)

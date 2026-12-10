"""Records one sentence, using voice activity detection (VAD) to know when
you've stopped talking.

We use the Silero VAD model that ships inside faster-whisper, so there's
no extra download and no PyTorch. For each 32 ms window of audio, Silero
returns the probability (0 to 1) that it contains speech.

The logic is a tiny state machine:
  waiting  -> speech detected  -> recording
  recording -> silence for silence_ms -> done
"""
from collections.abc import Callable

import numpy as np
from faster_whisper.vad import get_vad_model

from voice.audio import int16_to_float32, open_mic

WINDOW = 512          # Silero's window size at 16 kHz (32 ms)
CONTEXT = WINDOW * 8  # we score the last 256 ms so the model has context


class Listener:
    def __init__(self, cfg: dict):
        self.sample_rate = cfg["sample_rate"]
        self.threshold = cfg["speech_threshold"]
        self.silence_ms = cfg["silence_ms"]
        self.no_speech_timeout_s = cfg["no_speech_timeout_s"]
        self.max_record_s = cfg["max_record_s"]
        self.vad = get_vad_model()

    def speech_probability(self, recent: np.ndarray) -> float:
        """Probability that the newest 32 ms window contains speech."""
        probs = self.vad(int16_to_float32(recent))
        return float(np.asarray(probs).reshape(-1)[-1])

    def record(self, on_ready: Callable[[], None] | None = None) -> np.ndarray | None:
        """Return the spoken sentence as float32 audio, or None if silent.

        on_ready (e.g. the beep) runs right after the mic opens. Opening the
        mic first means words you say during the beep are still recorded;
        before, "Hi RIA" was lost because the mic opened only after the beep.
        """
        ms_per_window = WINDOW * 1000 / self.sample_rate
        chunks: list[np.ndarray] = []
        heard_speech = False
        silent_ms = 0.0
        elapsed_s = 0.0

        with open_mic(self.sample_rate, WINDOW) as mic:
            if on_ready:
                on_ready()  # the mic keeps buffering audio while this runs
            while elapsed_s < self.max_record_s:
                chunk, _ = mic.read(WINDOW)
                chunk = np.squeeze(chunk)
                chunks.append(chunk)
                elapsed_s += WINDOW / self.sample_rate

                recent = np.concatenate(chunks)[-CONTEXT:]
                if len(recent) < CONTEXT:  # pad the very start with silence
                    recent = np.pad(recent, (CONTEXT - len(recent), 0))
                is_speech = self.speech_probability(recent) >= self.threshold

                if is_speech:
                    heard_speech = True
                    silent_ms = 0.0
                elif heard_speech:
                    silent_ms += ms_per_window
                    if silent_ms >= self.silence_ms:
                        break
                elif elapsed_s >= self.no_speech_timeout_s:
                    return None

        if not heard_speech:
            return None
        return int16_to_float32(np.concatenate(chunks))

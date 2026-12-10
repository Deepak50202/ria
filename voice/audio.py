"""Microphone and speaker helpers built on the sounddevice library.

Audio is just a list of numbers (samples). At 16,000 samples per second,
one second of speech is 16,000 numbers. We use int16 (whole numbers from
-32768 to 32767) because that is what microphones produce, and convert to
float32 (-1.0 to 1.0) when a model wants that instead.
"""
import numpy as np
import sounddevice as sd


def int16_to_float32(audio: np.ndarray) -> np.ndarray:
    return audio.astype(np.float32) / 32768.0


def play(audio: np.ndarray, sample_rate: int) -> None:
    """Play audio through the default speaker and wait until it finishes."""
    sd.play(audio, sample_rate)
    sd.wait()


def beep(sample_rate: int = 16000, freq: float = 880.0, seconds: float = 0.12) -> None:
    """A short tone so you know RIA is listening."""
    t = np.linspace(0, seconds, int(sample_rate * seconds), endpoint=False)
    tone = (0.2 * np.sin(2 * np.pi * freq * t)).astype(np.float32)
    play(tone, sample_rate)


def open_mic(sample_rate: int, block_size: int) -> sd.InputStream:
    """Open the default microphone: mono, 16-bit, `block_size` samples per read."""
    return sd.InputStream(
        samplerate=sample_rate, channels=1, dtype="int16", blocksize=block_size
    )

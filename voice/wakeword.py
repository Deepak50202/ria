"""Two ways to start a conversation: press Enter, or say a wake word.

The wake word detector reads the mic in 80 ms chunks (1280 samples) and
asks a small neural network "how likely is it that this was the wake
word?" Nothing is saved: every chunk is thrown away after scoring. That is
data minimization, and it's why RIA isn't recording your day.
"""
import numpy as np

from voice.audio import open_mic

CHUNK = 1280  # 80 ms at 16 kHz, the size openWakeWord is designed for


class EnterTrigger:
    """Push-to-talk: the simplest trigger, good for development."""

    def wait(self) -> None:
        input("\nPress Enter and speak... ")


class WakeWordTrigger:
    def __init__(self, model_name: str, threshold: float, sample_rate: int = 16000):
        import openwakeword
        from openwakeword.model import Model

        # Downloads the small model files the first time (a few MB).
        openwakeword.utils.download_models([model_name])
        # "onnx" works on Windows and Mac; the default ("tflite") is Linux-only.
        self.model = Model(wakeword_models=[model_name], inference_framework="onnx")
        self.threshold = threshold
        self.sample_rate = sample_rate

    def wait(self) -> None:
        print("\nListening for the wake word...")
        self.model.reset()
        with open_mic(self.sample_rate, CHUNK) as mic:
            while True:
                chunk, _ = mic.read(CHUNK)
                scores = self.model.predict(np.squeeze(chunk))
                if max(scores.values()) >= self.threshold:
                    return

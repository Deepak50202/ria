"""The name RIA should be spoken and transcribed correctly."""
from voice.stt import fix_name
from voice.tts import fix_pronunciation


def test_tts_says_ria_as_a_name():
    assert fix_pronunciation("RIA is ready.") == "Ria is ready."
    assert fix_pronunciation("TRIAGE stays as is") == "TRIAGE stays as is"


def test_stt_fixes_misheard_name():
    assert fix_name("Hey Oria, any open ports?") == "Hey RIA, any open ports?"
    assert fix_name("rhea are you there") == "RIA are you there"
    assert fix_name("Victoria is fine") == "Victoria is fine"

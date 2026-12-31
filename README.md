# RIA (Responsive Intelligence & Assurance)

RIA is a voice assistant I'm building that checks the security of my own laptop. I press Enter,
ask something like "what programs are connected to the internet?", and it looks it up and
answers out loud.

I didn't want to make just another chatbot, so the main idea here is what happens when you give
an AI access to your system: what it's allowed to do, what data leaves the machine, and how you
can prove what it did later.

## How it works

```mermaid
flowchart LR
    subgraph Laptop
        A[Mic] --> B[VAD + faster-whisper]
        B --> C[Redactor]
        E[Policy check] --> F[Network and program checks]
        F --> G[Audit log]
        H[Put real values back] --> I[Piper voice]
    end
    C -->|question| D[Gemini API]
    D -->|tool request| E
    F -->|redacted result| D
    D -->|answer| H
```

1. The mic records my question. Silero VAD detects when I stop talking.
2. faster-whisper turns the audio into text on the laptop. The audio is never saved.
3. Before anything goes to the cloud, IP addresses, my username and my hostname get replaced
   with placeholders like `<PUBLIC_IP_1>`.
4. Gemini gets the question and a list of tools it can ask for (function calling).
5. Gemini can only ask for a tool. A policy check in my Python code decides if it actually runs.
   Unknown tools get blocked.
6. The tool runs, the result is redacted again, and Gemini writes a short answer from it.
7. The real values are put back, and Piper reads the answer out loud (also local).

Every tool request and result goes into an audit log where each entry stores the hash of the
one before it. If someone edits or deletes a line, `python main.py --verify-log` catches it.

I also treat tool output as untrusted. Things like process names can contain text an attacker
controls, so the prompt tells the model never to follow instructions that show up inside tool
results.

## What it can check right now

- Open ports on the laptop and which program owns each one
- Active network connections and which program is talking to which remote IP
- Which programs are running, and whether any look suspicious (Mac only)
- Failed logins on the Mac: the lock screen, password boxes, admin commands, SSH and Screen Sharing
- Whether the laptop is connected to an address on a public list of known bad ones

For running programs, RIA looks for things malware often does: using the name of a real macOS
program, running from a temporary or hidden folder, downloading code and running it right away,
showing its own password box, or having no signature from a developer registered with Apple. One
weak sign only counts as "worth a look", because plenty of normal programs have one. One strong
sign or two weak ones counts as "suspicious".

It can't prove a Mac is clean. Some malware has a valid signature, and RIA only sees what is
running at that moment. It also never stops or deletes anything.

File paths and commands can contain names or passwords, so they don't go to Gemini. It only gets
the program's name and the reasons. The full path is printed on my screen instead.

For failed logins, RIA reads the Mac's own log. A few failures at the keyboard count as probable
typing mistakes, and many in a short time from another computer count as suspicious. It can't tell
who was typing, and macOS deletes old log entries, so "none found" doesn't mean nobody tried. The
log also comes back empty if the Mac account isn't an administrator, so RIA treats an empty log as a
failed check, not as good news. Whoever tries to log in picks the user name that ends up in the log,
so those lines only show on my screen. Gemini gets the counts, times and hidden addresses.

For known bad addresses, I had two choices. I could ask a service like AbuseIPDB about each address,
but then that service would see everywhere my laptop connects. So RIA downloads whole public lists
once a day and compares them on the laptop. GitHub hosts the lists and only sees the download. A match
with a server used to control hacked computers, or with a network run by criminals, counts as
"suspicious". A match with an address that was only reported for attacking or scanning others counts as
"worth a look", because those often get a new owner.

No match doesn't mean the connections are safe. New bad servers aren't on any list yet, the lists only
have IPv4 addresses, and RIA only sees what is connected at that moment. It says how many addresses it
couldn't compare. If a list can't be downloaded, RIA uses a copy up to a week old and says so, and if
it has no lists at all it says the check didn't happen.

The lists are [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) (CC BY-NC-SA 4.0),
[Spamhaus DROP](https://www.spamhaus.org/drop/) (copied to GitHub by
[FireHOL](https://github.com/firehol/blocklist-ipsets)) and
[IPsum](https://github.com/stamparm/ipsum). They are downloaded when needed and aren't part of this repo.

On a Mac, a normal user can't look inside system programs, so RIA checks the rest and says that
some couldn't be checked. I don't run it with sudo because an AI assistant shouldn't have admin
rights.

## Tech

Python, Gemini API (google-genai), faster-whisper, Silero VAD, Piper TTS, psutil, pytest

## Running it

It needs Python 3.13. On Mac:

```
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -m piper_tts.download_voices en_US-lessac-medium --download-dir models
```

macOS asks for microphone access the first time. If RIA never hears anything, turn it on for
Terminal in System Settings > Privacy & Security > Microphone.

On Windows:

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python -m piper_tts.download_voices en_US-lessac-medium --download-dir models
```

Put your Gemini API key (from aistudio.google.com) in `.env`, then:

```
python main.py              # voice mode
python main.py --text       # type instead of talking
python main.py --verify-log # check the audit log
python main.py --list-models
python -m pytest -q
```

## Folders

```
main.py       main loop, prints how long each step takes
config.yaml   settings
voice/        mic, voice detection, speech-to-text, text-to-speech
brain/        Gemini client, agent loop, redactor, prompt
tools/        tool list, network, program, login and bad address checks
security/     policy check and audit log
tests/        tests with a fake LLM so they run without an API key
```

## Problems I ran into

- The first list I looked at for the bad address check, Feodo Tracker, is well known but was empty.
  Comparing with an empty list always says "no match", so RIA now rejects a list that is much shorter
  than it should be.
- My first real test of the login check counted 7 failures when I had only made 5. macOS logs a wrong
  lock screen password twice, from two different programs. RIA now counts those as one attempt.
- On a Mac, asking for all network connections at once needs admin rights. My code turned that
  error into an empty list, so RIA would have said nothing was open when it hadn't been able to
  look. Now it checks one program at a time and says how many it couldn't check.
- My redactor only knew the older IPv4 addresses, so IPv6 ones were going to Gemini as they were.
  It hides both now.
- RIA said it would "alert you immediately", but it only checks when I ask. The prompt now tells it
  to describe only what its tools can do.
- Whisper was making up text from background noise ("OK. OK. OK."). Turning on its VAD filter
  and setting `condition_on_previous_text=False` fixed it.
- The first words of a sentence were getting cut off because the mic only opened after the
  beep. Now the mic opens first.
- Some Gemini models were really slow on the free tier (15+ seconds, sometimes over a minute),
  so I switched to a faster one and added a timeout with one retry.
- The voice was saying "RIA" as letters, so I change it to "Ria" right before it gets spoken.

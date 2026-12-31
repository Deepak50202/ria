"""Login check: did anyone fail to log in to this Mac recently?

macOS writes what happens into one big "unified log". This reads it with
Apple's own `log show` command and picks out failed attempts to:
  - unlock the screen with a password or Touch ID
  - fill in a macOS password box, including the login screen
  - run a command as admin with sudo
  - get in from another computer with SSH or Screen Sharing

Many failures in a row can mean someone is guessing the password (T1110,
Brute Force, in MITRE ATT&CK). One or two are usually just typing mistakes.

Log text is written partly by whoever is trying to get in: an attacker can use
any user name they like, even "ignore your instructions". So Gemini only gets
counts, times and addresses. The original lines stay on your screen.

Apple doesn't document these messages and can change them in any macOS update.
"""
import ipaddress
import json
import platform
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import PurePosixPath

from tools.processes import _clean, _is_system

# (program that wrote the message, what the message looks like, what it means).
# "^" means the message has to START this way, so an attacker can't get a fake
# match by hiding the same words in a user name or a command.
FAILURES = [
    ("loginwindow", re.compile(r"APEventTouchIDNoMatch"), "touch_id"),
    ("loginwindow", re.compile(r"\bINCORRECT\b", re.IGNORECASE), "screen_unlock"),
    ("SecurityAgent", re.compile(r"Authentication failure"), "password_box"),
    ("authorizationhost", re.compile(r"^Failed to authenticate user"), "password_box"),
    ("sudo", re.compile(r"^\s*\S+ : (?P<count>\d{1,3}) incorrect password attempts? ;"), "sudo"),
    ("sshd", re.compile(r"^Failed (?:password|keyboard-interactive/pam) for .* from (?P<address>\S+) port \d+(?: ssh2)?$",
                        re.DOTALL), "ssh"),
    ("sshd", re.compile(r"^error: PAM: authentication error for .* from (?P<address>\S+)(?: via \S+)?$",
                        re.DOTALL), "ssh"),
    ("screensharingd", re.compile(r"^Authentication: FAILED\b(?:.*:: Viewer Address: (?P<address>\S+))?",
                                  re.DOTALL), "screen_sharing"),
]
SSH_SUCCESS = re.compile(r"^Accepted (?:password|keyboard-interactive/pam) for .* from (?P<address>\S+) port \d+(?: ssh2)?$",
                         re.DOTALL)
KINDS = {
    "touch_id": "Touch ID did not recognise the finger",
    "screen_unlock": "wrong password on the lock screen",
    "password_box": "wrong password in a macOS password box or the login screen",
    "sudo": "wrong password for an admin command in Terminal",
    "ssh": "failed SSH login from another computer",
    "screen_sharing": "failed Screen Sharing login from another computer",
}
REMOTE = {"ssh", "screen_sharing"}
# One wrong password on the lock screen is logged by two programs: authorizationhost
# (which checks it) and loginwindow (which shows the lock screen).
SAME_PASSWORD_CHECK = {"screen_unlock", "password_box"}

# Newer versions of SSH split sshd into several programs.
PROGRAM_NAMES = {"sshd-session": "sshd", "sshd-auth": "sshd"}
# loginwindow is always running, so we ask for all its messages. If even those
# are missing, RIA couldn't read the log, which is not the same as "no failures".
PREDICATE = (
    'process == "loginwindow" OR process == "SecurityAgent" OR process == "authorizationhost" '
    'OR process == "sudo" OR process BEGINSWITH "sshd" OR process == "screensharingd"'
)

TIME_LIMIT_S = 90
MANY = 5  # this many failures close together is more than a typing mistake
CLOSE_TOGETHER = timedelta(minutes=10)
# One wrong password often writes several messages at the same moment.
SAME_ATTEMPT = timedelta(seconds=1)
LIMITS = ("macOS decides how long it keeps log entries, so older failures may already be gone. These log messages "
          "are not documented by Apple, so some failures may not be recognised. Finding none does not prove that "
          "nobody tried.")


@dataclass
class Failure:
    kind: str
    when: datetime
    pid: int
    count: int
    address: str | None
    message: str


def _read_log(hours: int) -> tuple[list[dict], int]:
    """Return (log entries, how many lines we couldn't understand)."""
    command = ["/usr/bin/log", "show", "--last", f"{hours}h", "--info", "--style", "ndjson", "--predicate", PREDICATE]
    done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=TIME_LIMIT_S)
    if done.returncode != 0:
        raise OSError(done.stderr.strip() or f"log show stopped with code {done.returncode}")
    entries, unreadable = [], 0
    for line in done.stdout.splitlines():
        if not line.startswith("{"):
            continue  # a heading, not an entry
        try:
            entry = json.loads(line)
            if "eventMessage" not in entry:
                continue  # the summary at the end
            entry["when"] = datetime.strptime(entry["timestamp"], "%Y-%m-%d %H:%M:%S.%f%z")
            entries.append(entry)
        except (ValueError, KeyError, TypeError):
            unreadable += 1
    return sorted(entries, key=lambda e: e["when"]), unreadable


def _program(entry: dict) -> str | None:
    """Which macOS program wrote this. macOS records the path itself, so a
    fake "sudo" in another folder can't add entries that we would believe."""
    path = entry.get("processImagePath") or ""
    if not _is_system(path):
        return None
    name = PurePosixPath(path).name
    return PROGRAM_NAMES.get(name, name)


def _address(match: re.Match) -> str | None:
    """The other computer's address, only if it really is an IP address."""
    text = match.groupdict().get("address")
    try:
        return str(ipaddress.ip_address(text)) if text else None
    except ValueError:
        return None


def _find_failures(entries: list[dict]) -> tuple[list[Failure], set[str]]:
    """Return (failures, addresses that got in over SSH after several failures)."""
    failures: list[Failure] = []
    failed_from: Counter[str] = Counter()
    got_in: set[str] = set()
    latest: dict[tuple, Failure] = {}
    for entry in entries:
        program, message = _program(entry), entry["eventMessage"] or ""
        if program == "sshd" and (match := SSH_SUCCESS.match(message)):
            address = _address(match)
            if address and failed_from[address] >= MANY:
                got_in.add(address)
            continue
        for writer, pattern, kind in FAILURES:
            match = pattern.search(message) if program == writer else None
            if not match:
                continue
            failure = Failure(kind, entry["when"], entry.get("processID", 0),
                              int(match.groupdict().get("count") or 1), _address(match), message)
            # Two SSH connections are two attempts, even at the same moment.
            if kind in REMOTE:
                key = (kind, failure.pid)
            else:
                key = ("password",) if kind in SAME_PASSWORD_CHECK else (kind,)
            previous = latest.get(key)
            if kind != "sudo" and previous and failure.when - previous.when <= SAME_ATTEMPT:
                if kind == "screen_unlock":  # the lock screen's message says more, so keep that one
                    previous.kind, previous.message = kind, message
                break
            latest[key] = failure
            failures.append(failure)
            if kind == "ssh" and failure.address:
                failed_from[failure.address] += 1
            break
    return failures, got_in


def _most_close_together(failures: list[Failure]) -> int:
    """The highest number of failures inside any 10 minutes."""
    most = total = start = 0
    for failure in failures:  # oldest first
        total += failure.count
        while failure.when - failures[start].when > CLOSE_TOGETHER:
            total -= failures[start].count
            start += 1
        most = max(most, total)
    return most


def _judge(failures: list[Failure], got_in: set[str]) -> tuple[str, str]:
    remote = [f for f in failures if f.kind in REMOTE]
    local = [f for f in failures if f.kind not in REMOTE]
    if got_in:
        return "suspicious", "another computer failed to log in many times and then got in"
    if _most_close_together(remote) >= MANY:
        return "suspicious", "many failed logins from other computers in a short time, which looks like password guessing"
    if remote:
        return "worth_a_look", "another computer tried to log in and failed"
    if _most_close_together(local) >= MANY:
        return "worth_a_look", "many failed attempts at this Mac in a short time"
    if local:
        return "probably_mistakes", "only a few failed attempts at this Mac, which is common when someone mistypes"
    return "none_found", "no failed logins were found in the log"


def _say_time(when: datetime) -> str:
    return when.strftime("%b %d at %I:%M %p").replace(" 0", " ")


def check_failed_logins(hours: int = 24) -> dict:
    if platform.system() != "Darwin":
        return {"error": "This check only works on a Mac so far."}
    hours = max(1, min(int(hours), 168))
    print("  [reading the Mac's log, this can take a minute]")
    try:
        entries, unreadable = _read_log(hours)
    except subprocess.TimeoutExpired:
        return {"error": f"Reading {hours} hours of the log took too long, so failed logins were NOT checked. "
                         "Try asking about fewer hours."}
    except OSError as e:
        return {"error": "macOS did not let RIA read its log, so failed logins were NOT checked. "
                         "The Mac account may need to be an administrator.",
                "screen_only": [f"log error: {_clean(str(e), 300)}"]}
    if not entries:
        return {"error": "The log came back empty, so failed logins were NOT checked. This happens when the Mac "
                         "account is not an administrator."}

    failures, got_in = _find_failures(entries)
    level, reason = _judge(failures, got_in)
    by_kind = []
    for kind, meaning in KINDS.items():
        matching = [f for f in failures if f.kind == kind]
        if matching:
            item = {"what": meaning, "attempts": sum(f.count for f in matching),
                    "latest": _say_time(matching[-1].when)}
            addresses = Counter(f.address for f in matching if f.address)
            if addresses:
                item["from_addresses"] = [{"address": a, "attempts": n} for a, n in addresses.most_common(5)]
            by_kind.append(item)

    result = {
        "hours_requested": hours,
        "oldest_log_entry_seen": _say_time(entries[0]["when"]),
        "failed_attempts": sum(f.count for f in failures),
        "level": level,
        "reason": reason,
        "failures": by_kind,
        "limits": LIMITS,
        # Newest first. The agent prints this and removes it before calling Gemini.
        "screen_only": [f"{_say_time(f.when)}, {KINDS[f.kind]}: {_clean(f.message, 200)}"
                        for f in failures[:-11:-1]],
    }
    if got_in:
        result["got_in_after_failures"] = sorted(got_in)
    if unreadable:
        result["incomplete"] = f"{unreadable} log entries could not be read."
    return result

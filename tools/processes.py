"""Program check: what is running on this Mac, and does any of it look suspicious?

RIA doesn't have a list of known viruses. It looks for the tricks malware uses
to hide or to fool you (the codes are from MITRE ATT&CK, a public catalog of
real attacker techniques):
  - using the name of a real macOS program (T1036.005)
  - running from a temporary or hidden folder (T1564.001)
  - a shell command that downloads code and runs it immediately (T1059.004)
  - a fake password box (T1056.002)
  - no valid signature from a developer registered with Apple

Some signs are strong and some are weak. One weak sign is common for harmless
programs, so it only means "worth_a_look". One strong sign, or two weak ones
together, means "suspicious".

Everything here is read-only. RIA never stops or deletes a program.
"""
import platform
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import PurePosixPath

import psutil

# macOS protects these folders, even from an admin (System Integrity
# Protection), so malware can't normally put a program here.
SYSTEM_FOLDERS = ("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/")
# These sit inside the folders above but are NOT protected.
NOT_PROTECTED = ("/usr/local/", "/System/Volumes/Data/")

TEMP_FOLDERS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
                "/var/folders/", "/private/var/folders/")
# Homebrew programs are normally not signed by a registered developer.
HOMEBREW_FOLDERS = ("/opt/homebrew/", "/usr/local/Cellar/")
# Hidden folders that programming tools really use. A program in one of these
# still gets its signature checked.
COMMON_HIDDEN_FOLDERS = {".venv", ".vscode", ".cursor", ".pyenv", ".nvm", ".npm", ".cargo",
                         ".rustup", ".local", ".docker", ".claude"}

# macOS programs that malware likes to copy the name of.
MACOS_NAMES = {
    "launchd", "kernel_task", "windowserver", "loginwindow", "finder", "dock", "systemuiserver",
    "controlcenter", "spotlight", "cfprefsd", "distnoted", "trustd", "securityd", "securityagent",
    "coreaudiod", "bluetoothd", "locationd", "powerd", "syslogd", "nsurlsessiond", "softwareupdated",
    "usereventagent", "mds", "mds_stores", "mdworker", "mdworker_shared", "xprotect",
}

# Programs that run other people's scripts. For these the program itself is
# fine, so what matters is what it was told to run.
SCRIPT_RUNNER = re.compile(r"^(sh|bash|zsh|dash|osascript|perl|ruby|node|python[\d.]*)$", re.IGNORECASE)
RUN_IT = r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:sh|bash|zsh|dash|osascript|python[\d.]*)\b"
BAD_COMMANDS = [
    (re.compile(r"\b(?:curl|wget)\b.*" + RUN_IT, re.DOTALL), "downloads code from the internet and runs it immediately"),
    (re.compile(r"\bbase64\s+(?:-d|--decode)\b.*" + RUN_IT, re.DOTALL | re.IGNORECASE), "decodes a hidden script and runs it"),
    (re.compile(r"/dev/tcp/"), "may be giving another computer control of this one"),
    (re.compile(r"\bhidden answer\b", re.IGNORECASE), "shows its own password box, which can be used to steal a password"),
]

SIGNATURE_REASONS = {
    "unsigned": "it is not signed by any developer",
    "unregistered": "its signature is not from a developer registered with Apple",
    "broken": "its file does not match its signature (this can also happen right after an update)",
}

MAX_FINDINGS = 10
SIGNATURE_TIME_LIMIT_S = 15  # for all signature checks together
LIMITS = ("These checks look for common warning signs. Finding none does not prove the Mac is clean, "
          "because some malware is signed and well hidden. A warning sign does not prove a program is malware.")


@dataclass
class Program:
    """One program file. Several running copies count as one program."""
    name: str
    path: str
    pids: list[int] = field(default_factory=list)
    strong: list[str] = field(default_factory=list)
    weak: list[str] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)  # flagged scripts and commands, only shown on screen

    def add(self, signs: list[str], reason: str) -> None:
        if reason not in signs:
            signs.append(reason)

    @property
    def level(self) -> str | None:
        if self.strong or len(self.weak) >= 2:
            return "suspicious"
        return "worth_a_look" if self.weak else None


def _clean(text: str, limit: int) -> str:
    """Attackers choose their file names, so drop control characters and cut long ones."""
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


def _is_system(path: str) -> bool:
    return path.startswith(SYSTEM_FOLDERS) and not path.startswith(NOT_PROTECTED)


def _location_reason(path: str) -> str | None:
    """Explains what is unusual about where a file is, or None if nothing is."""
    parts = PurePosixPath(path).parts
    if "AppTranslocation" in parts:  # macOS does this to apps opened from Downloads
        return "it was opened straight from a download instead of being installed"
    if path.startswith(TEMP_FOLDERS):
        return "it runs from a temporary folder"
    if any(p.startswith(".") and p.lower() not in COMMON_HIDDEN_FOLDERS for p in parts):
        return "its file or folder is hidden"
    if path.startswith("/Users/Shared/"):
        return "it runs from the folder shared by all users"
    if path.startswith("/Users/") and len(parts) > 3 and parts[3] == "Downloads":
        return "it runs from the Downloads folder"
    if path.startswith("/Volumes/"):
        return "it runs from a disk image or external drive"
    return None


def _script_path(cmdline: list[str]) -> str | None:
    """The script in a command like ["bash", "-x", "/tmp/a.sh"], if there is one."""
    for arg in cmdline[1:]:
        if arg in ("-c", "-e", "-m"):
            return None  # what follows is code or a module name, not a file
        if not arg.startswith("-"):
            return arg if arg.startswith("/") else None
    return None


def _signature(path: str, deadline: float) -> str:
    """Ask macOS's own codesign tool who signed a program.

    Returns ok, unregistered, unsigned, broken, revoked or unknown.
    """
    time_left = min(5, deadline - time.monotonic())
    if time_left <= 0:
        return "unknown"
    # "anchor apple generic" = the signature leads back to Apple: either Apple
    # made it, or Apple gave the developer their certificate. We skip the app's
    # images and other resources, because checking them takes much longer.
    command = ["/usr/bin/codesign", "--verify", "--ignore-resources", "-R=anchor apple generic", path]
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=time_left)
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    if done.returncode == 0:
        return "ok"
    if done.returncode == 3:  # valid signature, but it doesn't lead back to Apple
        return "unregistered"
    # The file path is in the message too, so remove it before reading the message.
    message = done.stderr.replace(path, "").lower()
    if "revoked" in message:
        return "revoked"
    if "not signed at all" in message:
        return "unsigned"
    if "invalid signature" in message or "modified" in message:
        return "broken"
    return "unknown"


def _scan() -> tuple[list[Program], int, int]:
    """Return (programs, how many processes are running, how many we couldn't look at properly)."""
    programs: dict[str, Program] = {}
    running = 0
    not_checked = 0
    for pid in psutil.pids():
        if pid == 0:  # kernel_task, the core of macOS itself; it has no file
            continue
        try:
            process = psutil.Process(pid)
            name = process.name()
            path = process.exe()
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue  # it closed while we were looking
        except psutil.AccessDenied:
            running += 1
            not_checked += 1
            continue
        running += 1
        if not path:  # its file is gone, or macOS won't say where it is
            not_checked += 1
            continue
        program = programs.setdefault(path, Program(name=PurePosixPath(path).name or name, path=path))
        program.pids.append(pid)

        if SCRIPT_RUNNER.match(program.name):
            try:
                cmdline = process.cmdline()
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                not_checked += 1  # we know the program but not what it was told to do
                continue
            command = " ".join(cmdline)
            for pattern, reason in BAD_COMMANDS:
                if pattern.search(command):
                    program.add(program.strong, f"it {reason}")
                    program.add(program.ran, command)
            script = _script_path(cmdline)
            if script and _location_reason(script):
                program.add(program.weak, "it is running a script from a temporary, hidden or download folder")
                program.add(program.ran, script)
    return list(programs.values()), running, not_checked


def _judge(program: Program, signature: str) -> None:
    """Add warning signs based on the program's name, location and signature."""
    name = program.name.lower()
    if name in MACOS_NAMES or (name.startswith("com.apple.") and signature not in ("ok", "unknown")):
        program.add(program.strong, "it uses the name of a macOS program but is not in a macOS folder")
    if signature == "revoked":
        program.add(program.strong, "Apple cancelled its developer's certificate")
    location = _location_reason(program.path)
    if location:
        program.add(program.weak, location)
    if signature in SIGNATURE_REASONS and not program.path.startswith(HOMEBREW_FOLDERS):
        program.add(program.weak, SIGNATURE_REASONS[signature])


def _not_a_mac() -> dict | None:
    if platform.system() != "Darwin":
        return {"error": "This check only works on a Mac so far."}
    return None


def check_suspicious_programs() -> dict:
    if error := _not_a_mac():
        return error
    programs, running, not_checked = _scan()

    # System programs are protected by macOS, so only the others need these checks.
    others = [p for p in programs if not _is_system(p.path)]
    deadline = time.monotonic() + SIGNATURE_TIME_LIMIT_S
    with ThreadPoolExecutor(max_workers=8) as pool:  # 8 at a time, so you don't wait long
        signatures = list(pool.map(lambda p: _signature(p.path, deadline), others))
    for program, signature in zip(others, signatures):
        _judge(program, signature)

    flagged = [p for p in programs if p.level]
    flagged.sort(key=lambda p: (p.level != "suspicious", -len(p.strong), p.name.lower()))
    unknown_signatures = signatures.count("unknown")

    result = {
        "running": running,
        "suspicious": sum(p.level == "suspicious" for p in flagged),
        "worth_a_look": sum(p.level == "worth_a_look" for p in flagged),
        # No file paths or command lines here: they can contain names, folder
        # names or passwords, and this part goes to Gemini.
        "findings": [
            {"program": _clean(p.name, 60), "level": p.level, "reasons": p.strong + p.weak}
            for p in flagged[:MAX_FINDINGS]
        ],
        "limits": LIMITS,
        # The agent prints this on your screen and removes it before calling Gemini.
        "screen_only": [
            f"{p.level.replace('_', ' ')}: {_clean(p.path, 300)} (process {', '.join(map(str, p.pids[:5]))})"
            + "".join(f" running: {_clean(item, 200)}" for item in p.ran[:3])
            for p in flagged
        ],
    }
    gaps = []
    if not_checked:
        gaps.append(f"{not_checked} running programs could not be fully checked without admin rights "
                    "or because their file is gone")
    if unknown_signatures:
        gaps.append(f"the signature of {unknown_signatures} programs could not be checked")
    if gaps:
        result["incomplete"] = "; ".join(gaps) + "."
    return result


def list_running_programs(limit: int = 40) -> dict:
    if error := _not_a_mac():
        return error
    programs, running, not_checked = _scan()
    names = set()
    for program in programs:
        if _is_system(program.path):
            continue
        # Chrome alone runs many helpers, so show "Google Chrome" once.
        app = next((part[:-4] for part in PurePosixPath(program.path).parts if part.endswith(".app")), None)
        names.add(_clean(app or program.name, 60))
    limit = max(1, min(int(limit), 100))
    result = {
        "running": running,
        "programs_not_part_of_macos": len(names),
        "names": sorted(names, key=str.lower)[:limit],
    }
    if not_checked:
        result["incomplete"] = f"{not_checked} running programs could not be fully checked without admin rights."
    return result

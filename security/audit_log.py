"""Tamper-evident audit log using a hash chain.

Every entry stores the SHA-256 hash of the entry before it. If anyone
edits or deletes an old line, every hash after it stops matching, and
verify() tells you exactly where. This protects integrity and supports
non-repudiation (proof of what happened and when).
"""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64  # the "previous hash" for the very first entry


def _hash(entry: dict) -> str:
    # sort_keys makes the JSON identical every time, so the hash is stable
    data = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = None
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        return json.loads(last)["hash"] if last else GENESIS

    def append(self, event: str, **details) -> dict:
        entry = {
            "time": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "details": details,
            "prev_hash": self._last_hash(),
        }
        entry["hash"] = _hash(entry)  # hash covers everything above, incl. prev_hash
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def verify(self) -> tuple[bool, str]:
        if not self.path.exists():
            return True, "log is empty"
        prev = GENESIS
        with open(self.path, encoding="utf-8") as f:
            for n, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                entry = json.loads(line)
                stored = entry.pop("hash")
                if entry["prev_hash"] != prev:
                    return False, f"chain broken at line {n} (an entry was removed or reordered)"
                if _hash(entry) != stored:
                    return False, f"line {n} was modified"
                prev = stored
        return True, "all entries intact"

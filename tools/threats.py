"""Known bad address check: is this Mac talking to an address on a public threat list?

Two ways to do this:
  - ask a service like AbuseIPDB about each address. That needs an account, and
    the service gets a list of everywhere this Mac connects.
  - download the whole list of bad addresses and compare here.
RIA does the second one. GitHub, which hosts the lists, only sees that someone
downloaded a public file. The addresses this Mac talks to are never sent to it.

Security angle: malware usually has to contact its owner's server for orders or
to send stolen data (a command-and-control, or C2, server; T1071 in MITRE ATT&CK).
Comparing connections with lists like these is called IOC matching. An IOC is an
"indicator of compromise", a clue that something may be infected.

The lists come from the internet, so they are untrusted too. RIA only accepts
lines that are real public addresses, and rejects a list that looks broken.
"""
import ipaddress
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from tools.network import _connections, _process_name
from tools.processes import _clean

CACHE = Path(__file__).resolve().parent.parent / "cache"
RAW = "https://raw.githubusercontent.com/"


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    level: str
    meaning: str
    fewest: int  # a real copy is never shorter than this, so a shorter one is broken


SOURCES = [
    Source("C2IntelFeeds", RAW + "drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv", "suspicious",
           "a server seen in the last 30 days running a tool that attackers use to control infected computers", 50),
    # Spamhaus's own list, copied to GitHub by the FireHOL project.
    Source("Spamhaus DROP", RAW + "firehol/blocklist-ipsets/master/spamhaus_drop.netset", "suspicious",
           "part of a network run by criminals or spammers", 500),
    # Mostly computers that attack others. Many are rented cloud servers that get
    # a new, innocent owner later, so a match here is a weaker sign.
    Source("IPsum", RAW + "stamparm/ipsum/master/levels/3.txt", "worth_a_look",
           "reported for attacks or scanning by at least 3 public lists", 3000),
]

DAY = 24 * 60 * 60
REFRESH_AFTER_S = DAY  # the lists change about once a day
TOO_OLD_S = 7 * DAY  # bad addresses change quickly, so an older copy is no use
TIME_LIMIT_S = 15
MAX_BYTES = 5_000_000
MAX_MATCHES = 10
LIMITS = ("This compares the connections open at this moment with public lists. New bad servers are not on any list "
          "yet, malware can hide behind normal websites, and a VPN hides the real addresses. Finding no match does "
          "not prove the Mac is clean. A match can also be wrong, because addresses get new owners.")


@dataclass
class ThreatList:
    source: Source
    singles: set = field(default_factory=set)  # one address, quick to look up
    ranges: list = field(default_factory=list)  # whole networks, like 1.10.16.0/20

    def __contains__(self, address) -> bool:
        return address in self.singles or any(address in network for network in self.ranges)


def _parse(source: Source, text: str) -> ThreatList:
    """Turn a downloaded file into addresses. Raises ValueError if it looks broken."""
    found = ThreatList(source)
    bad_lines = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(line.split(",")[0].strip())
        except ValueError:
            bad_lines += 1
            continue
        # A wrong line like 0.0.0.0/0 would make every address look bad.
        if network.prefixlen < 8 or not network.is_global:
            bad_lines += 1
        elif network.num_addresses == 1:
            found.singles.add(network.network_address)
        else:
            found.ranges.append(network)
    good_lines = len(found.singles) + len(found.ranges)
    if good_lines < source.fewest or bad_lines > good_lines / 100:
        raise ValueError(f"{source.name} looks broken: {good_lines} good lines, {bad_lines} bad ones")
    return found


def _download(url: str) -> str:
    data = b""
    deadline = time.monotonic() + TIME_LIMIT_S
    with httpx.stream("GET", url, timeout=TIME_LIMIT_S) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes():
            data += chunk
            if len(data) > MAX_BYTES or time.monotonic() > deadline:
                raise ValueError("the list was too big or too slow to download")
    return data.decode("utf-8", errors="replace")


def _read_saved(source: Source, file: Path) -> tuple[ThreatList | None, float]:
    """Return (the saved copy, its age in seconds), or (None, 0) if there is no usable one."""
    try:
        age = max(0.0, time.time() - file.stat().st_mtime)
        return (_parse(source, file.read_text(encoding="utf-8")), age) if age < TOO_OLD_S else (None, 0)
    except (OSError, ValueError):
        return None, 0


def _load_lists() -> tuple[list[ThreatList], list[str], list[str]]:
    """Return (lists we can use, what is missing or old, error details for the screen)."""
    lists, gaps, errors = [], [], []
    announced = False
    for source in SOURCES:
        file = CACHE / f"{source.name.replace(' ', '_').lower()}.txt"
        saved, age = _read_saved(source, file)
        if saved and age < REFRESH_AFTER_S:
            lists.append(saved)
            continue
        if not announced:
            print("  [downloading public lists of bad addresses from GitHub; your own connections are not sent]")
            announced = True
        try:
            text = _download(source.url)
            fresh = _parse(source, text)
        except (httpx.HTTPError, ValueError) as e:
            errors.append(f"{source.name}: {_clean(str(e) or type(e).__name__, 200)}")
            if saved:
                lists.append(saved)
                gaps.append(f"the {source.name} list could not be updated, so a copy from {age / DAY:.0f} day(s) ago was used")
            else:
                gaps.append(f"the {source.name} list could not be downloaded, so it was not used")
            continue
        lists.append(fresh)
        try:
            CACHE.mkdir(exist_ok=True)
            # Write a second file, then swap it in, so a crash can't leave half a list.
            unfinished = file.with_suffix(".tmp")
            unfinished.write_text(text, encoding="utf-8")
            os.replace(unfinished, file)
        except OSError as e:
            errors.append(f"could not save the {source.name} list: {_clean(str(e), 200)}")
    return lists, gaps, errors


def _public_address(text: str):
    """The address if it is out on the internet, or None for this Mac and the home network."""
    try:
        address = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return None
    # ::ffff:8.8.8.8 is the IPv4 address 8.8.8.8 written the IPv6 way.
    address = getattr(address, "ipv4_mapped", None) or address
    return address if address.is_global and not address.is_multicast else None


def check_known_bad_addresses() -> dict:
    lists, gaps, errors = _load_lists()
    if not lists:
        return {"error": "None of the lists of bad addresses could be downloaded, so connections were NOT checked. "
                         "Check the internet connection and try again.",
                "screen_only": errors}

    connections, not_checked = _connections()
    programs: dict = {}  # address -> names of the programs using it
    for connection, pid in connections:
        address = _public_address(connection.raddr.ip) if connection.raddr else None
        if address:
            programs.setdefault(address, set()).add(_clean(_process_name(pid), 60))
    # These lists only contain IPv4 addresses. "Not on the list" would mean
    # nothing for an IPv6 address, so count those as not checked.
    ipv4 = [a for a in programs if a.version == 4]
    ipv6_count = len(programs) - len(ipv4)

    matches = []
    for address in ipv4:
        hits = [bad.source for bad in lists if address in bad]
        if hits:
            matches.append({
                "address": str(address),
                "programs": sorted(programs[address])[:5],
                "level": "suspicious" if any(s.level == "suspicious" for s in hits) else "worth_a_look",
                "reasons": [s.meaning for s in hits],
                "lists": [s.name for s in hits],
            })
    matches.sort(key=lambda m: m["level"] != "suspicious")  # most serious first

    if not_checked:
        gaps.append(f"{not_checked} programs could not be checked without admin rights (mostly system programs)")
    if ipv6_count:
        gaps.append(f"{ipv6_count} addresses could not be compared because they are the newer IPv6 kind and these "
                    "lists only have IPv4")
    if matches:
        level = matches[0]["level"]
    else:
        level = "no_match" if ipv4 else "nothing_to_compare"
    result = {
        "level": level,
        "addresses_compared": len(ipv4),
        "matches_found": len(matches),
        "matches": matches[:MAX_MATCHES],
        "lists_used": [bad.source.name for bad in lists],
        "limits": LIMITS,
        # The agent prints this on your screen and removes it before calling Gemini.
        "screen_only": [f"{m['level'].replace('_', ' ')}: {', '.join(m['programs'])} -> {m['address']} "
                        f"(on {', '.join(m['lists'])})" for m in matches] + errors,
    }
    if gaps:
        result["incomplete"] = "; ".join(gaps) + "."
    return result

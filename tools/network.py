"""Network check: what is listening, and what is talking to the internet.

Security angle: malware often "phones home" to an attacker's server (a
command-and-control, or C2, connection; MITRE ATT&CK T1071), and an
unexpected listening port can be a backdoor. These are read-only checks.
"""
import psutil


def _process_name(pid: int | None) -> str:
    if not pid:
        return "unknown"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        # Some system processes need admin rights to inspect. RIA runs as a
        # normal user on purpose (least privilege), so we accept "unknown".
        return "unknown (access denied)"


def _connections() -> tuple[list[tuple], int]:
    """Return ([(connection, pid), ...], number of programs we couldn't check).

    Windows lets a normal user ask for every connection at once. macOS only
    allows that for an admin, so there we ask one program at a time and count
    the ones macOS won't let us look at. We don't use sudo to get around it,
    because RIA should run with as few rights as possible (least privilege).
    """
    try:
        return [(c, c.pid) for c in psutil.net_connections(kind="inet")], 0
    except psutil.AccessDenied:
        pass

    found = []
    not_checked = 0
    for pid in psutil.pids():
        try:
            found += [(c, pid) for c in psutil.Process(pid).net_connections(kind="inet")]
        except psutil.NoSuchProcess:
            continue  # the program closed while we were looking
        except psutil.AccessDenied:
            not_checked += 1
    return found, not_checked


def _warning(not_checked: int) -> dict:
    """Says when the list has gaps, so "I couldn't look" never sounds like "all clear"."""
    if not not_checked:
        return {}
    return {
        "incomplete": f"{not_checked} programs could not be checked without admin rights "
        "(mostly system programs), so this list may be missing some entries."
    }


def list_listening_ports() -> dict:
    connections, not_checked = _connections()
    ports = []
    seen = set()
    for c, pid in connections:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        key = (c.laddr.ip, c.laddr.port)
        if key in seen:
            continue
        seen.add(key)
        ports.append(
            {
                "address": c.laddr.ip,
                "port": c.laddr.port,
                # 0.0.0.0 or :: means reachable from other machines on the network
                "exposed_to_network": c.laddr.ip not in ("127.0.0.1", "::1"),
                "program": _process_name(pid),
            }
        )
    ports.sort(key=lambda p: p["port"])
    return {**_warning(not_checked), "count": len(ports), "listening_ports": ports}


def list_active_connections(limit: int = 25) -> dict:
    connections, not_checked = _connections()
    conns = []
    for c, pid in connections:
        if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
            continue
        conns.append(
            {
                "program": _process_name(pid),
                "remote_ip": c.raddr.ip,
                "remote_port": c.raddr.port,
                "local_port": c.laddr.port if c.laddr else None,
            }
        )
    limit = max(1, min(int(limit), 100))
    return {
        **_warning(not_checked),
        "total_established": len(conns),
        "shown": min(limit, len(conns)),
        "connections": conns[:limit],
    }

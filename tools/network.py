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


def _connections():
    try:
        return psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        return []


def list_listening_ports() -> dict:
    ports = []
    seen = set()
    for c in _connections():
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
                "program": _process_name(c.pid),
            }
        )
    ports.sort(key=lambda p: p["port"])
    return {"count": len(ports), "listening_ports": ports}


def list_active_connections(limit: int = 25) -> dict:
    conns = []
    for c in _connections():
        if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
            continue
        conns.append(
            {
                "program": _process_name(c.pid),
                "remote_ip": c.raddr.ip,
                "remote_port": c.raddr.port,
                "local_port": c.laddr.port if c.laddr else None,
            }
        )
    limit = max(1, min(int(limit), 100))
    return {"total_established": len(conns), "shown": min(limit, len(conns)), "connections": conns[:limit]}

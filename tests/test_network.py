from types import SimpleNamespace

import psutil
import pytest

from tools.network import list_active_connections, list_listening_ports


def test_listening_ports_shape():
    result = list_listening_ports()
    assert result["count"] == len(result["listening_ports"])


def test_connection_limit_is_respected():
    assert len(list_active_connections(limit=2)["connections"]) <= 2


class FakeProcess:
    """Acts like macOS: program 1 is ours, 2 belongs to the system, 3 just closed."""

    def __init__(self, pid):
        self.pid = pid

    def name(self):
        return "myserver"

    def net_connections(self, kind):
        if self.pid == 2:
            raise psutil.AccessDenied(2)
        if self.pid == 3:
            raise psutil.NoSuchProcess(3)
        here = SimpleNamespace(ip="127.0.0.1", port=8000)
        there = SimpleNamespace(ip="8.8.8.8", port=443)
        return [
            SimpleNamespace(status=psutil.CONN_LISTEN, laddr=here, raddr=()),
            SimpleNamespace(status=psutil.CONN_ESTABLISHED, laddr=here, raddr=there),
        ]


@pytest.fixture
def mac(monkeypatch):
    def denied(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", denied)
    monkeypatch.setattr(psutil, "pids", lambda: [1, 2, 3])
    monkeypatch.setattr(psutil, "Process", FakeProcess)


def test_mac_lists_own_ports_and_admits_the_gap(mac):
    result = list_listening_ports()
    assert [(p["port"], p["program"]) for p in result["listening_ports"]] == [(8000, "myserver")]
    assert result["incomplete"].startswith("1 programs")


def test_mac_lists_own_connections_and_admits_the_gap(mac):
    result = list_active_connections()
    assert result["connections"][0]["remote_ip"] == "8.8.8.8"
    assert result["connections"][0]["program"] == "myserver"
    assert result["incomplete"].startswith("1 programs")


def test_no_warning_when_everything_was_checked(monkeypatch):
    monkeypatch.setattr(psutil, "net_connections", lambda kind: [])
    assert "incomplete" not in list_listening_ports()

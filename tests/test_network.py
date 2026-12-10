from tools.network import list_active_connections, list_listening_ports


def test_listening_ports_shape():
    result = list_listening_ports()
    assert result["count"] == len(result["listening_ports"])


def test_connection_limit_is_respected():
    assert len(list_active_connections(limit=2)["connections"]) <= 2

from brain.redactor import Redactor


def make():
    return Redactor(username="deepak", hostname="DEEPAK-LAPTOP")


def test_ips_are_replaced_by_kind_and_restored():
    r = make()
    text = r.redact_text("8.8.8.8 talked to 192.168.1.24 and 8.8.8.8 again")
    assert text == "<PUBLIC_IP_1> talked to <PRIVATE_IP_1> and <PUBLIC_IP_1> again"
    assert r.restore(text) == "8.8.8.8 talked to 192.168.1.24 and 8.8.8.8 again"


def test_localhost_is_not_redacted():
    assert make().redact_text("listening on 127.0.0.1 and 0.0.0.0") == "listening on 127.0.0.1 and 0.0.0.0"


def test_hostname_and_username_are_hidden():
    r = make()
    out = r.redact_text(r"C:\Users\deepak on DEEPAK-LAPTOP")
    assert "deepak" not in out.lower()
    assert "<HOST_1>" in out and "<USER_1>" in out


def test_nested_tool_results():
    r = make()
    out = r.redact({"connections": [{"remote_ip": "1.1.1.1", "port": 443}]})
    assert out == {"connections": [{"remote_ip": "<PUBLIC_IP_1>", "port": 443}]}


def test_disabled_redactor_changes_nothing():
    r = Redactor(enabled=False, username="deepak", hostname="X")
    assert r.redact_text("8.8.8.8 deepak") == "8.8.8.8 deepak"


def test_ipv6_is_replaced_and_restored():
    r = make()
    original = "2607:f8b0:4004:c07::71 and fe80::1%en0 and ::ffff:8.8.8.8."
    text = r.redact_text(original)
    assert text == "<PUBLIC_IP_1> and <PRIVATE_IP_1> and <PUBLIC_IP_2>."
    assert r.restore(text) == original
    assert r.redact_text("is 2001:4860:4860::8888: safe") == "is <PUBLIC_IP_3>: safe"


def test_things_that_only_look_like_ipv6_are_kept():
    text = "at 10:30:15 on ::1 and :: with std::string"
    assert make().redact_text(text) == text

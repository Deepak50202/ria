import json

from security.audit_log import AuditLog


def test_untouched_log_verifies(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("tool_request", tool="list_listening_ports")
    log.append("tool_result", tool="list_listening_ports", ok=True)
    assert log.verify() == (True, "all entries intact")


def test_edited_entry_is_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("tool_request", tool="a")
    log.append("tool_request", tool="b")
    lines = path.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["details"]["tool"] = "something_else"  # an attacker hides what ran
    lines[0] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n")
    ok, message = log.verify()
    assert not ok and "line 1" in message


def test_deleted_entry_is_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for name in ("a", "b", "c"):
        log.append("tool_request", tool=name)
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n")  # remove the middle entry
    ok, message = log.verify()
    assert not ok and "chain broken" in message

"""Replaces sensitive values with placeholders before text goes to the cloud.

Example: "192.168.1.24" becomes "<PRIVATE_IP_1>". Gemini can still reason
about patterns ("<PUBLIC_IP_2> has 12 connections"), but never sees the
real value. RIA keeps the mapping locally and swaps real values back into
the answer before speaking it.

Placeholders keep the *kind* of value (private vs public IP) because that
difference matters for security reasoning.
"""
import getpass
import ipaddress
import re
import socket

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Finds anything that might be IPv6, like "2607:f8b0::1" or "fe80::1%en0" (the
# part after % is the network card). Times like "10:30:15" match too, so
# _ip_kind() makes the final decision using Python's own IP address parser.
IPV6 = re.compile(r"(?<![\w:.])[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*(?:%\w+)?(?!\w)", re.IGNORECASE)
NOT_SENSITIVE = {"0.0.0.0", "127.0.0.1", "::", "::1"}


class Redactor:
    def __init__(self, enabled: bool = True, username: str | None = None, hostname: str | None = None):
        self.enabled = enabled
        self.username = username if username is not None else getpass.getuser()
        self.hostname = hostname if hostname is not None else socket.gethostname()
        self.to_placeholder: dict[str, str] = {}
        self.to_real: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    def _placeholder(self, value: str, kind: str) -> str:
        if value not in self.to_placeholder:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            ph = f"<{kind}_{self.counters[kind]}>"
            self.to_placeholder[value] = ph
            self.to_real[ph] = value
        return self.to_placeholder[value]

    def _ip_kind(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None  # looks like an IP but isn't (e.g. a version number 1.2.3.400)
        return "PRIVATE_IP" if addr.is_private else "PUBLIC_IP"

    def redact_text(self, text: str) -> str:
        if not self.enabled:
            return text

        def replace_ip(m: re.Match) -> str:
            ip, ending = m.group(0), ""
            # A sentence can end right after an address ("is it 2607:f8b0::1?" or
            # "... ::1."), so drop closing punctuation until it's a real address.
            while ip and self._ip_kind(ip) is None and ip[-1] in ".:":
                ip, ending = ip[:-1], ip[-1] + ending
            kind = self._ip_kind(ip)
            if kind is None or ip in NOT_SENSITIVE:
                return m.group(0)
            return self._placeholder(ip, kind) + ending

        # IPv6 goes first because it can contain an IPv4 address (::ffff:8.8.8.8).
        text = IPV6.sub(replace_ip, text)
        text = IPV4.sub(replace_ip, text)
        for value, kind in ((self.hostname, "HOST"), (self.username, "USER")):
            if value and len(value) >= 3:
                text = re.sub(re.escape(value), self._placeholder(value, kind), text, flags=re.IGNORECASE)
        return text

    def redact(self, data):
        """Redact every string inside a dict/list structure (tool results)."""
        if isinstance(data, str):
            return self.redact_text(data)
        if isinstance(data, dict):
            return {k: self.redact(v) for k, v in data.items()}
        if isinstance(data, list):
            return [self.redact(v) for v in data]
        return data

    def restore(self, text: str) -> str:
        for ph, real in self.to_real.items():
            text = text.replace(ph, real)
        return text

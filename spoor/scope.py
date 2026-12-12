"""Scope guard: decides whether Spoor may touch a host.

A target is in scope only if **every** address it resolves to is:
  1. inside a private range (RFC1918, link-local, or IPv6 ULA / link-local), and
  2. inside one of the user's allowlisted CIDRs.

Rule 1 can't be overridden: a public IP is refused even if someone allowlists it. Checks run
when a target is added and again right before every execution (DNS can change), and the
executor connects to the exact IP that passed the check.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

PRIVATE_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",  # RFC1918
        "172.16.0.0/12",  # RFC1918
        "192.168.0.0/16",  # RFC1918
        "169.254.0.0/16",  # IPv4 link-local
        "fc00::/7",  # IPv6 unique local (ULA)
        "fe80::/10",  # IPv6 link-local
    )
)

Resolver = Callable[[str], list[str]]


class ScopeError(ValueError):
    """Raised (or returned as a reason) when a host is out of scope."""


@dataclass(frozen=True)
class ScopeResult:
    ok: bool
    address: str | None  # the IP to connect to (only set when ok)
    reason: str = ""


def is_private(ip: IPAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in PRIVATE_NETWORKS)


def parse_allowlist(cidrs: Iterable[str]) -> list[IPNetwork]:
    """Parse and validate user CIDRs. Each must lie entirely inside a private range."""
    networks: list[IPNetwork] = []
    for raw in cidrs:
        text = raw.strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ScopeError(f"{text!r} is not a valid CIDR (example: 192.168.56.0/24)") from exc
        if not any(net.version == p.version and net.subnet_of(p) for p in PRIVATE_NETWORKS):
            raise ScopeError(
                f"{text} is not inside a private range (10/8, 172.16/12, 192.168/16, "
                "169.254/16, fc00::/7, fe80::/10). Spoor only operates on lab networks."
            )
        networks.append(net)
    return networks


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def check_host(
    host: str,
    allowlist: Iterable[str],
    resolver: Resolver | None = None,
) -> ScopeResult:
    """Check a hostname or IP against the private-range rule and the allowlist."""
    host = (host or "").strip()
    if not host:
        return ScopeResult(False, None, "No host given.")
    try:
        networks = parse_allowlist(allowlist)
    except ScopeError as exc:
        return ScopeResult(False, None, str(exc))
    if not networks:
        return ScopeResult(False, None, "The scope allowlist is empty. Add your lab CIDR first.")

    try:
        addresses = [ipaddress.ip_address(host.split("%")[0])]
    except ValueError:
        try:
            raw = (resolver or system_resolver)(host)
        except (OSError, UnicodeError) as exc:
            return ScopeResult(False, None, f"Could not resolve {host}: {exc}")
        addresses = []
        for value in raw:
            try:
                addresses.append(ipaddress.ip_address(value.split("%")[0]))
            except ValueError:
                return ScopeResult(False, None, f"{host} resolved to an invalid address {value}")
        if not addresses:
            return ScopeResult(False, None, f"{host} did not resolve to any address.")

    # Every address must pass: a name that resolves to one private and one public IP is refused.
    for ip in addresses:
        if not is_private(ip):
            return ScopeResult(
                False, None, f"{host} -> {ip} is a public address. Spoor refuses public IPs."
            )
        if not any(ip.version == n.version and ip in n for n in networks):
            return ScopeResult(False, None, f"{host} -> {ip} is outside the scope allowlist.")
    return ScopeResult(True, str(addresses[0]), "")


def require_in_scope(host: str, allowlist: Iterable[str], resolver: Resolver | None = None) -> str:
    """Like ``check_host`` but raises ``ScopeError``; returns the address to connect to."""
    result = check_host(host, allowlist, resolver)
    if not result.ok:
        raise ScopeError(result.reason)
    return result.address  # type: ignore[return-value]

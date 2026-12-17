"""What the Spoor container can tell about its own network position.

Used to recognise Docker NAT when an agent enrolls (on Docker Desktop and some bridge setups the
container sees the Docker gateway as the source of every inbound connection, not the agent's
real IP), and by preflight's Spoor-side self-checks. Everything here is best effort: a failure
just means "unknown", never an exception.
"""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path

DOCKER_DESKTOP_NAMES = ("host.docker.internal", "gateway.docker.internal")


def default_gateways(route_file: Path = Path("/proc/net/route")) -> list[str]:
    """IPv4 default gateways from the kernel routing table (Linux)."""
    out: list[str] = []
    try:
        lines = route_file.read_text().splitlines()[1:]
    except OSError:
        return out
    for line in lines:
        fields = line.split()
        if len(fields) < 3 or fields[1] != "00000000":  # destination 0.0.0.0 = default route
            continue
        gw = int(fields[2], 16)
        if gw:
            out.append(socket.inet_ntoa(gw.to_bytes(4, "little")))
    return sorted(set(out))


def resolve_all(name: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(name, None)})
    except (OSError, UnicodeError):
        return []


def docker_desktop_addresses() -> list[str]:
    """Addresses of host.docker.internal & co. Non-empty means Docker Desktop (or similar)."""
    found: set[str] = set()
    for name in DOCKER_DESKTOP_NAMES:
        found.update(resolve_all(name))
    return sorted(found)


def container_addresses() -> list[str]:
    """The container's own non-loopback IPv4 addresses (best effort)."""
    found: set[str] = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1; UDP connect sends nothing
            found.add(s.getsockname()[0])
    except OSError:
        pass
    found.update(a for a in resolve_all(socket.gethostname()) if ":" not in a)
    return sorted(a for a in found if not ipaddress.ip_address(a).is_loopback)


def nat_source_addresses() -> frozenset[str]:
    """Source addresses that mean "this connection was NATed by Docker".

    The container's default gateway (the Docker bridge gateway, or the Docker Desktop VM) and
    whatever host.docker.internal resolves to. Loopback is handled separately by the caller.
    """
    return frozenset(default_gateways()) | frozenset(docker_desktop_addresses())

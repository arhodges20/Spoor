"""Hop-by-hop network diagnosis: the network half of preflight v2.

Spoor can't ping or traceroute (the container has no raw-socket rights, and a host that answers
ping can still drop TCP anyway), so everything here is learned from TCP connects and one HTTP
request in the other direction. A TCP connect ends one of four ways:

* **connected**: something listens, and the path is open both ways.
* **refused**: the host answered with a reset. It is up and the path to it works, but nothing
  listens on that port, or its firewall rejects the connection.
* **timeout**: no answer at all. Something silently dropped the packets: the host's own firewall
  (Windows Firewall drops, it doesn't reject), a firewall or VLAN rule on the way, or the host is
  off.
* **unreachable**: the network said there is no way there (ICMP unreachable). A router has no
  route, a firewall rejects with ICMP, or nothing answers at that address on the local subnet.

What makes timeouts useful is that if *any* port on the host connects or refuses, the host is up
and the path to it works, so a port that times out must be dropped by the host itself. Only when
*every* port times out can the problem be anywhere on the way.

This module also builds what preflight shows: the hop diagram, the single verdict, and fix
snippets for the place that needs changing (target, Spoor host, or the network in between).
"""

from __future__ import annotations

import errno
import ipaddress
import socket
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

# Check / hop statuses (shared with spoor.preflight).
PASS, WARN, FAIL, INFO, SKIP, UNKNOWN = "pass", "warn", "fail", "info", "skip", "unknown"
ICONS = {PASS: "✓", WARN: "⚠", FAIL: "✗", INFO: "ℹ", SKIP: "–", UNKNOWN: "?"}

# TCP connect outcomes.
CONNECTED, REFUSED, TIMEOUT, UNREACHABLE, ERROR = (
    "connected",
    "refused",
    "timeout",
    "unreachable",
    "error",
)

# Where a problem lives. Each verdict and each fix names one.
NOWHERE, AT_DNS, AT_SCOPE, AT_NETWORK, AT_TARGET, AT_SPOOR, AT_ACCOUNT = (
    "none",
    "dns",
    "scope",
    "network",
    "target",
    "spoor",
    "account",
)

WINRM_PORT, SMB_PORT, RPC_PORT = 5985, 445, 135
PORT_NAMES = {WINRM_PORT: "WinRM", SMB_PORT: "SMB", RPC_PORT: "RPC"}
AGENTLESS_PORTS = (WINRM_PORT, SMB_PORT, RPC_PORT)
CHANNEL_PORTS = {"winrm": (WINRM_PORT,), "wmi": (RPC_PORT, SMB_PORT)}
RPC_DYNAMIC = "49152-65535"  # WMI's DCOM calls move to a dynamic port after the 135 handshake
PROBE_TIMEOUT = 4.0

Connector = Callable[[tuple[str, int], float], object]
PortProbe = Callable[[str, int], str]


# ---------------------------------------------------------------------- TCP probe
def probe_tcp(
    address: str,
    port: int,
    timeout: float = PROBE_TIMEOUT,
    connect: Connector = socket.create_connection,
) -> str:
    """Try one TCP connect and say how it ended (one of the outcomes above). Never raises."""
    try:
        sock = connect((address, port), timeout)
    except ConnectionRefusedError:
        return REFUSED
    except TimeoutError:  # socket.timeout is an alias of TimeoutError
        return TIMEOUT
    except OSError as exc:
        if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN):
            return UNREACHABLE
        if exc.errno == errno.ETIMEDOUT:
            return TIMEOUT
        return ERROR
    close = getattr(sock, "close", None)
    if close:
        close()
    return CONNECTED


def host_is_up(results: dict[int, str]) -> bool:
    """True when any port answered (connected or refused): the host is on and routable."""
    return any(r in (CONNECTED, REFUSED) for r in results.values())


def blame_port(result: str, host_up: bool) -> str:
    """Where the problem with one port most likely is."""
    if result == CONNECTED:
        return NOWHERE
    if result == REFUSED:
        return AT_TARGET  # the host answered "no": its service or its firewall
    if result == TIMEOUT:
        return AT_TARGET if host_up else AT_NETWORK
    return AT_NETWORK  # unreachable, or a local error (no route out of the container)


# ---------------------------------------------------------------------- data model
@dataclass
class Check:
    """One row of a preflight result."""

    id: str
    name: str
    status: str
    detail: str = ""
    fix: str = ""
    where: str = ""  # which place the fix applies to, when it isn't obvious from the check

    @property
    def icon(self) -> str:
        return ICONS[self.status]

    def to_dict(self) -> dict:
        return asdict(self) | {"icon": self.icon}


@dataclass
class Link:
    """The arrow between two hops: its colour and a short label."""

    status: str  # pass | fail | warn | unknown
    text: str = ""


@dataclass
class Path:
    """One line of the hop diagram, e.g. Spoor -> network -> win11-1:5985."""

    label: str
    nodes: list[str]
    links: list[Link]

    def to_text(self) -> str:
        """`Spoor (10.10.20.5) ──✓──▶ network ──✗ timeout──▶ win11-1:5985`"""
        out = self.nodes[0]
        for link, node in zip(self.links, self.nodes[1:], strict=True):
            mark = ICONS[link.status]
            label = f"{mark} {link.text}" if link.text else mark
            out += f" ──{label}──▶ {node}"
        return out

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "nodes": self.nodes,
            "links": [asdict(link) for link in self.links],
            "text": self.to_text(),
        }


@dataclass
class Verdict:
    status: str
    where: str
    text: str


@dataclass
class Snippet:
    label: str
    lang: str  # powershell | shell
    code: str


@dataclass
class Fix:
    """A fix for one place, shown with copy buttons (snippets) or as a rule table."""

    id: str
    where: str
    title: str
    intro: str = ""
    snippets: list[Snippet] = field(default_factory=list)
    table: list[dict] = field(default_factory=list)
    note: str = ""


@dataclass
class SpoorSide:
    """What Spoor knows about its own network position (from config and spoor.netinfo)."""

    advertise_host: str
    port: int
    container_ips: list[str] = field(default_factory=list)
    docker_desktop: list[str] = field(default_factory=list)  # host.docker.internal addresses

    @property
    def advertise_is_loopback(self) -> bool:
        if self.advertise_host.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.advertise_host).is_loopback
        except ValueError:
            return False

    @property
    def label(self) -> str:
        return f"Spoor ({self.advertise_host})"

    @property
    def endpoint(self) -> str:
        host = self.advertise_host
        return f"{f'[{host}]' if ':' in host else host}:{self.port}"


@dataclass
class Report:
    """Everything preflight found for one target, as stored in ``targets.preflight_json``."""

    mode: str  # agentless | agent
    status: str  # pass | warn | fail | unknown
    checks: list[Check]
    verdict: Verdict
    paths: list[Path] = field(default_factory=list)
    fixes: list[Fix] = field(default_factory=list)
    spoor: list[Check] = field(default_factory=list)  # Spoor-side self-checks
    network_only: bool = False
    sink_reachable: bool | None = None  # None: the reverse path wasn't tested
    also: list[str] = field(default_factory=list)  # other problems, after the verdict's

    def conclude(self, verdicts: list[Verdict], ok_text: str) -> None:
        """Pick the verdict: the first blocking problem in hop order, else the first warning.
        Anything else found is kept in ``also``, so fixing one problem doesn't hide the next."""
        bad = [v for v in verdicts if v.status == FAIL] or [v for v in verdicts if v.status == WARN]
        if not bad:
            self.verdict = Verdict(self.status, NOWHERE, ok_text)
            return
        first = bad[0]
        status = self.status if self.status in (WARN, FAIL) else first.status
        self.verdict = Verdict(status, first.where, first.text)
        self.also = [v.text for v in verdicts if v is not first and v.status in (WARN, FAIL)]

    def to_dict(self) -> dict:
        return {
            "v": 2,
            "mode": self.mode,
            "status": self.status,
            "network_only": self.network_only,
            "checks": [c.to_dict() for c in self.checks],
            "verdict": asdict(self.verdict),
            "paths": [p.to_dict() for p in self.paths],
            "fixes": [asdict(f) for f in self.fixes],
            "spoor": [c.to_dict() for c in self.spoor],
            "sink_reachable": self.sink_reachable,
            "also": self.also,
        }


# ---------------------------------------------------------------------- diagram paths
def forward_path(spoor: SpoorSide, target: str, port: int, result: str, host_up: bool) -> Path:
    """Spoor -> network -> target:port, coloured by the TCP outcome."""
    nodes = [spoor.label, "network", f"{target}:{port}"]
    if result == CONNECTED:
        links = [Link(PASS), Link(PASS, "connected")]
    elif result == REFUSED:
        links = [Link(PASS), Link(FAIL, "refused")]
    elif result == TIMEOUT and host_up:
        links = [Link(PASS), Link(FAIL, "timeout")]
    elif result in (TIMEOUT, UNREACHABLE):
        links = [Link(FAIL, result), Link(UNKNOWN)]
    else:
        links = [Link(UNKNOWN, "error"), Link(UNKNOWN)]
    return Path(f"{PORT_NAMES.get(port, 'TCP')} {port}", nodes, links)


# How the target's HTTP request to the sink ended (see spoor.preflight.REVERSE_SCRIPT and the
# agent's Test-SpoorSinkPath): ok | http | timeout | refused | unreachable | dns | error.
def reverse_path(target: str, spoor: SpoorSide, result: str, hit: bool) -> Path:
    """Target -> network -> Spoor's sink, coloured by what the target saw."""
    nodes = [target, "network", f"Spoor sink ({spoor.endpoint})"]
    if hit:
        links = [Link(PASS), Link(PASS, "reached")]
    elif result in ("ok", "http"):
        links = [Link(PASS), Link(WARN, "something else answered")]
    elif result == "refused":
        links = [Link(PASS), Link(FAIL, "refused")]
    elif result in ("timeout", "unreachable"):
        links = [Link(FAIL, result), Link(UNKNOWN)]
    elif result == "dns":
        links = [Link(FAIL, "name not resolved"), Link(UNKNOWN)]
    else:
        links = [Link(UNKNOWN, "error"), Link(UNKNOWN)]
    return Path("Reverse path (beacons, downloads, exfil)", nodes, links)


def reverse_verdict(spoor: SpoorSide, result: str, hit: bool, detail: str = "") -> Verdict:
    """What the reverse-path outcome means, in one sentence or two."""
    url = f"http://{spoor.endpoint}/sink"
    after = " Campaigns still run: sink techniques switch to offline variants."
    if hit:
        return Verdict(PASS, NOWHERE, f"The target reached Spoor's sink at {url}.")
    if result in ("ok", "http"):
        return Verdict(
            WARN,
            AT_TARGET,
            f"Something answered at {url}, but Spoor never saw the request: a web proxy on the "
            "target, or a different server at that address and port. Check the target's proxy "
            f"settings and SPOOR_ADVERTISE_HOST.{after}",
        )
    if result == "refused":
        return Verdict(
            FAIL,
            AT_SPOOR,
            f"The target reached {spoor.advertise_host} but port {spoor.port} refused: Spoor isn't "
            "published on that port there (check the ports: line in docker-compose.yml and "
            f"SPOOR_PORT), SPOOR_ADVERTISE_HOST points at the wrong machine, or the Spoor host's "
            f"firewall rejects it.{after}",
        )
    if result in ("timeout", "unreachable"):
        word = "time out" if result == "timeout" else "find no route"
        return Verdict(
            FAIL,
            AT_SPOOR,
            f"The target's requests to {url} {word}. Most likely the Spoor host's firewall "
            "drops inbound TCP "
            f"{spoor.port} (Docker Desktop on Windows needs an inbound rule), or a network/VLAN "
            f"rule blocks target to Spoor.{after}",
        )
    if result == "dns":
        return Verdict(
            FAIL,
            AT_DNS,
            f"The target can't resolve {spoor.advertise_host}. Set SPOOR_ADVERTISE_HOST to an IP "
            f"address, or add a DNS record the target can see.{after}",
        )
    return Verdict(
        WARN, AT_TARGET, f"The reverse-path test didn't finish: {detail or result}.{after}"
    )


# ---------------------------------------------------------------------- Spoor self-checks
def spoor_checks(spoor: SpoorSide, targets_exist: bool) -> list[Check]:
    """Problems on Spoor's own side that break every target at once."""
    checks: list[Check] = []
    if spoor.advertise_is_loopback:
        checks.append(
            Check(
                "advertise",
                "Address targets use for Spoor",
                FAIL if targets_exist else WARN,
                f"SPOOR_ADVERTISE_HOST is {spoor.advertise_host}: every target would be talking "
                "to itself.",
                "Set SPOOR_ADVERTISE_HOST in .env to this machine's LAN IP, then "
                "`docker compose up -d`.",
                AT_SPOOR,
            )
        )
    else:
        checks.append(
            Check(
                "advertise",
                "Address targets use for Spoor",
                PASS,
                f"http://{spoor.endpoint} (SPOOR_ADVERTISE_HOST)",
            )
        )
    if spoor.docker_desktop:
        checks.append(
            Check(
                "docker_desktop",
                "Docker Desktop",
                INFO,
                "Detected (host.docker.internal resolves). The container sits behind Docker's "
                "NAT, so SPOOR_ADVERTISE_HOST must be the host's LAN IP, not the container's, and "
                f"the host's firewall must allow inbound TCP {spoor.port}.",
                where=AT_SPOOR,
            )
        )
    ips = ", ".join(spoor.container_ips) or "unknown"
    checks.append(
        Check(
            "addresses",
            "Container vs advertised address",
            INFO,
            f"container {ips}; targets use {spoor.advertise_host}. A difference is normal under "
            "Docker (NAT); the advertised one must be reachable from the targets.",
        )
    )
    checks.append(
        Check(
            "no_icmp",
            "How Spoor tests the network",
            INFO,
            "TCP connects and one HTTP request back to Spoor. No ping or traceroute: the container "
            "has no raw-socket rights, and a host that answers ping can still drop TCP.",
        )
    )
    return checks


# ---------------------------------------------------------------------- fix snippets
def ps_quote(text: str) -> str:
    """A PowerShell single-quoted string literal."""
    return "'" + text.replace("'", "''") + "'"


def is_ip(text: str | None) -> bool:
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def target_firewall_fix(results: dict[int, str], spoor_ip: str | None) -> Fix:
    """PowerShell for the target: open exactly the ports that failed at the target."""
    remote = spoor_ip if is_ip(spoor_ip) else "Any"
    lines = [
        "# Run in an elevated PowerShell on the TARGET (lab machines only).",
        f"$Spoor = {ps_quote(remote)}   # Spoor's address as the target sees it",
    ]
    if results.get(WINRM_PORT) == REFUSED:
        lines += [
            "# Nothing listens on 5985: turn WinRM on.",
            "Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null",
        ]
    if results.get(SMB_PORT) == REFUSED:
        lines += [
            "# Nothing listens on 445: start the Server service (file sharing).",
            "Set-Service LanmanServer -StartupType Automatic; Start-Service LanmanServer",
        ]
    rules = []
    if results.get(WINRM_PORT, CONNECTED) != CONNECTED:
        rules.append(("Spoor WinRM", "5985"))
    if results.get(RPC_PORT, CONNECTED) != CONNECTED:
        rules += [("Spoor RPC Endpoint Map", "RPCEPMap"), ("Spoor RPC Dynamic", "RPC")]
    if results.get(SMB_PORT, CONNECTED) != CONNECTED:
        rules.append(("Spoor SMB", "445"))
    for name, port in rules:
        lines += [
            f"Get-NetFirewallRule -DisplayName {ps_quote(name)} -ErrorAction SilentlyContinue |"
            " Remove-NetFirewallRule",
            f"New-NetFirewallRule -DisplayName {ps_quote(name)} -Group 'Spoor' -Direction Inbound"
            f" -Protocol TCP -LocalPort {port} -RemoteAddress $Spoor -Action Allow -Profile Any"
            " | Out-Null",
        ]
    lines.append("Write-Host '[+] Spoor firewall rules in place'")
    return Fix(
        "target_firewall",
        AT_TARGET,
        "Target: Windows Firewall",
        "The target is up but drops or refuses these ports. Allow them from Spoor only.",
        [Snippet("PowerShell (on the target)", "powershell", "\n".join(lines))],
    )


def spoor_host_fix(spoor: SpoorSide, source: str | None) -> Fix:
    """Firewall rules for the machine that runs Spoor, so targets can reach its port."""
    port = spoor.port
    src = source if is_ip(source) else None
    win_remote = src or "Any"
    ufw_from = src or "any"
    ipt_src = f" -s {src}" if src else ""
    windows = (
        "# Elevated PowerShell on the machine running Spoor (Docker Desktop on Windows).\n"
        f"New-NetFirewallRule -DisplayName 'Spoor {port}' -Direction Inbound -Protocol TCP "
        f"-LocalPort {port} -RemoteAddress {ps_quote(win_remote)} -Action Allow -Profile Any"
    )
    linux = (
        "# Docker publishes ports through the DOCKER-USER chain, so INPUT/ufw rules don't apply\n"
        "# to it. If something there drops the traffic, allow it explicitly:\n"
        f"sudo iptables -I DOCKER-USER -p tcp{ipt_src} -m conntrack --ctorigdstport {port} "
        "-j ACCEPT\n"
        "# If Spoor runs without Docker (or with ufw-docker), use ufw instead:\n"
        f"sudo ufw allow proto tcp from {ufw_from} to any port {port}"
    )
    return Fix(
        "spoor_host_firewall",
        AT_SPOOR,
        "Spoor host: firewall",
        f"Targets must be able to open TCP {port} on {spoor.advertise_host} (the sink, and the "
        "agent's polls).",
        [
            Snippet("Windows (New-NetFirewallRule)", "powershell", windows),
            Snippet("Linux (iptables / ufw)", "shell", linux),
        ],
    )


def network_fix(
    spoor: SpoorSide,
    target: str,
    *,
    forward_ports: list[int] | None = None,
    wmi: bool = False,
    reverse: bool = False,
) -> Fix:
    """A rule table for whatever sits between Spoor and the target (router, VLAN firewall)."""
    rows: list[dict] = []
    if forward_ports:
        ports = ", ".join(str(p) for p in sorted(forward_ports))
        if wmi and RPC_PORT in forward_ports:
            ports += f", {RPC_DYNAMIC}"
        rows.append(
            {
                "direction": "Spoor → target",
                "source": spoor.advertise_host,
                "destination": target,
                "protocol": "TCP",
                "ports": ports,
                "purpose": "Run techniques (agentless: WinRM / WMI + SMB)",
            }
        )
    if reverse:
        rows.append(
            {
                "direction": "target → Spoor",
                "source": target,
                "destination": spoor.advertise_host,
                "protocol": "TCP",
                "ports": str(spoor.port),
                "purpose": "Sink (beacons, downloads, exfil) and agent polls",
            }
        )
    return Fix(
        "network_rules",
        AT_NETWORK,
        "Network: router / VLAN firewall",
        "Add these allow rules on whatever routes between Spoor and the target (UniFi, pfSense, "
        "OPNsense, a managed switch ACL, a hypervisor's virtual network).",
        table=rows,
        note="Across VLANs, traffic goes through the router's firewall. Stateful firewalls let "
        "replies back automatically, so each rule is only needed in the direction that opens the "
        "connection. Allowing ping doesn't allow TCP: Spoor never uses ICMP.",
    )

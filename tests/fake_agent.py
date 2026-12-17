"""A Python stand-in for agent.ps1 that speaks the real protocol, in process.

It installs from the real one-liner (fetching the real install script), enrolls, polls, verifies
every response signature against the nonce it sent, re-checks each command against the
allowlist embedded in the *shipped* agent.ps1, "runs" it through a callback, and posts results.
No PowerShell, no sockets, no real host (CLAUDE.md: tests never touch real hosts).
"""

from __future__ import annotations

import base64
import json
import re
import secrets
from collections.abc import Callable

from fastapi.testclient import TestClient

from spoor.agent import protocol
from spoor.agent.templates import ALLOWLIST_BEGIN, ALLOWLIST_END, check_command

Runner = Callable[[dict], dict]


def default_runner(task: dict) -> dict:
    return {"outcome": "ran", "exit_code": 0, "output": f"ran {task['technique_id']}"}


def embedded_allowlist(agent_ps1: str) -> dict:
    block = agent_ps1.split(ALLOWLIST_BEGIN, 1)[1].split(ALLOWLIST_END, 1)[0]
    body = block.split("@'\n", 1)[1].rsplit("\n'@", 1)[0]
    return json.loads(body)


class BadResponse(AssertionError):
    pass


class FakeAgent:
    def __init__(
        self,
        app,
        *,
        ip: str,
        clock,
        source_ip: str | None = None,
        hostname: str = "WIN11-1",
        runner: Runner = default_runner,
        verify_commands: bool = True,
    ):
        self.app = app
        self.ip = ip
        self.clock = clock
        self.hostname = hostname
        self.runner = runner
        self.verify_commands = verify_commands
        self.client = TestClient(app, client=(source_ip or ip, 51515))
        self.token = self.agent_id = self.secret = self.sink_url = None
        self.allowlist: dict = {}
        self.ran: list[dict] = []
        self.refused: list[dict] = []
        self.uninstalled = False  # set when Spoor sends control: uninstall

    # ------------------------------------------------------------------ install + enroll
    def install(self, install_command: str) -> str:
        """Follow the UI's one-liner: GET the script it names, read what install.ps1 would."""
        url = re.search(r"'(http://[^']+/agent/install\.ps1\?t=[^']+)'", install_command).group(1)
        path = url.split("/", 3)[3]
        r = self.client.get("/" + path)
        assert r.status_code == 200, r.text
        script = r.text
        self.token = re.search(r"^\$EnrollToken = '([^']*)'", script, re.M).group(1)
        self.spoor_url = re.search(r"^\$SpoorUrl\s+= '([^']*)'", script, re.M).group(1)
        self.run_as = re.search(r"^\$RunAs\s+= '([^']*)'", script, re.M).group(1)
        agent_b64 = re.search(r"^\$AgentB64\s+= '([^']*)'", script, re.M).group(1)
        self.agent_ps1 = base64.b64decode(agent_b64).decode("utf-8")
        self.allowlist = embedded_allowlist(self.agent_ps1)
        return script

    def enroll(self, **overrides) -> tuple[int, dict]:
        nonce = secrets.token_hex(16)
        payload = {
            "token": self.token,
            "hostname": self.hostname,
            "ip": self.ip,
            "os": "Windows 11 Pro 10.0.22631",
            "elevated": True,
            "ps_version": "5.1.22621.2506",
            "run_as": getattr(self, "run_as", "spoor-agent"),
        } | overrides
        r = self.client.post(
            "/agent/v1/enroll",
            content=json.dumps(payload).encode(),
            headers={protocol.H_NONCE: nonce, "content-type": "application/json"},
        )
        data = self._verify(r, self.token.encode(), nonce)
        if r.status_code == 200:
            self.agent_id, self.secret, self.sink_url = (
                data["agent_id"],
                data["secret"].encode(),
                data["sink_url"],
            )
        return r.status_code, data

    # ------------------------------------------------------------------ signed requests
    def _verify(self, r, key: bytes, nonce: str) -> dict:
        ts, sig = r.headers.get(protocol.H_TIMESTAMP), r.headers.get(protocol.H_SIG)
        if not ts or not sig:
            raise BadResponse(f"unsigned response {r.status_code}: {r.text}")
        expected = protocol.response_mac(key, ts, nonce, r.status_code, r.content)
        if not protocol.macs_equal(expected, sig):
            raise BadResponse("bad response signature")
        if abs(self.clock() - int(ts)) > protocol.SKEW_S:
            raise BadResponse("stale response")
        return json.loads(r.content)

    def signed(
        self,
        path: str,
        payload: dict,
        *,
        nonce: str | None = None,
        ts: int | None = None,
        sign_path: str | None = None,
        key: bytes | None = None,
        verify: bool = True,
    ):
        """POST a signed request. Returns (status, data, response)."""
        body = json.dumps(payload).encode()
        nonce = nonce or secrets.token_hex(16)
        ts_text = str(int(self.clock()) if ts is None else ts)
        mac = protocol.request_mac(
            key or self.secret, ts_text, nonce, "POST", sign_path or path, body
        )
        r = self.client.post(
            path,
            content=body,
            headers={
                protocol.H_AGENT: self.agent_id,
                protocol.H_TIMESTAMP: ts_text,
                protocol.H_NONCE: nonce,
                protocol.H_SIG: mac,
                "content-type": "application/json",
            },
        )
        data = self._verify(r, self.secret, nonce) if verify else None
        return r.status_code, data, r

    # ------------------------------------------------------------------ check-in
    POSTURE = {
        "utc": "", "scriptblock": 1, "cmdline": 1, "audit_process": "Success",
        "sysmon": "Sysmon64", "sysmon_status": "Running", "defender_rtp": "True",
        "ps_version": "5.1.22621.2506",
    }  # fmt: skip

    def sink_probe(self, reach: bool = True, result: str = "ok") -> dict:
        """Test-SpoorSinkPath: fetch <sink>/preflight/<token> unless ``reach`` is False (then
        report ``result`` without the sink seeing anything, as behind a blocking firewall or a
        proxy that answers in Spoor's place)."""
        token = secrets.token_hex(8)
        if reach:
            path = self.sink_url.split("://", 1)[1].split("/", 1)[1]
            r = self.client.get(f"/{path}/preflight/{token}")
            assert r.status_code == 204, r.text
        return {"token": token, "result": result, "detail": "" if reach else result}

    def checkin(self, *, ts: int | None = None, **overrides) -> tuple[int, dict]:
        """What Invoke-SpoorCheckin sends (Get-SpoorPosture, as on a well-set-up lab VM)."""
        payload = {
            "hostname": self.hostname,
            "ip": self.ip,
            "os": "Windows 11 Pro 10.0.22631",
            "elevated": True,
            "latency_ms": 12,
            "posture": dict(self.POSTURE),
        } | overrides
        if "sink_probe" not in payload:
            payload["sink_probe"] = self.sink_probe()
        status, data, _ = self.signed("/agent/v1/checkin", payload, ts=ts)
        return status, data

    # ------------------------------------------------------------------ the loop
    def run_task(self, task: dict) -> dict:
        reason = None
        if self.verify_commands:
            reason = check_command(
                self.allowlist,
                technique_id=task["technique_id"],
                phase=task["phase"],
                shell=task["shell"],
                command=task["command"],
                sink_url=self.sink_url,
            )
        if reason:
            self.refused.append(task)
            result = {"outcome": "refused", "error": reason}
        else:
            self.ran.append(task)
            result = self.runner(task)
        result |= {"step_id": task["step_id"], "account": f"{self.hostname}\\spoor-agent"}
        status, data, _ = self.signed("/agent/v1/result", result)
        assert status == 200, data
        return data

    def poll(self) -> str:
        """One poll; runs what it's given. Returns 'stop', 'more' or 'idle'."""
        status, data, _ = self.signed("/agent/v1/poll", {})
        if data.get("control") == "uninstall":  # Test-SpoorControl in agent.ps1
            self.uninstalled = True
            return "stop"
        if status == 410:
            return "stop"
        assert status == 200, data
        for task in data["tasks"]:
            self.run_task(task)
        return "more" if data["more"] else "idle"

    def poll_until_idle(self, limit: int = 50) -> None:
        for _ in range(limit):
            if self.poll() != "more":
                return

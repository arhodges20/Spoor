"""Shared helpers for the agent-mode tests (the lab_app and admin fixtures live in conftest.py)."""

import re

from tests.fake_agent import FakeAgent

TARGET_IP = "192.168.56.11"
DOCKER_GW = "172.17.0.1"


def add_agent_target(admin, host=TARGET_IP, run_as="spoor-agent") -> tuple[int, str]:
    """Add a target through the UI and return (target id, the install one-liner it shows)."""
    r = admin.post(
        "/targets",
        data={"mode": "agent", "host": host, "name": "win11-1", "run_as": run_as},
        follow_redirects=False,
    )
    assert r.status_code == 303
    location = r.headers["location"]
    tid = int(re.match(r"/targets/(\d+)/agent", location).group(1))
    assert "spoor_enroll" in r.headers["set-cookie"]
    page = admin.get(location).text
    cmd = re.search(r'<pre id="install-cmd">(.*?)</pre>', page, re.S).group(1)
    return tid, cmd.replace("&#39;", "'").replace("&quot;", '"')


def enrolled_agent(lab_app, admin, clock, **kw) -> tuple[int, FakeAgent]:
    tid, cmd = add_agent_target(admin)
    agent = FakeAgent(lab_app, ip=TARGET_IP, clock=clock, **kw)
    agent.install(cmd)
    status, data = agent.enroll()
    assert status == 200, data
    return tid, agent

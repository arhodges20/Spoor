"""Mode-aware UI: the agent/agentless comparison, agent settings, and per-mode hunting tips."""

from tests.agent_lab import enrolled_agent

SETTINGS = {
    "scope_cidrs": "192.168.56.0/24",
    "tactics": ["discovery"],
    "channels": ["winrm"],
    "difficulty": "2",
    "noise": "0.3",
    "profile": "random",
    "linger_min": "10",
    "frequency_min": "60",
    "active_start": "8",
    "active_end": "22",
    "syslog_port": "514",
}


def test_add_target_form_compares_the_modes(admin):
    page = admin.get("/targets").text
    assert "one outbound port" in page
    assert "No inbound rules" in page
    assert "<code>powershell.exe</code> parent" in page
    assert "<code>wsmprovhost.exe</code> / <code>WmiPrvSE.exe</code> parents" in page
    assert "network logons" in page


def test_wizard_shows_the_prep_step_per_mode(admin):
    page = admin.get("/wizard?step=2").text
    assert (
        'data-mode-only="agentless"' in page
        and "Enable-SpoorTarget.ps1 -SpoorHost 192.168.56.2" in page
    )
    assert "one-line install command" in page


def test_agent_settings_save_and_validate(admin, lab_app):
    db = lab_app.state.db
    data = SETTINGS | {"agent_poll_min": "30", "agent_poll_max": "60", "agent_stale_polls": "5",
                       "agent_expiry_days": "3"}  # fmt: skip
    r = admin.post("/settings", data=data, follow_redirects=False)
    assert "ok=" in r.headers["location"]
    s = db.get_settings()
    assert (s["agent_poll_min"], s["agent_poll_max"], s["agent_stale_polls"],
            s["agent_expiry_days"]) == (30, 60, 5, 3)  # fmt: skip

    r = admin.post("/settings", data=data | {"agent_poll_max": "10"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert db.get_settings()["agent_poll_max"] == 60

    admin.post("/settings", data=SETTINGS | {"agent_expiry_days": "9999"})
    s = db.get_settings()
    assert s["agent_expiry_days"] == 365 and s["agent_poll_min"] == 30  # clamped; others kept


def test_settings_page_has_the_agents_section(admin):
    page = admin.get("/settings").text
    assert 'id="agents"' in page and 'name="agent_expiry_days"' in page


def test_hunting_tips_follow_the_campaign_mode(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(tactics=["discovery"], noise=0)
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    agent_page = admin.get(f"/campaigns/{sched.create_campaign(seed=4, target_id=tid)}").text
    assert "agent.ps1" in agent_page and "wsmprovhost.exe" not in agent_page

    other = db.add_target(name="w10", host="192.168.56.10", username="u", password="p",
                          domain="", now=clock())  # fmt: skip
    db.set_preflight(other, "pass", [], clock())
    agentless_page = admin.get(f"/campaigns/{sched.create_campaign(seed=4, target_id=other)}").text
    assert "wsmprovhost.exe" in agentless_page and "agent.ps1" not in agentless_page

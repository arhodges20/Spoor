import json
import re

import pytest
from fastapi.testclient import TestClient

from spoor.executors.base import DONE, FakeExecutor, Result
from spoor.main import create_app
from spoor.preflight import POSTURE_SCRIPT, SmbProbe
from tests.conftest import AUTH

POSTURE = {
    "utc": "1970-01-12T13:46:40Z",  # == conftest Clock start (1_000_000)
    "scriptblock": 1,
    "cmdline": 1,
    "audit_process": "Success",
    "sysmon": "Sysmon64",
    "sysmon_status": "Running",
    "defender_rtp": "False",
}


def lab_responder(db):
    """A healthy target: whoami works, posture is good, and its reverse-path request reaches
    the sink (recorded the way the /sink/preflight route records it)."""

    def responder(target, shell, command):
        if command == POSTURE_SCRIPT:
            return Result(DONE, exit_code=0, output=json.dumps(POSTURE))
        reverse = re.search(r"/sink/preflight/([0-9a-f]{16})", command)
        if reverse:
            db.record_hit(kind="preflight", token=reverse.group(1), remote_addr=target.address,
                          user_agent="WindowsPowerShell", size=0, now=0)  # fmt: skip
            return Result(DONE, exit_code=0, output='{"result":"ok","detail":"HTTP 204"}')
        return Result(DONE, exit_code=0, output="lab\\spoor-svc")

    return responder


@pytest.fixture
def fresh(config, db, clock):
    fake = FakeExecutor(responder=lab_responder(db))
    app = create_app(config, executors={"winrm": fake, "wmi": fake}, clock=clock, db=db)
    app.state.preflight_overrides = {
        "port_probe": lambda addr, port: "connected",
        "smb_probe": lambda addr, creds: SmbProbe(True, True),
    }
    with TestClient(app) as c:
        sign_in(c)
        yield c, app


def sign_in(c, password=AUTH[1]):
    return c.post(
        "/login", data={"username": AUTH[0], "password": password}, follow_redirects=False
    )


def test_pages_require_sign_in(fresh):
    c, app = fresh
    c.cookies.clear()
    for path in ("/", "/wizard", "/targets", "/settings", "/campaigns"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 303, path
        assert r.headers["location"].startswith("/login"), path
        # Basic credentials don't open the UI; it uses the sign-in page.
        assert c.get(path, auth=AUTH, follow_redirects=False).status_code == 303, path
    assert c.get("/targets", follow_redirects=False).headers["location"] == "/login?next=/targets"
    r = c.get("/partials/status", headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.status_code == 401 and r.headers["HX-Redirect"].startswith("/login")
    r = c.post("/start", follow_redirects=False)
    assert r.headers["location"] == "/login" and app.state.db.get_settings()["paused"]
    # Public endpoints stay public.
    assert c.get("/healthz").status_code == 200
    assert c.get("/login").status_code == 200


def test_fresh_install_lands_on_dashboard(fresh):
    c, _ = fresh
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 200  # no forced wizard
    assert "Get started" in r.text and "0 of 4" in r.text
    assert 'href="/wizard"' in r.text  # guided setup is offered, not imposed
    assert "Define your scope, then add a target and pass preflight first." in r.text


def test_wizard_flow(fresh):
    c, app = fresh
    db = app.state.db
    assert "Scope" in c.get("/wizard").text

    r = c.post("/wizard/scope", data={"scope_cidrs": "8.8.8.0/24"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = c.post("/wizard/scope", data={"scope_cidrs": "192.168.56.0/24"}, follow_redirects=False)
    assert r.headers["location"] == "/wizard?step=2"
    assert db.get_settings()["scope_cidrs"] == ["192.168.56.0/24"]

    target = {
        "mode": "agentless",
        "host": "192.168.56.10",
        "username": "spoor-svc",
        "password": "Pw-123456",
    }
    r = c.post("/wizard/target", data={**target, "host": "10.1.1.1"}, follow_redirects=False)
    assert "scope" in r.headers["location"].lower()
    r = c.post("/wizard/target", data=target, follow_redirects=False)
    assert r.headers["location"].startswith("/wizard?step=3")
    t = db.list_targets()[0]

    page = c.get("/wizard?step=3").text
    assert f"/targets/{t.id}/preflight" in page
    pf = c.post(f"/targets/{t.id}/preflight")
    assert pf.status_code == 200 and "pf-pass" in pf.text
    assert db.get_target(t.id).preflight_status == "pass"

    r = c.post(
        "/wizard/settings",
        data={
            "tactics": ["execution", "persistence"],
            "channels": ["winrm"],
            "difficulty": "1",
            "noise": "0.2",
            "profile": "commodity-loader",
            "linger_min": "5",
            "allow_system_changes": "on",
        },
        follow_redirects=False,
    )
    assert r.headers["location"] == "/wizard?step=5"
    r = c.post("/wizard/finish", follow_redirects=False)
    assert r.headers["location"].startswith("/")
    s = db.get_settings()
    assert s["paused"]  # still paused after the wizard
    assert "wizard_done" not in s
    assert s["allow_system_changes"] and s["difficulty"] == 1 and s["linger_min"] == 5

    dash = c.get("/")
    assert dash.status_code == 200 and "Start continuous mode" in dash.text
    assert "For lab networks you own or are authorized to test." in dash.text


def test_settings_persist(fresh):
    c, app = fresh
    data = {
        "scope_cidrs": "192.168.56.0/24\n10.20.0.0/16",
        "tactics": ["discovery"],
        "channels": ["wmi"],
        "difficulty": "3",
        "noise": "0.8",
        "profile": "insider-data-theft",
        "linger_min": "15",
        "frequency_min": "45",
        "active_start": "8",
        "active_end": "22",
        "syslog_host": "",
        "syslog_port": "514",
        "syslog_protocol": "tcp",
        "syslog_when": "complete",
    }
    r = c.post("/settings", data=data, follow_redirects=False)
    assert "ok=" in r.headers["location"]
    s = app.state.db.get_settings()
    assert s["scope_cidrs"] == ["192.168.56.0/24", "10.20.0.0/16"]
    assert s["tactics"] == ["discovery"] and s["channels"] == ["wmi"]
    assert s["difficulty"] == 3 and s["noise"] == 0.8 and s["profile"] == "insider-data-theft"
    assert s["frequency_min"] == 45 and s["allow_system_changes"] is False
    assert s["syslog_enabled"] is False and s["syslog_protocol"] == "tcp"
    page = c.get("/settings").text
    assert "10.20.0.0/16" in page

    r = c.post("/settings", data={**data, "channels": []}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = c.post("/settings", data={**data, "scope_cidrs": "0.0.0.0/0"}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_target_pages_never_show_password(fresh):
    c, app = fresh
    app.state.db.update_settings(scope_cidrs=["192.168.56.0/24"])
    c.post(
        "/targets",
        data={
            "mode": "agentless",
            "host": "192.168.56.10",
            "username": "u",
            "password": "Sup3rS3cret!",
        },
    )
    t = app.state.db.list_targets()[0]
    for path in ("/targets", f"/targets/{t.id}/edit", "/"):
        assert "Sup3rS3cret!" not in c.get(path).text
        assert t.password_enc not in c.get(path).text


def test_preflight_failure_and_fix_script(fresh):
    c, app = fresh
    app.state.db.update_settings(scope_cidrs=["192.168.56.0/24"])
    app.state.preflight_overrides = {
        "port_probe": lambda addr, port: "timeout" if port == 5985 else "connected",
        "smb_probe": lambda addr, creds: SmbProbe(
            True, False, "SessionError: STATUS_ACCESS_DENIED"
        ),
    }
    c.post(
        "/targets",
        data={"mode": "agentless", "host": "192.168.56.10", "username": "u", "password": "p"},
    )
    t = app.state.db.list_targets()[0]
    html = c.post(f"/targets/{t.id}/preflight").text
    assert "pf-fail" in html and "fix-script" in html
    script = c.get(f"/targets/{t.id}/fix-script.ps1").text
    assert "$SpoorHost = '192.168.56.2'" in script
    assert "Enable-PSRemoting" in script and "LocalAccountTokenFilterPolicy" in script


def test_run_now_and_reveal_pages(fresh):
    c, app = fresh
    db = app.state.db
    db.update_settings(scope_cidrs=["192.168.56.0/24"])
    tid = db.add_target(
        name="w", host="192.168.56.10", username="u", password="p", domain="", now=1
    )
    db.set_preflight(tid, "pass", [], 1)
    r = c.post("/run", data={"seed": "77"}, follow_redirects=False)
    loc = r.headers["location"]
    assert loc.startswith("/campaigns/")
    page = c.get(loc.split("?")[0]).text
    assert "Answer key hidden" in page and ">77</code>" in page
    cid = int(loc.split("/")[2].split("?")[0])
    first = db.campaign_steps(cid)[0]
    assert first["command"] not in page  # nothing spoiled before reveal
    c.post(f"/campaigns/{cid}/reveal")
    page = c.get(f"/campaigns/{cid}").text
    assert "Export JSON" in page and first["name"] in page
    assert "77" in c.get("/campaigns").text

    r = c.post("/run", data={"seed": "abc"}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_kill_and_start_buttons(fresh):
    c, app = fresh
    db = app.state.db
    db.update_settings(scope_cidrs=["192.168.56.0/24"])
    tid = db.add_target(
        name="w", host="192.168.56.10", username="u", password="p", domain="", now=1
    )
    db.set_preflight(tid, "warn", [], 1)  # warnings are enough
    c.post("/start")
    assert app.state.db.get_settings()["paused"] is False
    c.post("/kill")
    assert app.state.db.get_settings()["paused"] is True


def test_status_partial(fresh):
    c, app = fresh
    assert "Paused" in c.get("/partials/status").text


def test_cross_origin_form_post_refused(fresh):
    c, _ = fresh
    r = c.post("/start", headers={"Origin": "http://attacker.example"})
    assert r.status_code == 403


def test_app_refuses_to_start_without_password(tmp_path):
    from spoor.config import ConfigError, load_config

    with pytest.raises(ConfigError, match="SPOOR_ADMIN_PASSWORD"):
        load_config({"SPOOR_ADVERTISE_HOST": "10.0.0.5", "SPOOR_DATA_DIR": str(tmp_path)})
    with pytest.raises(ConfigError, match="SPOOR_ADVERTISE_HOST"):
        load_config({"SPOOR_ADMIN_PASSWORD": "long-enough", "SPOOR_DATA_DIR": str(tmp_path)})
    cfg = load_config({"SPOOR_ADMIN_PASSWORD": "long-enough", "SPOOR_ADVERTISE_HOST": "10.0.0.5"})
    assert cfg.sink_url == "http://10.0.0.5:8000/sink"
    assert "long-enough" not in repr(cfg)


# ---------------------------------------------------------------------- onboarding
def _steps(html: str) -> dict[str, bool]:
    """Parse the Get started checklist into {step: done}."""
    import re

    return {
        m.group(1): m.group(2) == "true"
        for m in re.finditer(r'data-step="(\w+)" data-done="(true|false)"', html)
    }


def test_get_started_checklist_tracks_each_step(fresh):
    c, app = fresh
    db = app.state.db
    page = c.get("/").text
    assert _steps(page) == {"scope": False, "target": False, "preflight": False, "campaign": False}

    db.update_settings(scope_cidrs=["192.168.56.0/24"])
    assert _steps(c.get("/").text)["scope"] is True
    assert "1 of 4" in c.get("/").text

    tid = db.add_target(
        name="w", host="192.168.56.10", username="u", password="p", domain="", now=1
    )
    page = c.get("/").text
    assert _steps(page)["target"] is True and _steps(page)["preflight"] is False
    assert "No target has passed preflight yet" in page  # run/start explain what's missing

    db.set_preflight(tid, "fail", [], 1)
    assert _steps(c.get("/").text)["preflight"] is False
    db.set_preflight(tid, "warn", [], 1)
    page = c.get("/").text
    assert _steps(page)["preflight"] is True and "3 of 4" in page
    assert "No target has passed preflight yet" not in page

    c.post("/run", data={"seed": "5"})
    page = c.get("/").text
    assert "all set" in page and "4 of 4" in page and "Dismiss" in page
    assert _steps(page) == {}  # the list collapses to the success state

    r = c.post("/onboarding/dismiss", follow_redirects=False)
    assert r.headers["location"] == "/"
    assert db.get_settings()["onboarding_dismissed"] is True
    assert "Get started" not in c.get("/").text and "all set" not in c.get("/").text


def test_dismiss_refused_until_complete(fresh):
    c, app = fresh
    r = c.post("/onboarding/dismiss", follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert app.state.db.get_settings()["onboarding_dismissed"] is False


def test_run_and_start_rejected_server_side_without_eligible_target(fresh):
    c, app = fresh
    db = app.state.db
    page = c.get("/").text
    assert "disabled" in page  # UI disables them, but the server must refuse too

    for path in ("/start", "/run"):
        r = c.post(path, data={"seed": "1"}, follow_redirects=False)
        assert r.headers["location"].startswith("/?err="), path
        assert "scope" in r.headers["location"].lower()

    db.update_settings(scope_cidrs=["192.168.56.0/24"])
    tid = db.add_target(
        name="w", host="192.168.56.10", username="u", password="p", domain="", now=1
    )
    db.set_preflight(tid, "fail", [], 1)
    r = c.post("/start", follow_redirects=False)
    assert "preflight" in r.headers["location"].lower()
    r = c.post("/run", data={}, follow_redirects=False)
    assert "preflight" in r.headers["location"].lower()
    assert db.get_settings()["paused"] is True
    assert db.query_one("SELECT COUNT(*) AS n FROM campaigns")["n"] == 0
    assert c.post("/api/start").status_code == 409  # the API refuses the same way


def test_wizard_is_optional_and_skippable(fresh):
    c, app = fresh
    for step in range(1, 6):
        page = c.get(f"/wizard?step={step}").text
        assert "Skip for now" in page and 'href="/"' in page, step
        assert "Back" in page, step
    # Finishing with nothing done just returns to the Dashboard; no flag, no gate.
    r = c.post("/wizard/finish", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/?")
    assert c.get("/", follow_redirects=False).status_code == 200


def test_wizard_prefills_existing_data(fresh):
    c, app = fresh
    db = app.state.db
    db.update_settings(scope_cidrs=["10.20.0.0/16"])
    db.add_target(name="dc01", host="10.20.4.21", username="u", password="p", domain="", now=1)
    t2 = db.add_target(name="ws01", host="10.20.4.22", username="u", password="p", domain="", now=1)
    assert "10.20.0.0/16" in c.get("/wizard?step=1").text
    step2 = c.get("/wizard?step=2").text
    assert "dc01" in step2 and "ws01" in step2 and "Add another target" in step2
    assert f"/targets/{t2}/preflight" in c.get("/wizard?step=3").text  # newest by default
    t1 = db.list_targets()[0].id
    assert f"/targets/{t1}/preflight" in c.get(f"/wizard?step=3&target={t1}").text


def test_legacy_wizard_done_key_is_ignored(db):
    db.execute("INSERT INTO settings(key, value) VALUES('wizard_done', 'true')")
    s = db.get_settings()
    assert "wizard_done" not in s and s["onboarding_dismissed"] is False
    db.update_settings(paused=True)  # still writable


def test_empty_states_point_to_next_action(fresh):
    c, app = fresh
    assert "/settings#safety" in c.get("/targets").text  # no scope yet
    assert "/settings#safety" in c.get("/campaigns").text
    app.state.db.update_settings(scope_cidrs=["192.168.56.0/24"])
    assert 'data-open-dialog="add-target"' in c.get("/targets").text
    assert "/targets#add-target" in c.get("/campaigns").text


# ---------------------------------------------------------------------- brand assets
def test_brand_icons_and_manifest_are_linked_and_served(fresh):
    import re

    c, _ = fresh
    page = c.get("/").text
    assert "favicon.svg" not in page
    linked = re.findall(r'(?:href|src)="(/static/[^"]+\.(?:ico|png|webmanifest))"', page)
    for path in {
        "/static/favicon.ico",
        "/static/favicon-32.png",
        "/static/apple-touch-icon.png",
        "/static/site.webmanifest",
        "/static/logo-sidebar.png",
        "/static/logo-sidebar-light.png",
        "/static/logo-mark.png",
    }:
        assert path in linked, path
    for path in set(linked):
        assert c.get(path).status_code == 200, path
    manifest = c.get("/static/site.webmanifest").json()
    assert manifest["name"] == "Spoor" and manifest["theme_color"] == "#0F1115"
    for icon in manifest["icons"]:
        assert c.get(icon["src"]).status_code == 200
    assert "/static/logo-lockup.png" in c.get("/wizard").text

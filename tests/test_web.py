import json

import pytest
from fastapi.testclient import TestClient

from spoor.executors.base import DONE, FakeExecutor, Result
from spoor.main import create_app
from spoor.preflight import POSTURE_SCRIPT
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


def responder(target, shell, command):
    if command == POSTURE_SCRIPT:
        return Result(DONE, exit_code=0, output=json.dumps(POSTURE))
    return Result(DONE, exit_code=0, output="lab\\spoor-svc")


@pytest.fixture
def fresh(config, db, clock):
    fake = FakeExecutor(responder=responder)
    app = create_app(config, executors={"winrm": fake, "wmi": fake}, clock=clock, db=db)
    app.state.preflight_overrides = {
        "port_check": lambda addr, port: True,
        "share_check": lambda addr, creds: (True, "ADMIN$ readable"),
    }
    with TestClient(app) as c:
        c.auth = AUTH
        yield c, app


def test_pages_require_auth(fresh):
    c, _ = fresh
    for path in ("/", "/wizard", "/targets", "/settings", "/campaigns"):
        assert c.get(path, auth=None).status_code == 401, path
        assert c.get(path, auth=("admin", "nope")).status_code == 401, path


def test_fresh_install_redirects_to_wizard(fresh):
    c, _ = fresh
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/wizard"


def test_wizard_flow(fresh):
    c, app = fresh
    db = app.state.db
    assert "Scope" in c.get("/wizard").text

    r = c.post("/wizard/scope", data={"scope_cidrs": "8.8.8.0/24"}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = c.post("/wizard/scope", data={"scope_cidrs": "192.168.56.0/24"}, follow_redirects=False)
    assert r.headers["location"] == "/wizard?step=2"
    assert db.get_settings()["scope_cidrs"] == ["192.168.56.0/24"]

    target = {"host": "192.168.56.10", "username": "spoor-svc", "password": "Pw-123456"}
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
    assert s["wizard_done"] and s["paused"]  # still paused after the wizard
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
    app.state.db.update_settings(scope_cidrs=["192.168.56.0/24"], wizard_done=True)
    c.post("/targets", data={"host": "192.168.56.10", "username": "u", "password": "Sup3rS3cret!"})
    t = app.state.db.list_targets()[0]
    for path in ("/targets", f"/targets/{t.id}/edit", "/"):
        assert "Sup3rS3cret!" not in c.get(path).text
        assert t.password_enc not in c.get(path).text


def test_preflight_failure_and_fix_script(fresh):
    c, app = fresh
    app.state.db.update_settings(scope_cidrs=["192.168.56.0/24"], wizard_done=True)
    app.state.preflight_overrides = {
        "port_check": lambda addr, port: port != 5985,
        "share_check": lambda addr, creds: (False, "STATUS_ACCESS_DENIED"),
    }
    c.post("/targets", data={"host": "192.168.56.10", "username": "u", "password": "p"})
    t = app.state.db.list_targets()[0]
    html = c.post(f"/targets/{t.id}/preflight").text
    assert "pf-fail" in html and "fix-script" in html
    script = c.get(f"/targets/{t.id}/fix-script.ps1").text
    assert "$SpoorHost = '192.168.56.2'" in script
    assert "Enable-PSRemoting" in script and "LocalAccountTokenFilterPolicy" in script


def test_run_now_and_reveal_pages(fresh):
    c, app = fresh
    db = app.state.db
    db.update_settings(scope_cidrs=["192.168.56.0/24"], wizard_done=True)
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
    app.state.db.update_settings(wizard_done=True)
    c.post("/start")
    assert app.state.db.get_settings()["paused"] is False
    c.post("/kill")
    assert app.state.db.get_settings()["paused"] is True


def test_status_partial(fresh):
    c, app = fresh
    app.state.db.update_settings(wizard_done=True)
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

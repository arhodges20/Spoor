from tests.conftest import AUTH


def test_healthz_no_auth(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["ok"]


def test_api_requires_auth(client):
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status", auth=("admin", "wrong")).status_code == 401
    assert client.post("/api/kill").status_code == 401
    assert client.get("/api/status", auth=AUTH).status_code == 200


def test_status_paused_by_default(client):
    s = client.get("/api/status", auth=AUTH).json()
    assert s["paused"] is True and s["next_campaign_at"] is None


def test_run_campaign_and_hidden_key(client):
    r = client.post("/api/campaigns", json={"seed": 5}, auth=AUTH)
    assert r.status_code == 201
    cid = r.json()["id"]
    assert r.json()["seed"] == 5
    detail = client.get(f"/api/campaigns/{cid}", auth=AUTH).json()
    assert detail["answer_key"] == "hidden"
    assert "timeline" not in detail
    assert client.get(f"/api/campaigns/{cid}/export", auth=AUTH).status_code == 403

    revealed = client.post(f"/api/campaigns/{cid}/reveal", auth=AUTH).json()
    assert revealed["timeline"]
    export = client.get(f"/api/campaigns/{cid}/export", auth=AUTH)
    assert export.status_code == 200
    assert "attachment" in export.headers["content-disposition"]
    body = export.json()
    assert set(body) == {"spoor_answer_key", "campaign", "counts", "timeline"}
    assert body["campaign"]["id"] == cid


def test_api_refuses_command_text(client):
    r = client.post("/api/campaigns", json={"command": "format c:"}, auth=AUTH)
    assert r.status_code == 422
    r = client.post("/api/campaigns", json={"technique": "x", "seed": 1}, auth=AUTH)
    assert r.status_code == 422


def test_campaign_list(client):
    client.post("/api/campaigns", json={"seed": 1}, auth=AUTH)
    rows = client.get("/api/campaigns", auth=AUTH).json()
    assert rows[0]["seed"] == 1 and rows[0]["steps_total"] > 0


def test_start_pause_kill(client, app):
    assert client.post("/api/start", auth=AUTH).json()["paused"] is False
    assert client.post("/api/pause", auth=AUTH).json()["paused"] is True
    client.post("/api/campaigns", json={"seed": 1}, auth=AUTH)
    r = client.post("/api/kill", auth=AUTH).json()
    assert r["aborted"] > 0
    assert app.state.db.get_settings()["paused"] is True


def test_cross_origin_post_refused(client):
    r = client.post("/api/kill", auth=AUTH, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    r = client.post("/api/kill", auth=AUTH, headers={"Origin": "null"})
    assert r.status_code == 403
    r = client.post("/api/kill", auth=AUTH, headers={"Origin": "http://testserver"})
    assert r.status_code == 200


def test_unknown_campaign_404(client):
    assert client.get("/api/campaigns/999", auth=AUTH).status_code == 404
    assert client.post("/api/campaigns/999/reveal", auth=AUTH).status_code == 404


def test_techniques_listing(client):
    rows = client.get("/api/techniques", auth=AUTH).json()
    assert len(rows) >= 40 and "command" not in rows[0]


# ------------------------------------------------------------------ sink
def test_sink_endpoints_no_auth(client):
    assert client.get("/sink/beacon/deadbeef").status_code == 204
    r = client.get("/sink/stage/deadbeef.ps1")
    assert r.status_code == 200 and r.text.strip() == "Write-Output 'spoor stage'"
    assert client.post("/sink/up/deadbeef", content=b"x" * 4096).status_code == 204
    r = client.get("/sink/benign")
    assert r.status_code == 200 and "<html" in r.text


def test_sink_rejects_bad_tokens_and_big_uploads(client):
    assert client.get("/sink/beacon/not-hex!").status_code in (404, 422)
    assert client.post("/sink/up/deadbeef", content=b"x" * (64 * 1024 + 1)).status_code == 413


def test_sink_hits_linked_to_campaign(client, app):
    cid = client.post("/api/campaigns", json={"seed": 1}, auth=AUTH).json()["id"]
    step = app.state.db.campaign_steps(cid)[0]
    client.get(f"/sink/beacon/{step['token']}", headers={"User-Agent": "Mozilla/4.0"})
    hits = app.state.db.campaign_hits(cid)
    assert len(hits) == 1 and hits[0]["step_id"] == step["id"]
    assert hits[0]["user_agent"] == "Mozilla/4.0"


def test_sink_upload_body_not_stored(client, app):
    client.post("/sink/up/deadbeef", content=b"SECRETDATA" * 10)
    rows = app.state.db.query("SELECT * FROM sink_hits")
    assert "SECRETDATA" not in repr(rows)
    assert rows[-1]["bytes"] == 100


def test_sink_rate_limited():
    from spoor.sink import RateLimiter

    rl = RateLimiter(limit=3, window=10)
    assert all(rl.allow("a", now=t) for t in (0, 1, 2))
    assert not rl.allow("a", now=3)
    assert rl.allow("b", now=3)
    assert rl.allow("a", now=11)

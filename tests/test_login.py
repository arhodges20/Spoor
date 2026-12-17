"""Sign-in page and session cookie for the web UI (HTTP Basic stays on /api/*)."""

import pytest
from fastapi.testclient import TestClient

from spoor.web.session import COOKIE, LIFETIME_S, MAX_FAILURES, WINDOW_S, safe_next
from tests.conftest import AUTH

EVIL = {"Origin": "http://evil.example"}


@pytest.fixture
def anon(app):
    with TestClient(app) as c:
        yield c


def sign_in(c, username=AUTH[0], password=AUTH[1], **extra):
    data = {"username": username, "password": password, **extra}
    return c.post("/login", data=data, follow_redirects=False)


def test_unauthenticated_ui_redirects_to_login(anon):
    r = anon.get("/campaigns?tab=all", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login?next=/campaigns%3Ftab%3Dall"
    # HTMX polls get a full-page redirect instruction instead of a swapped-in login form.
    r = anon.get("/partials/status", headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.status_code == 401 and r.headers["HX-Redirect"] == "/login?next=/partials/status"
    page = anon.get("/login").text
    assert "Sign in" in page and 'name="password"' in page
    assert "For lab networks you own or are authorized to test." in page


def test_good_password_sets_a_strict_httponly_cookie(anon):
    r = sign_in(anon, next="/targets")
    assert r.status_code == 303 and r.headers["location"] == "/targets"
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{COOKIE}=")
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie
    assert f"Max-Age={LIFETIME_S}" in cookie
    assert AUTH[1] not in cookie
    assert anon.get("/targets").status_code == 200
    # Already signed in: the login page sends you on.
    assert anon.get("/login", follow_redirects=False).headers["location"] == "/"


def test_bad_password_rejected(anon, caplog):
    r = sign_in(anon, password="wrong-password")
    assert r.status_code == 401
    assert "Wrong username or password." in r.text
    assert COOKIE not in r.headers.get("set-cookie", "")
    assert sign_in(anon, username="root").status_code == 401
    assert "wrong-password" not in caplog.text  # the attempt is logged, the secret is not
    assert anon.get("/", follow_redirects=False).status_code == 303


def test_failed_sign_ins_are_rate_limited(anon, clock):
    for _ in range(MAX_FAILURES):
        assert sign_in(anon, password="nope").status_code == 401
    r = sign_in(anon)  # even the right password is refused while limited
    assert r.status_code == 429 and "Too many failed sign-ins" in r.text
    assert COOKIE not in r.headers.get("set-cookie", "")
    clock.advance(WINDOW_S + 1)
    assert sign_in(anon).status_code == 303


def test_success_resets_the_failure_count(anon):
    for _ in range(MAX_FAILURES - 1):
        sign_in(anon, password="nope")
    assert sign_in(anon).status_code == 303
    for _ in range(MAX_FAILURES - 1):
        assert sign_in(anon, password="nope").status_code == 401


def test_logout_clears_and_revokes_the_session(anon):
    sign_in(anon)
    token = anon.cookies.get(COOKIE)
    assert 'action="/logout"' in anon.get("/").text  # sidebar Sign out
    r = anon.post("/logout", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    assert f'{COOKIE}=""' in r.headers["set-cookie"]
    assert "Signed out." in anon.get(r.headers["location"]).text
    anon.cookies.clear()
    assert anon.get("/", follow_redirects=False).status_code == 303
    # A copied cookie doesn't outlive sign-out.
    anon.cookies.set(COOKIE, token)
    assert anon.get("/", follow_redirects=False).status_code == 303


def test_session_expires_after_12_hours(anon, clock):
    sign_in(anon)
    clock.advance(LIFETIME_S - 60)
    assert anon.get("/").status_code == 200
    clock.advance(120)
    assert anon.get("/", follow_redirects=False).status_code == 303


def test_tampered_or_foreign_cookie_rejected(anon, app):
    sign_in(anon)
    token = anon.cookies.get(COOKIE)
    payload, sig = token.split(".")
    anon.cookies.clear()
    anon.cookies.set(COOKIE, payload[:-2] + "xx." + sig)
    assert anon.get("/", follow_redirects=False).status_code == 303
    # A token signed with another key (another install, or after key rotation) is refused.
    app.state.session_key = b"\x00" * 32
    anon.cookies.clear()
    anon.cookies.set(COOKIE, token)
    assert anon.get("/", follow_redirects=False).status_code == 303


def test_api_still_uses_basic_auth(anon):
    assert anon.get("/api/status").status_code == 401
    assert anon.get("/api/status").headers["www-authenticate"].startswith("Basic")
    assert anon.get("/api/status", auth=("admin", "nope")).status_code == 401
    assert anon.get("/api/status", auth=AUTH).status_code == 200
    sign_in(anon)  # the UI's session works for the API too
    assert anon.get("/api/status").status_code == 200


def test_api_basic_auth_shares_the_rate_limit(anon, clock):
    for _ in range(MAX_FAILURES):
        assert anon.get("/api/status", auth=("admin", "nope")).status_code == 401
    assert anon.get("/api/status", auth=AUTH).status_code == 429
    assert sign_in(anon).status_code == 429  # one budget per IP, page or API
    clock.advance(WINDOW_S + 1)
    assert anon.get("/api/status", auth=AUTH).status_code == 200


def test_cross_origin_posts_still_refused(anon, app):
    # Login CSRF: another site can't sign the browser in.
    r = anon.post("/login", data={"username": AUTH[0], "password": AUTH[1]}, headers=EVIL)
    assert r.status_code == 403 and COOKIE not in anon.cookies
    sign_in(anon)
    db = app.state.db
    assert anon.post("/start", headers=EVIL, follow_redirects=False).status_code == 403
    assert db.get_settings()["paused"]
    assert anon.post("/kill", headers=EVIL, follow_redirects=False).status_code == 403
    assert anon.post("/logout", headers=EVIL, follow_redirects=False).status_code == 403
    assert anon.get("/").status_code == 200  # still signed in
    r = anon.post("/start", headers={"Origin": "http://testserver"}, follow_redirects=False)
    assert r.status_code == 303 and not db.get_settings()["paused"]


def test_redirect_after_sign_in_stays_local():
    assert safe_next("/targets?x=1") == "/targets?x=1"
    for bad in ("//evil.example/", "https://evil.example/", "/\\evil.example", "", None):
        assert safe_next(bad) == "/"


def test_offsite_next_ignored(anon):
    r = sign_in(anon, next="//evil.example/")
    assert r.headers["location"] == "/"


def test_health_and_sink_stay_public(anon):
    assert anon.get("/healthz").status_code == 200
    assert anon.get("/sink/benign").status_code == 200
    r = anon.get("/sink/beacon/abc", follow_redirects=False)
    assert r.status_code not in (303, 401)  # lab hosts call these with no session

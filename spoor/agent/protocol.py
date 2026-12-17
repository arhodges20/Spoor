"""Signing for the agent protocol: HMAC-SHA256 over requests *and* responses.

Request (agent -> Spoor) headers::

    X-Spoor-Agent:     <agent uid>
    X-Spoor-Timestamp: <unix seconds>
    X-Spoor-Nonce:     <32 hex chars, fresh per request>
    X-Spoor-Sig:       HMAC(secret, "spoor-req-v1\\n" ts "\\n" nonce "\\n" METHOD "\\n"
                            path_with_query "\\n" sha256hex(body))

Response (Spoor -> agent) headers::

    X-Spoor-Timestamp: <unix seconds>
    X-Spoor-Sig:       HMAC(secret, "spoor-resp-v1\\n" ts "\\n" request_nonce "\\n"
                            status_code "\\n" sha256hex(body))

* The full path **including the query string** is signed, exactly as sent.
* A response is bound to the request's nonce, so a captured response can't be replayed to an
  agent later: the agent checks it against the nonce it just generated.
* The ``-v1`` prefixes keep request and response signatures from ever validating as each other.
* All comparisons are constant time.
* Freshness: a request is refused if its timestamp is more than ``SKEW_S`` from now, if its
  nonce was already seen inside that window, or if it is older than the moment this Spoor
  process started (the nonce cache lives in memory, so a restart must not reopen a replay
  window).

Plain HTTP gives integrity and authenticity, not confidentiality: anyone on the lab network
can read tasks and results. See docs/design/agent-mode.md.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading

SKEW_S = 300
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{1,12}$")
AGENT_UID_RE = re.compile(r"^[0-9a-f]{32}$")

H_AGENT = "X-Spoor-Agent"
H_TIMESTAMP = "X-Spoor-Timestamp"
H_NONCE = "X-Spoor-Nonce"
H_SIG = "X-Spoor-Sig"


def body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _mac(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def request_mac(
    key: bytes, timestamp: str, nonce: str, method: str, path_with_query: str, body: bytes
) -> str:
    text = "\n".join(
        ("spoor-req-v1", timestamp, nonce, method.upper(), path_with_query, body_hash(body))
    )
    return _mac(key, text)


def response_mac(
    key: bytes, timestamp: str, request_nonce: str, status_code: int, body: bytes
) -> str:
    text = "\n".join(("spoor-resp-v1", timestamp, request_nonce, str(status_code), body_hash(body)))
    return _mac(key, text)


def macs_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("ascii", "replace"), b.encode("ascii", "replace"))


class ReplayGuard:
    """Freshness and replay checks for signed requests (thread-safe, in memory)."""

    def __init__(self, started_at: float, skew_s: float = SKEW_S):
        self.started_at = started_at
        self.skew_s = skew_s
        self._seen: dict[tuple[str, str], float] = {}  # (agent, nonce) -> expiry
        self._lock = threading.Lock()

    def fresh(self, timestamp: str, now: float) -> str | None:
        """None if the timestamp is acceptable, else why not. Call before checking the MAC."""
        if not TIMESTAMP_RE.match(timestamp or ""):
            return "missing or malformed timestamp"
        ts = int(timestamp)
        if ts < int(self.started_at):
            return "request predates this Spoor process (possible replay)"
        if abs(now - ts) > self.skew_s:
            return f"clock skew over {int(self.skew_s)} s (sync the target's clock)"
        return None

    def remember(self, agent_uid: str, nonce: str, now: float) -> bool:
        """Record a nonce. False if it was already used (a replay). Call after the MAC."""
        with self._lock:
            self._seen = {k: exp for k, exp in self._seen.items() if exp > now}
            key = (agent_uid, nonce)
            if key in self._seen:
                return False
            self._seen[key] = now + 2 * self.skew_s
            return True

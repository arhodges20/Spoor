"""Agent mode: a PowerShell agent on the target pulls signed tasks from Spoor.

* ``templates``  the allowlist of technique command templates and the verifier that keeps
                 safety rule 1 true end to end (the agent re-checks every command it is sent).
* ``protocol``   HMAC signing of requests and responses, timestamps, nonces, replay guard.
* ``service``    enrollment, handing out due steps, recording results (DB-facing logic).
* ``launch``     how the agent starts each shell (mirrored by agent.ps1).
* ``ps/``        agent.ps1 and the install script template, served by ``web/agent_routes.py``.

See docs/design/agent-mode.md.
"""

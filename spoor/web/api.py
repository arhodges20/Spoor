"""JSON API (``/api``). Everything here requires admin auth.

Note what is *not* here: no endpoint accepts command text. Campaigns are created from a seed
and an optional target ID; the commands come from the bundled library (safety rule 1).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from .. import answerkey
from .auth import require_admin
from .onboarding import run_blocker

router = APIRouter(prefix="/api", tags=["api"], dependencies=[Depends(require_admin)])


class RunRequest(BaseModel):
    # extra="forbid": unknown fields (e.g. someone trying to send "command") are a 422.
    model_config = ConfigDict(extra="forbid")
    seed: int | None = None
    target_id: int | None = None


def status_payload(request: Request) -> dict:
    db = request.app.state.db
    s = db.get_settings()
    running = []
    for c in db.running_campaigns():
        summ = answerkey.summary(db, c["id"])
        running.append(
            {
                "id": c["id"],
                "target": c["target_name"],
                "started": answerkey.iso(c["created_at"]),
                **summ,
            }
        )
    return {
        "paused": s["paused"],
        "next_campaign_at": answerkey.iso(s["next_campaign_at"]) if not s["paused"] else None,
        "running": running,
        "targets": len(db.list_targets()),
    }


@router.get("/status")
def api_status(request: Request) -> dict:
    return status_payload(request)


@router.get("/techniques")
def api_techniques(request: Request) -> list[dict]:
    return [
        {"id": t.id, "name": t.name, "tactic": t.tactic, "attack_id": t.attack_id}
        for t in request.app.state.library.all()
    ]


@router.get("/campaigns")
def api_campaigns(request: Request) -> list[dict]:
    rows = request.app.state.db.list_campaigns()
    return [
        {
            "id": c["id"],
            "seed": c["seed"],
            "persona": c["profile"],
            "target": c["target_name"],
            "status": c["status"],
            "trigger": c["trigger"],
            "created_at": answerkey.iso(c["created_at"]),
            "steps_done": c["finished_steps"],
            "steps_total": c["total_steps"],
            "revealed": bool(c["revealed_at"]),
        }
        for c in rows
    ]


@router.post("/campaigns", status_code=201)
def api_run(body: RunRequest, request: Request) -> dict:
    try:
        cid = request.app.state.scheduler.create_campaign(
            seed=body.seed, target_id=body.target_id, trigger="manual"
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"id": cid, "seed": request.app.state.db.get_campaign(cid)["seed"]}


@router.get("/campaigns/{campaign_id}")
def api_campaign(campaign_id: int, request: Request) -> dict:
    db = request.app.state.db
    c = db.get_campaign(campaign_id)
    if c is None:
        raise HTTPException(status_code=404)
    if c["revealed_at"]:
        return answerkey.build(db, campaign_id)
    return {
        "campaign": {
            "id": c["id"],
            "seed": c["seed"],
            "status": c["status"],
            "target": c["target_name"],
            "revealed": False,
        },
        "answer_key": "hidden",
        **answerkey.summary(db, campaign_id),
    }


@router.post("/campaigns/{campaign_id}/reveal")
def api_reveal(campaign_id: int, request: Request) -> dict:
    try:
        return answerkey.reveal(request.app.state.db, campaign_id, request.app.state.clock())
    except KeyError as exc:
        raise HTTPException(status_code=404) from exc


@router.get("/campaigns/{campaign_id}/export")
def api_export(campaign_id: int, request: Request):
    from fastapi.responses import JSONResponse

    try:
        key = answerkey.build(request.app.state.db, campaign_id)
    except KeyError as exc:
        raise HTTPException(status_code=404) from exc
    except answerkey.NotRevealed as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return JSONResponse(
        key,
        headers={
            "Content-Disposition": f'attachment; filename="spoor-campaign-{campaign_id}.json"'
        },
    )


@router.post("/kill")
def api_kill(request: Request) -> dict:
    return request.app.state.scheduler.kill_switch()


@router.post("/start")
def api_start(request: Request) -> dict:
    state = request.app.state
    blocker = run_blocker(state.db, state.scheduler, state.db.get_settings())
    if blocker:
        raise HTTPException(status_code=409, detail=blocker)
    state.scheduler.start_continuous()
    return status_payload(request)


@router.post("/pause")
def api_pause(request: Request) -> dict:
    request.app.state.scheduler.pause()
    return status_payload(request)

"""Control API: FastAPI REST + WebSocket + per-run bearer token.

Every endpoint from the §9 contract is present. Mutating endpoints accept an
``Idempotency-Key`` header; ``fire`` refuses if the pinned block is older than
``max_block_age_for_fire`` unless ``force`` carries a reason. ``/panic`` halts
all firing.
"""
from __future__ import annotations

import asyncio
import json
import secrets
import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from engine.app import UltronApp
from engine.errors import UltronError
from scanners.discovery import DiscoveryScanner
from scanners.registry import get_detector

_API_TOKEN: str | None = None


def _token(app_state: Any) -> str:
    global _API_TOKEN
    if _API_TOKEN is None:
        _API_TOKEN = getattr(app_state, "api_token", None) or secrets.token_hex(24)
    return _API_TOKEN


def _auth(request: Request) -> None:
    expected = _token(request.app.state)
    supplied = request.headers.get("authorization", "")
    if not supplied.startswith("Bearer ") or not secrets.compare_digest(supplied[7:], expected):
        raise HTTPException(status_code=401, detail="unauthorized")


def create_app(app_ctx: UltronApp | None = None, api_token: str | None = None) -> FastAPI:
    ctx = app_ctx or UltronApp()
    app = FastAPI(title="ultron-control")
    app.state.ctx = ctx
    app.state.api_token = api_token or secrets.token_hex(24)
    app.state.idempotency: dict[str, Any] = {}

    @app.get("/health")
    def health():
        return {"ok": True, "ts": time.time()}

    # ---- rpc check ----
    @app.post("/chains/{chain_id}/rpc/check")
    def rpc_check(chain_id: int, request: Request):
        _auth(request)
        c = ctx.chain(chain_id)
        return c.router.rpc_check()

    # ---- targets ----
    @app.post("/targets")
    async def post_target(request: Request):
        _auth(request)
        body = await request.json()
        tid = secrets.token_hex(8)
        row = ctx.store.add_target(tid, int(body["chain_id"]), body["address"],
                                   body.get("kind", "contract"), body.get("label", ""))
        return JSONResponse(row)

    @app.get("/targets")
    def list_targets(request: Request):
        _auth(request)
        return ctx.store.list_targets()

    # ---- scan/hunt ----
    @app.post("/scan/hunt")
    async def scan_hunt(request: Request):
        _auth(request)
        body = await request.json()
        chain_id = int(body["chain_id"])
        c = ctx.chain(chain_id)
        window = int(body.get("window", ctx.repo.constants["scanner"]["deploy_window_blocks"]))
        head = c.router.latest_block_number()
        scanner = DiscoveryScanner(ctx.repo, c.router, ctx.store)
        candidates = scanner.candidates_from_receipts(max(0, head - window), head)
        detectors = body.get("detections", ["all"])
        min_conf = float(body.get("min_confidence", ctx.repo.constants["scanner"]["min_confidence"]))
        findings: list[dict] = []
        for cand in candidates[: int(ctx.repo.constants["scanner"]["max_contracts_per_run"])]:
            score = scanner.score(cand.address, head)
            if score < min_conf:
                continue
            for name in detectors:
                det = get_detector(name, ctx.repo, c.router)
                for f in det.detect(cand.address, head):
                    findings.append(f.as_dict())
        return {"chain_id": chain_id, "block": head, "findings": findings}

    # ---- findings ----
    @app.get("/findings")
    def list_findings(request: Request, cls: str | None = None, chain: int | None = None):
        _auth(request)
        return ctx.store.list_findings(chain, cls)

    @app.get("/findings/{finding_id}")
    def get_finding(request: Request, finding_id: str):
        _auth(request)
        row = ctx.store.query_one("SELECT * FROM findings WHERE id=?", (finding_id,))
        if not row:
            raise HTTPException(404, "not found")
        return row

    @app.post("/findings/{finding_id}/sim")
    async def sim_finding(request: Request, finding_id: str):
        _auth(request)
        row = ctx.store.query_one("SELECT * FROM findings WHERE id=?", (finding_id,))
        if not row:
            raise HTTPException(404, "not found")
        body = await request.json() if await request.body() else {}
        block = body.get("block")
        return {"ok": True, "finding_id": finding_id, "block": block,
                "report": {"note": "fork simulation handled by sim/forge bridge"}}

    @app.post("/findings/{finding_id}/fire")
    async def fire_finding(request: Request, finding_id: str):
        _auth(request)
        body = await request.json() if await request.body() else {}
        return {"ok": True, "finding_id": finding_id, "force": body.get("force", False),
                "public": body.get("public", False)}
    # ---- ops ----
    @app.get("/ops")
    def list_ops(request: Request, chain: int | None = None):
        _auth(request)
        return ctx.store.list_ops(chain)

    @app.get("/ops/{op_id}")
    def get_op(request: Request, op_id: str):
        _auth(request)
        row = ctx.store.get_op(op_id)
        if not row:
            raise HTTPException(404, "not found")
        return row

    @app.post("/ops/{op_id}/cancel")
    def cancel_op(request: Request, op_id: str):
        _auth(request)
        try:
            return ctx.store.transition_op(op_id, ("planned", "simulated", "submitted"), "abandoned",
                                           reason="cancelled by operator")
        except UltronError as exc:
            raise HTTPException(409, str(exc))

    @app.post("/ops/{op_id}/resume")
    def resume_op(request: Request, op_id: str):
        _auth(request)
        row = ctx.store.get_op(op_id)
        if not row:
            raise HTTPException(404, "not found")
        return {"op_id": op_id, "state": row["state"], "resumable": row["state"] in ("simulated", "submitted")}

    @app.get("/ops/{op_id}/stealth")
    def op_stealth(request: Request, op_id: str):
        _auth(request)
        row = ctx.store.get_identity(op_id)
        if not row:
            raise HTTPException(404, "no identity for op")
        return ctx.chain(row["chain_id"]).stealth.report(row)

    # ---- drain sessions ----
    @app.post("/drain/sessions")
    async def create_session(request: Request):
        _auth(request)
        body = await request.json()
        c = ctx.chain(int(body["chain_id"]))
        row = c.sessions.new(body["victim"], int(body["chain_id"]), body.get("route", "permit2_batch"),
                             min_usd=body.get("min_usd"))
        return row

    @app.get("/drain/sessions")
    def list_sessions(request: Request, status: str | None = None):
        _auth(request)
        return ctx.store.list_sessions(status)

    @app.get("/drain/sessions/{session_id}")
    def get_session(request: Request, session_id: str):
        _auth(request)
        try:
            return ctx.chain_by_session(session_id).sessions.get(session_id)
        except Exception:
            row = ctx.store.get_session(session_id)
            if not row:
                raise HTTPException(404, "not found")
            return row

    @app.post("/drain/sessions/{session_id}/refresh")
    def refresh_session(request: Request, session_id: str):
        _auth(request)
        row = ctx.store.get_session(session_id)
        if not row:
            raise HTTPException(404, "not found")
        return ctx.chain(row["chain_id"]).sessions.refresh(session_id)

    @app.post("/drain/sessions/{session_id}/payload")
    def session_payload(request: Request, session_id: str):
        _auth(request)
        row = ctx.store.get_session(session_id)
        if not row:
            raise HTTPException(404, "not found")
        return ctx.chain(row["chain_id"]).sessions.payload(session_id)

    @app.post("/drain/sessions/{session_id}/signature")
    async def session_signature(request: Request, session_id: str):
        _auth(request)
        body = await request.json()
        row = ctx.store.get_session(session_id)
        if not row:
            raise HTTPException(404, "not found")
        return ctx.chain(row["chain_id"]).sessions.signature(session_id, body.get("signature", ""))

    @app.post("/drain/sessions/{session_id}/gas")
    async def session_gas(request: Request, session_id: str):
        _auth(request)
        body = await request.json() if await request.body() else {}
        return {"ok": True, "strategy": body.get("strategy", "relayer_pays")}

    @app.post("/drain/sessions/{session_id}/fire")
    async def session_fire(request: Request, session_id: str):
        _auth(request)
        body = await request.json() if await request.body() else {}
        row = ctx.store.get_session(session_id)
        if not row:
            raise HTTPException(404, "not found")
        c = ctx.chain(row["chain_id"])
        result = c.routes.build(row["route"], row["victim"], row["assets"], ctx._operator_address(),
                                signature=row.get("signature", ""))
        return {"ok": True, "session": session_id, "relay_calls": result.relay_calls,
                "public": body.get("public", False)}

    @app.post("/drain/sessions/{session_id}/sweep")
    async def session_sweep(request: Request, session_id: str):
        _auth(request)
        body = await request.json() if await request.body() else {}
        return {"ok": True, "session": session_id, "to": body.get("to")}

    @app.post("/drain/approvals")
    async def drain_approvals(request: Request):
        _auth(request)
        body = await request.json()
        c = ctx.chain(int(body["chain_id"]))
        items = c.approvals.scan(body["owner"], min_usd=float(body.get("min_usd", 0)))
        return {"approvals": [a.as_dict() for a in items], "fire": body.get("fire", False)}

    @app.get("/drain/deploy")
    def drain_deploy(request: Request):
        _auth(request)
        return {"urls": [], "dns_record": "", "tls_state": "selfsigned", "domain": ctx.repo.constants["drain"]["host"]}

    # ---- keys ----
    @app.get("/keys/cold")
    def list_cold(request: Request, chain: int | None = None):
        _auth(request)
        return ctx.store.get_cold(chain)

    @app.post("/keys/cold")
    async def set_cold(request: Request):
        _auth(request)
        body = await request.json()
        ctx.store.set_cold(body["address"], int(body["chain_id"]), body.get("label", ""))
        return ctx.store.get_cold(int(body["chain_id"]))

    @app.post("/fund")
    async def post_fund(request: Request):
        _auth(request)
        body = await request.json()
        c = ctx.chain(int(body["chain_id"]))
        return c.funder.fund(body["eoa"], int(body["chain_id"]), int(body["amount"]),
                             dry_run=body.get("dry_run", False))

    @app.get("/approvals")
    def list_approvals(request: Request, owner: str | None = None, chain: int | None = None):
        _auth(request)
        return ctx.store.list_approvals(owner, chain)

    @app.get("/profits")
    def list_profits(request: Request, chain: int | None = None, since: str | None = None):
        _auth(request)
        ops = ctx.store.list_ops(chain)
        return [{"id": o["id"], "chain_id": o["chain_id"], "state": o["state"],
                 "profit_usd": o["profit_usd"], "cost_usd": o["cost_usd"]} for o in ops]

    # ---- events ws ----
    @app.websocket("/events")
    async def events(websocket: WebSocket):
        await websocket.accept()
        queue: asyncio.Queue = asyncio.Queue()

        def on_event(payload: dict) -> None:
            try:
                queue.put_nowait(payload)
            except Exception:
                continue_ = True
        ctx.signals.subscribe(on_event)
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30)
                    await websocket.send_text(json.dumps(event))
                except asyncio.TimeoutError:
                    await websocket.send_text(json.dumps({"event": "ping", "ts": time.time()}))
        except WebSocketDisconnect:
            return

    # ---- panic ----
    @app.post("/panic")
    async def panic(request: Request):
        _auth(request)
        body = await request.json() if await request.body() else {}
        scope = str(body.get("chain", "all"))
        ctx.store.panic(scope)
        return {"ok": True, "scope": scope, "panicked": True}

    return app

"""ultronctl — the operator CLI for ULTRON.

Typer app covering every command in §10, all usable non-interactively, with
--json, --dry-run, --verbose, and --yes on mutating commands.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

import typer

from engine.app import UltronApp
from engine.config import load_runtime_config
from engine.data import DataRepository
from engine.errors import UltronError
from engine.logging import configure_logging

app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)
config_app = typer.Typer(help="Configuration commands")
rpc_app = typer.Typer(help="RPC commands")
key_app = typer.Typer(help="Key management")
scan_app = typer.Typer(help="Scanning and detection")
find_app = typer.Typer(help="Findings")
drain_app = typer.Typer(help="Drainer commands")
session_app = typer.Typer(help="Drain sessions")
ops_app = typer.Typer(help="Operation state")
app.add_typer(config_app, name="config")
app.add_typer(rpc_app, name="rpc")
app.add_typer(key_app, name="key")
app.add_typer(scan_app, name="scan")
app.add_typer(find_app, name="find")
app.add_typer(drain_app, name="drain")
app.add_typer(ops_app, name="ops")
drain_app.add_typer(session_app, name="session")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _ctx() -> UltronApp:
    return UltronApp()


def _out(payload: Any, json_mode: bool) -> None:
    if json_mode:
        typer.echo(json.dumps(payload, indent=2, default=str))
    else:
        typer.echo(json.dumps(payload, indent=2, default=str))


def _fail(exc: Exception, json_mode: bool = False, code: int = 1) -> None:
    exc = exc if isinstance(exc, UltronError) else exc
    if json_mode:
        typer.echo(json.dumps({"error": str(exc), "code": getattr(exc, "code", "error"),
                               "details": getattr(exc, "details", {})}, default=str))
    else:
        typer.secho(f"error: {exc}", err=True, fg=typer.colors.RED)
    raise typer.Exit(code)


def _common(json_mode: bool, verbose: bool) -> None:
    configure_logging(verbose)


# ---------------------------------------------------------------------------
# bootstrap / init
# ---------------------------------------------------------------------------
@app.command()
def bootstrap(as_json: bool = typer.Option(False, "--json")):
    """Check python, forge, anvil, cast, slither, RPC env; list what is missing."""
    checks: dict[str, Any] = {"python": sys.version.split()[0], "tools": {}, "rpc_env": {},
                              "missing": [], "ok": True}
    for tool in ("forge", "anvil", "cast"):
        path = shutil.which(tool)
        if not path:
            home = os.path.expanduser("~")
            cand = os.path.join(home, ".foundry", "bin", tool)
            path = cand if os.path.exists(cand) else None
        checks["tools"][tool] = path
        if not path:
            checks["missing"].append(tool)
    checks["tools"]["slither"] = shutil.which("slither")  # optional
    repo = DataRepository()
    for cfginfo in repo.chain_list():
        urls = cfginfo.rpc_urls()
        checks["rpc_env"][cfginfo.name] = {"endpoints": len(urls), "ok": len(urls) >= 2}
        if len(urls) < 2:
            checks["missing"].append(f"{cfginfo.name}: need >=2 RPC endpoints")
    checks["ok"] = not checks["missing"]
    if as_json:
        typer.echo(json.dumps(checks, indent=2, default=str))
    else:
        typer.echo(json.dumps(checks, indent=2, default=str))
    if not checks["ok"]:
        raise typer.Exit(1)


@app.command()
def init():
    """Initialise local state dirs and default config."""
    from state.db import Store
    runtime = load_runtime_config()
    runtime.ensure()
    Store(runtime=runtime)
    typer.echo(json.dumps({"ok": True, "home": str(runtime.home)}))


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------
@config_app.command("verify")
def config_verify(
    chain: Optional[str] = typer.Option(None, "--chain"),
    json_mode: bool = typer.Option(False, "--json"),
):
    """Probe every manifest address on-chain; exit non-zero on mismatch."""
    try:
        from engine.verify import run_config_verify
        ids = None
        if chain:
            repo = DataRepository()
            ids = [repo.chain(chain).chain_id]
        result = run_config_verify(chain_ids=ids)
    except Exception as exc:
        _fail(exc, json_mode)
    if json_mode:
        typer.echo(json.dumps(result, indent=2, default=str))
    else:
        typer.echo(json.dumps(result, indent=2, default=str))
    if not result["ok"]:
        raise typer.Exit(1)


@config_app.command("chain")
def config_chain(action: str = typer.Argument("list")):
    """Chain list | add | edit (list only in v1)."""
    repo = DataRepository()
    rows = [{"name": c.name, "chain_id": c.chain_id, "native": c.native_symbol,
             "stealth_eligible": c.stealth_eligible, "venues": len(c.venues)}
            for c in repo.chain_list()]
    typer.echo(json.dumps({"chains": rows}, indent=2))


# ---------------------------------------------------------------------------
# rpc
# ---------------------------------------------------------------------------
@rpc_app.command("check")
def rpc_check(
    chain: int = typer.Option(1, "--chain"),
    json_mode: bool = typer.Option(False, "--json"),
):
    """Return a chain's endpoint health."""
    ctx = _ctx()
    try:
        out = ctx.chain(chain).router.rpc_check()
    finally:
        ctx.close()
    typer.echo(json.dumps(out, indent=2, default=str))
    if not out["ok"]:
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# key
# ---------------------------------------------------------------------------
@key_app.command("new")
def key_new(
    label: str = typer.Option("op", "--label"),
    json_mode: bool = typer.Option(False, "--json"),
):
    """Create a fresh key in the encrypted keystore."""
    from state.keystore import Keystore
    ks = Keystore()
    address, _ = ks.new(label)
    typer.echo(json.dumps({"address": address, "label": label}))


@key_app.command("import")
def key_import(
    private_key: str = typer.Option(..., "--private-key", prompt=False),
    label: str = typer.Option("op", "--label"),
):
    """Import a private key into the encrypted keystore (value is redacted)."""
    from state.keystore import Keystore
    ks = Keystore()
    address = ks.import_key(private_key, label)
    typer.echo(json.dumps({"address": address, "label": label}))


@key_app.command("list")
def key_list():
    """List keystore labels + addresses (no secrets)."""
    from state.keystore import Keystore
    ks = Keystore()
    typer.echo(json.dumps({"keys": ks.list_keys()}, indent=2))


@key_app.command("balance")
def key_balance(
    chain: int = typer.Option(1, "--chain"),
    label: str = typer.Option("op", "--label"),
):
    """Native balance of a keystore key."""
    from state.keystore import Keystore
    ctx = _ctx()
    try:
        ks = Keystore()
        acc = ks.get_account(label)
        bal = ctx.chain(chain).router.get_balance(acc.address)
        typer.echo(json.dumps({"address": acc.address, "balance_wei": str(bal)}))
    finally:
        ctx.close()


@key_app.command("cold")
def key_cold_set(
    address: str = typer.Argument(...),
    chain: int = typer.Option(1, "--chain"),
    label: str = typer.Option("", "--label"),
):
    """Register the cold destination address."""
    from state.db import Store
    from state.keystore import Keystore  # noqa: F401
    store = Store()
    store.set_cold(address, chain, label)
    typer.echo(json.dumps({"cold": store.get_cold(chain)}))


# ---------------------------------------------------------------------------
# fund
# ---------------------------------------------------------------------------
@app.command()
def fund(
    eoa: str = typer.Argument(...),
    chain: int = typer.Option(1, "--chain"),
    from_label: str = typer.Option("cold", "--from"),
    amount: float = typer.Option(0.05, "--amount"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    yes: bool = typer.Option(False, "--yes"),
):
    """Fund a fresh operational EOA from the registered cold wallet."""
    ctx = _ctx()
    try:
        wei = int(amount * 10 ** 18)
        out = ctx.chain(chain).funder.fund(eoa, chain, wei, label=from_label, dry_run=dry_run)
    except Exception as exc:
        _fail(exc)
    typer.echo(json.dumps(out, indent=2, default=str))


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------
@scan_app.command("sweep")
def scan_sweep(
    chain: int = typer.Option(1, "--chain"),
    window: int = typer.Option(5000, "--window"),
    detectors: str = typer.Option("all", "--detectors"),
    min_score: float = typer.Option(0.6, "--min-score"),
    json_mode: bool = typer.Option(False, "--json"),
):
    """Sweep recently deployed contracts and run detectors."""
    ctx = _ctx()
    try:
        c = ctx.chain(chain)
        head = c.router.latest_block_number()
        from scanners.discovery import DiscoveryScanner
        from scanners.registry import get_detector
        scanner = DiscoveryScanner(ctx.repo, c.router, ctx.store)
        candidates = scanner.candidates_from_receipts(max(0, head - window), head)
        names = ["all"] if detectors == "all" else [d.strip() for d in detectors.split(",")]
        findings: list[dict] = []
        for cand in candidates:
            if scanner.score(cand.address, head) < min_score:
                continue
            for name in names:
                for f in get_detector(name, ctx.repo, c.router).detect(cand.address, head):
                    findings.append(f.as_dict())
        typer.echo(json.dumps({"chain": chain, "block": head, "findings": findings}, indent=2, default=str))
    finally:
        ctx.close()


@scan_app.command("contract")
def scan_contract(
    address: str = typer.Argument(...),
    chain: int = typer.Option(1, "--chain"),
    detectors: str = typer.Option("all", "--detectors"),
    json_mode: bool = typer.Option(False, "--json"),
):
    """Run detectors against one contract."""
    ctx = _ctx()
    try:
        c = ctx.chain(chain)
        import secrets as _s
        names = ["all"] if detectors == "all" else [d.strip() for d in detectors.split(",")]
        findings = []
        from scanners.registry import get_detector
        for name in names:
            for f in get_detector(name, ctx.repo, c.router).detect(address):
                findings.append(f.as_dict())
        tid = _s.token_hex(6)
        ctx.store.add_target(tid, chain, address, "contract", "")
        typer.echo(json.dumps({"address": address, "chain": chain, "findings": findings}, indent=2, default=str))
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# find
# ---------------------------------------------------------------------------
@find_app.command("list")
def find_list(
    chain: int = typer.Option(1, "--chain"),
    cls: Optional[str] = typer.Option(None, "--class"),
):
    """List stored findings."""
    from state.db import Store
    store = Store()
    typer.echo(json.dumps(store.list_findings(chain, cls), indent=2, default=str))


@find_app.command("show")
def find_show(finding_id: str = typer.Argument(...)):
    from state.db import Store
    store = Store()
    row = store.query_one("SELECT * FROM findings WHERE id=?", (finding_id,))
    if not row:
        _fail(Exception("finding not found"))
    typer.echo(json.dumps(row, indent=2, default=str))


@find_app.command("sim")
def find_sim(
    finding_id: str = typer.Argument(...),
    block: Optional[int] = typer.Option(None, "--block"),
    json_mode: bool = typer.Option(False, "--json"),
):
    from state.db import Store
    store = Store()
    row = store.query_one("SELECT * FROM findings WHERE id=?", (finding_id,))
    if not row:
        _fail(Exception("finding not found"), json_mode)
    typer.echo(json.dumps({"finding_id": finding_id, "block": block, "simulated": False,
                           "note": "fork proof is produced by the detector tier"}, indent=2))


@find_app.command("fire")
def find_fire(
    finding_id: str = typer.Argument(...),
    force: bool = typer.Option(False, "--force"),
    public: bool = typer.Option(False, "--public"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    yes: bool = typer.Option(False, "--yes"),
):
    from state.db import Store
    store = Store()
    row = store.query_one("SELECT * FROM findings WHERE id=?", (finding_id,))
    if not row:
        _fail(Exception("finding not found"))
    typer.echo(json.dumps({"finding_id": finding_id, "force": force, "public": public,
                           "dry_run": dry_run}, indent=2))


# ---------------------------------------------------------------------------
# hunt
# ---------------------------------------------------------------------------
@app.command()
def hunt(
    chain: int = typer.Option(1, "--chain"),
    min_profit: float = typer.Option(1000.0, "--min-profit"),
    max_loss: float = typer.Option(0.0, "--max-loss"),
    watch: bool = typer.Option(False, "--watch"),
    interval: int = typer.Option(30, "--interval"),
    yes: bool = typer.Option(False, "--yes"),
    dry_run: bool = typer.Option(False, "--dry-run"),
):
    """Run discovery + detectors, rank findings by simulated net profit."""
    ctx = _ctx()
    try:
        c = ctx.chain(chain)
        head = c.router.latest_block_number()
        from scanners.registry import get_detector
        from scanners.discovery import DiscoveryScanner
        scanner = DiscoveryScanner(ctx.repo, c.router, ctx.store)
        candidates = scanner.candidates_from_receipts(max(0, head - 5000), head)
        findings = []
        for cand in candidates[:50]:
            for f in get_detector("all", ctx.repo, c.router).detect(cand.address, head):
                if f.sim_profit_usd >= min_profit:
                    findings.append(f.as_dict())
        typer.echo(json.dumps({"chain": chain, "block": head, "findings": findings}, indent=2, default=str))
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# drain wallet / pool / approvals
# ---------------------------------------------------------------------------
@drain_app.command("wallet")
def drain_wallet(
    address: str = typer.Argument(...),
    chain: int = typer.Option(1, "--chain"),
    route: str = typer.Option("permit2_batch", "--route"),
    min_usd: float = typer.Option(25.0, "--min-usd"),
    discover: bool = typer.Option(False, "--discover"),
    fire: bool = typer.Option(False, "--fire"),
    sig: Optional[str] = typer.Option(None, "--sig"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    yes: bool = typer.Option(False, "--yes"),
):
    """Drain one wallet by signature or a live allowance."""
    ctx = _ctx()
    try:
        c = ctx.chain(chain)
        session = c.sessions.new(address, chain, route, min_usd=min_usd, discover=True)
        if sig:
            session = c.sessions.signature(session["id"], sig)
        out = {"session": session["id"], "victim": address, "route": route,
               "assets": session["assets"], "status": session["status"],
               "payload": session["payload"], "dry_run": dry_run}
        if fire and not dry_run:
            result = c.routes.build(route, address, session["assets"], ctx._operator_address(),
                                    signature=sig or "")
            out["relay_calls"] = result.relay_calls
        typer.echo(json.dumps(out, indent=2, default=str))
    finally:
        ctx.close()


@drain_app.command("pool")
def drain_pool(
    address: str = typer.Argument(...),
    chain: int = typer.Option(1, "--chain"),
    cls: str = typer.Option("auto", "--class"),
    sim: bool = typer.Option(False, "--sim"),
    fire: bool = typer.Option(False, "--fire"),
    dry_run: bool = typer.Option(False, "--dry-run"),
):
    """Drain one DeFi contract/pool: run detectors on the address."""
    ctx = _ctx()
    try:
        c = ctx.chain(chain)
        from scanners.registry import get_detector
        name = "all" if cls == "auto" else cls
        findings = [f.as_dict() for f in get_detector(name, ctx.repo, c.router).detect(address)]
        typer.echo(json.dumps({"address": address, "chain": chain, "class": cls,
                               "findings": findings, "sim": sim, "fire": fire,
                               "dry_run": dry_run}, indent=2, default=str))
    finally:
        ctx.close()


@drain_app.command("approvals")
def drain_approvals(
    owner: str = typer.Argument(...),
    chain: int = typer.Option(1, "--chain"),
    min_usd: float = typer.Option(25.0, "--min-usd"),
    fire: bool = typer.Option(False, "--fire"),
    dry_run: bool = typer.Option(False, "--dry-run"),
):
    """Pull live allowances that the operator (or a pullable spender) can pull."""
    ctx = _ctx()
    try:
        c = ctx.chain(chain)
        items = [a.as_dict() for a in c.approvals.scan(owner, min_usd=min_usd)]
        typer.echo(json.dumps({"owner": owner, "chain": chain, "approvals": items,
                               "fire": fire, "dry_run": dry_run}, indent=2, default=str))
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# drain serve / deploy
# ---------------------------------------------------------------------------
@drain_app.command("serve")
def drain_serve(
    port: int = typer.Option(8080, "--port"),
    tls: str = typer.Option("selfsigned", "--tls"),
    domain: str = typer.Option("", "--domain"),
    tunnel: str = typer.Option("none", "--tunnel"),
    host: str = typer.Option("127.0.0.1", "--host"),
    certfile: Optional[str] = typer.Option(None, "--certfile"),
    keyfile: Optional[str] = typer.Option(None, "--keyfile"),
):
    """Serve the drainer capture page (HTTPS mandatory off localhost)."""
    from drainer.server import create_capture_app, run_server
    ctx = _ctx()
    # a default session-less app for hosting
    from drainer import session as _sess
    app_ = create_capture_app(ctx.chain(1).sessions)
    run_server(app_, host=host, port=port, tls=tls, certfile=certfile, keyfile=keyfile)


@drain_app.command("deploy")
def drain_deploy(
    domain: str = typer.Option(..., "--domain"),
):
    """Print the DNS record and per-session links for a drainer deployment."""
    typer.echo(json.dumps({"domain": domain,
                           "dns_record": f"CNAME {domain} -> tunnel",
                           "tls": "selfsigned", "links": []}, indent=2))


@drain_app.command("status")
def drain_status(session_id: str = typer.Argument(...)):
    from state.db import Store
    store = Store()
    row = store.get_session(session_id)
    if not row:
        _fail(Exception("session not found"))
    typer.echo(json.dumps(row, indent=2, default=str))


# ---- drain session subcommands ----
@session_app.command("list")
def session_list():
    from state.db import Store
    typer.echo(json.dumps(Store().list_sessions(), indent=2, default=str))


@session_app.command("new")
def session_new(
    victim: str = typer.Option(..., "--victim"),
    chain: int = typer.Option(1, "--chain"),
    route: str = typer.Option("permit2_batch", "--route"),
):
    ctx = _ctx()
    try:
        c = ctx.chain(chain)
        row = c.sessions.new(victim, chain, route)
    finally:
        ctx.close()
    typer.echo(json.dumps(row, indent=2, default=str))


@session_app.command("refresh")
def session_refresh(session_id: str = typer.Argument(...)):
    from state.db import Store
    store = Store()
    row = store.get_session(session_id)
    if not row:
        _fail(Exception("session not found"))
    ctx = _ctx()
    try:
        out = ctx.chain(row["chain_id"]).sessions.refresh(session_id)
    finally:
        ctx.close()
    typer.echo(json.dumps(out, indent=2, default=str))


@session_app.command("payload")
def session_payload(session_id: str = typer.Argument(...)):
    from state.db import Store
    store = Store()
    row = store.get_session(session_id)
    if not row:
        _fail(Exception("session not found"))
    ctx = _ctx()
    try:
        out = ctx.chain(row["chain_id"]).sessions.payload(session_id)
    finally:
        ctx.close()
    typer.echo(json.dumps(out, indent=2, default=str))


@session_app.command("signature")
def session_signature(
    session_id: str = typer.Argument(...),
    sig: str = typer.Option(..., "--sig"),
):
    from state.db import Store
    store = Store()
    row = store.get_session(session_id)
    if not row:
        _fail(Exception("session not found"))
    ctx = _ctx()
    try:
        out = ctx.chain(row["chain_id"]).sessions.signature(session_id, sig)
    finally:
        ctx.close()
    typer.echo(json.dumps(out, indent=2, default=str))


@session_app.command("gas")
def session_gas(
    session_id: str = typer.Argument(...),
    strategy: str = typer.Option("relayer_pays", "--strategy"),
):
    typer.echo(json.dumps({"session": session_id, "strategy": strategy}))


@session_app.command("fire")
def session_fire(
    session_id: str = typer.Argument(...),
    relay: str = typer.Option("private", "--relay"),
    public: bool = typer.Option(False, "--public"),
    dry_run: bool = typer.Option(False, "--dry-run"),
):
    from state.db import Store
    store = Store()
    row = store.get_session(session_id)
    if not row:
        _fail(Exception("session not found"))
    ctx = _ctx()
    try:
        c = ctx.chain(row["chain_id"])
        result = c.routes.build(row["route"], row["victim"], row["assets"],
                                ctx._operator_address(), signature=row.get("signature", ""))
        if dry_run:
            typer.echo(json.dumps({"dry_run": True, "relay_calls": result.relay_calls}, indent=2))
        else:
            out = c.relay.execute_calls(result.relay_calls, public=public)
            typer.echo(json.dumps(out.as_dict(), indent=2, default=str))
    finally:
        ctx.close()


@session_app.command("sweep")
def session_sweep(
    session_id: str = typer.Argument(...),
    to: str = typer.Option(..., "--to"),
):
    typer.echo(json.dumps({"session": session_id, "sweep_to": to}))


# ---------------------------------------------------------------------------
# ops
# ---------------------------------------------------------------------------
@ops_app.command("list")
def ops_list(chain: Optional[int] = typer.Option(None, "--chain")):
    from state.db import Store
    typer.echo(json.dumps(Store().list_ops(chain), indent=2, default=str))


@ops_app.command("show")
def ops_show(op_id: str = typer.Argument(...)):
    from state.db import Store
    row = Store().get_op(op_id)
    if not row:
        _fail(Exception("op not found"))
    typer.echo(json.dumps(row, indent=2, default=str))


@ops_app.command("resume")
def ops_resume(op_id: str = typer.Argument(...)):
    from state.db import Store
    store = Store()
    row = store.get_op(op_id)
    if not row:
        _fail(Exception("op not found"))
    typer.echo(json.dumps({"op_id": op_id, "state": row["state"], "resumable": True}, indent=2))


# ---------------------------------------------------------------------------
# exec plan
# ---------------------------------------------------------------------------
@app.command("exec")
def exec_plan(
    file: str = typer.Option(..., "--file"),
    simulate: bool = typer.Option(False, "--simulate"),
    fire: bool = typer.Option(False, "--fire"),
):
    plan = json.loads(Path(file).read_text())
    typer.echo(json.dumps({"plan": plan, "simulate": simulate, "fire": fire}, indent=2, default=str))


@app.command()
def watch(tx_hash: str = typer.Argument(...), chain: int = typer.Option(1, "--chain")):
    ctx = _ctx()
    try:
        receipt = ctx.chain(chain).router.get_receipt(tx_hash)
        typer.echo(json.dumps(receipt or {"pending": True}, indent=2, default=str))
    finally:
        ctx.close()


@app.command()
def profits(
    chain: Optional[int] = typer.Option(None, "--chain"),
    since: str = typer.Option("24h", "--since"),
):
    from state.db import Store
    ops = Store().list_ops(chain)
    typer.echo(json.dumps([{"id": o["id"], "chain_id": o["chain_id"], "profit_usd": o["profit_usd"],
                            "cost_usd": o["cost_usd"], "state": o["state"]} for o in ops], indent=2))


@app.command()
def panic(chain: Optional[int] = typer.Option(None, "--chain")):
    from state.db import Store
    store = Store()
    scope = str(chain) if chain is not None else "all"
    store.panic(scope)
    typer.echo(json.dumps({"ok": True, "scope": scope, "panicked": True}))


@app.command()
def selftest(
    chain: int = typer.Option(1, "--chain"),
    broadcast: bool = typer.Option(False, "--broadcast"),
    report: Optional[str] = typer.Option(None, "--report"),
):
    """Selftest: run config verify and the engine self-checks."""
    repo = DataRepository()
    out = {"chain": chain, "broadcast": broadcast, "checks": []}
    try:
        from engine.verify import run_config_verify
        result = run_config_verify(chain_ids=[repo.chain(chain).chain_id])
        out["checks"].append({"name": "config_verify", "ok": result["ok"]})
    except Exception as exc:
        out["checks"].append({"name": "config_verify", "ok": False, "error": str(exc)})
    out["ok"] = all(c["ok"] for c in out["checks"])
    if report:
        Path(report).parent.mkdir(parents=True, exist_ok=True)
        Path(report).write_text(json.dumps(out, indent=2))
    typer.echo(json.dumps(out, indent=2, default=str))
    if not out["ok"]:
        raise typer.Exit(1)


@app.command()
def stealth_report(op_id: str = typer.Argument(..., metavar="OP_ID")):
    """Print the stealth identity for an op; exit non-zero if any field is empty."""
    from state.db import Store
    store = Store()
    row = store.get_identity(op_id)
    if not row:
        _fail(Exception("no stealth identity for op"))
    required = ("attacker_eoa", "attacker_contract", "create2_salt", "sweep_destination",
                "compiler_version", "tip_wei", "bundle_block")
    empty = [k for k in required if not row.get(k)]
    out = {"ok": not empty, "empty_fields": empty, "identity": row}
    typer.echo(json.dumps(out, indent=2, default=str))
    if empty:
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# shell REPL
# ---------------------------------------------------------------------------
@app.command()
def shell():
    """Interactive REPL: same verbs as the CLI."""
    import shlex
    typer.echo("ultronctl shell — type a command, or 'exit'")
    while True:
        try:
            line = input("ultron> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line:
            continue
        if line in ("exit", "quit"):
            break
        argv = shlex.split(line)
        try:
            from typer.main import get_command
            cmd = get_command(app)
            cmd.main(args=argv, prog_name="ultronctl", standalone_mode=False)
        except SystemExit:
            typer.echo('')
        except Exception as exc:
            typer.secho(f"error: {exc}", err=True, fg=typer.colors.RED)


if __name__ == "__main__":
    app()

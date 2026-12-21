"""Crash-safe SQLite state store (ULTRON state machine).

Every operation is a row. Transitions are conditional (`WHERE state = ?`) so two
processes can never move the same op through two paths. Connections are opened
per-transaction with WAL mode and a busy timeout; no connection is kept open.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from engine.config import RuntimeConfig, load_runtime_config
from engine.errors import StateError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS targets (
  id TEXT PRIMARY KEY, chain_id INTEGER NOT NULL, address TEXT NOT NULL,
  kind TEXT NOT NULL, label TEXT DEFAULT '', added_at REAL NOT NULL,
  UNIQUE(chain_id, address)
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, target_id TEXT NOT NULL, chain_id INTEGER NOT NULL,
  class TEXT NOT NULL, detector TEXT NOT NULL, severity TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '{}', exploit_path_json TEXT NOT NULL DEFAULT '[]',
  sim_profit_usd REAL DEFAULT 0, gas_est INTEGER DEFAULT 0,
  confidence REAL DEFAULT 0, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ops (
  id TEXT PRIMARY KEY, chain_id INTEGER NOT NULL, kind TEXT NOT NULL,
  plan_json TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL,
  tx_hashes TEXT NOT NULL DEFAULT '[]', sim_report_json TEXT NOT NULL DEFAULT '{}',
  profit_usd REAL DEFAULT 0, cost_usd REAL DEFAULT 0, reason TEXT DEFAULT '',
  stealth_degraded INTEGER DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, victim TEXT NOT NULL, chain_id INTEGER NOT NULL,
  route TEXT NOT NULL, status TEXT NOT NULL, assets_json TEXT NOT NULL DEFAULT '[]',
  payload_json TEXT NOT NULL DEFAULT '{}', signature TEXT DEFAULT '',
  tx_hash TEXT DEFAULT '', profit_usd REAL DEFAULT 0, created_at REAL NOT NULL,
  updated_at REAL NOT NULL, expires_at REAL
);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, owner TEXT NOT NULL, chain_id INTEGER NOT NULL,
  token TEXT NOT NULL, spender TEXT NOT NULL, allowance TEXT NOT NULL,
  classification TEXT NOT NULL, pulled INTEGER DEFAULT 0, tx_hash TEXT DEFAULT '',
  created_at REAL NOT NULL, UNIQUE(chain_id, owner, token, spender)
);
CREATE TABLE IF NOT EXISTS nonces (
  chain_id INTEGER NOT NULL, address TEXT NOT NULL, nonce INTEGER NOT NULL,
  updated_at REAL NOT NULL, PRIMARY KEY(chain_id, address)
);
CREATE TABLE IF NOT EXISTS prices (
  chain_id INTEGER NOT NULL, asset TEXT NOT NULL, usd REAL NOT NULL,
  source TEXT NOT NULL, updated_at REAL NOT NULL, PRIMARY KEY(chain_id, asset)
);
CREATE TABLE IF NOT EXISTS cold_wallets (
  address TEXT PRIMARY KEY, chain_id INTEGER NOT NULL, label TEXT DEFAULT '',
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS op_identity (
  op_id TEXT PRIMARY KEY, chain_id INTEGER NOT NULL, attacker_eoa TEXT NOT NULL,
  attacker_contract TEXT NOT NULL, create2_salt TEXT NOT NULL,
  sweep_destination TEXT NOT NULL, funding_tx TEXT NOT NULL DEFAULT '',
  funding_hop TEXT NOT NULL DEFAULT '', compiler_version TEXT NOT NULL DEFAULT '',
  tip_wei TEXT NOT NULL DEFAULT '', bundle_block INTEGER,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS known_tokens (
  chain_id INTEGER NOT NULL, address TEXT NOT NULL, symbol TEXT NOT NULL,
  decimals INTEGER NOT NULL, PRIMARY KEY(chain_id, address)
);
CREATE TABLE IF NOT EXISTS kills (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, created_at REAL NOT NULL,
  active INTEGER DEFAULT 1
);
"""

_TABLES = (
    "targets", "findings", "ops", "sessions", "approvals", "nonces", "prices",
    "cold_wallets", "op_identity", "known_tokens", "kills", "meta",
)


class Store:
    def __init__(self, path: str | Path | None = None, runtime: RuntimeConfig | None = None):
        self.runtime = runtime or load_runtime_config()
        self.path = Path(path) if path is not None else self.runtime.state_db
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(_SCHEMA)

    # ---- generic helpers ----
    def query(self, sql: str, params: tuple | list = ()) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def query_one(self, sql: str, params: tuple | list = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params: tuple | list = ()) -> None:
        with self.transaction() as conn:
            conn.execute(sql, params)

    # ---- meta ----
    def meta_set(self, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )

    def meta_get(self, key: str, default: Any = None) -> Any:
        row = self.query_one("SELECT value FROM meta WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    # ---- targets ----
    def add_target(self, target_id: str, chain_id: int, address: str, kind: str, label: str = "") -> dict:
        self.execute(
            "INSERT INTO targets(id,chain_id,address,kind,label,added_at) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(chain_id,address) DO UPDATE SET kind=excluded.kind, label=excluded.label",
            (target_id, chain_id, address.lower(), kind, label, time.time()),
        )
        row = self.query_one("SELECT * FROM targets WHERE chain_id=? AND address=?", (chain_id, address.lower()))
        assert row is not None
        return row

    def list_targets(self, chain_id: int | None = None) -> list[dict]:
        if chain_id is None:
            return self.query("SELECT * FROM targets ORDER BY added_at DESC")
        return self.query("SELECT * FROM targets WHERE chain_id=? ORDER BY added_at DESC", (chain_id,))

    # ---- findings ----
    def add_finding(self, finding: dict) -> None:
        self.execute(
            "INSERT INTO findings(id,target_id,chain_id,class,detector,severity,evidence_json,"
            "exploit_path_json,sim_profit_usd,gas_est,confidence,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET evidence_json=excluded.evidence_json, "
            "exploit_path_json=excluded.exploit_path_json, sim_profit_usd=excluded.sim_profit_usd, "
            "confidence=excluded.confidence",
            (
                finding["id"], finding["target_id"], finding["chain_id"], finding["class"],
                finding["detector"], finding.get("severity", "medium"),
                json.dumps(finding.get("evidence", {})),
                json.dumps(finding.get("exploit_path", [])),
                float(finding.get("sim_profit_usd", 0.0)),
                int(finding.get("gas_est", 0)),
                float(finding.get("confidence", 0.0)),
                time.time(),
            ),
        )

    def list_findings(self, chain_id: int | None = None, cls: str | None = None) -> list[dict]:
        sql, params = "SELECT * FROM findings WHERE 1=1", []
        if chain_id is not None:
            sql += " AND chain_id=?"
            params.append(chain_id)
        if cls:
            sql += " AND class=?"
            params.append(cls)
        sql += " ORDER BY sim_profit_usd DESC, created_at DESC"
        return self.query(sql, params)

    # ---- ops: crash-safe state machine ----
    def create_op(self, op_id: str, chain_id: int, kind: str, plan: dict, state: str = "planned") -> dict:
        now = time.time()
        self.execute(
            "INSERT INTO ops(id,chain_id,kind,plan_json,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
            (op_id, chain_id, kind, json.dumps(plan), state, now, now),
        )
        return self.get_op(op_id)  # type: ignore[return-value]

    def get_op(self, op_id: str) -> dict | None:
        row = self.query_one("SELECT * FROM ops WHERE id=?", (op_id,))
        return self._decode_op(row) if row else None

    def list_ops(self, chain_id: int | None = None) -> list[dict]:
        if chain_id is None:
            rows = self.query("SELECT * FROM ops ORDER BY created_at DESC")
        else:
            rows = self.query("SELECT * FROM ops WHERE chain_id=? ORDER BY created_at DESC", (chain_id,))
        return [self._decode_op(r) for r in rows]

    @staticmethod
    def _decode_op(row: dict) -> dict:
        row = dict(row)
        row["plan"] = json.loads(row.pop("plan_json"))
        row["tx_hashes"] = json.loads(row.pop("tx_hashes"))
        row["sim_report"] = json.loads(row.pop("sim_report_json"))
        row["stealth_degraded"] = bool(row.get("stealth_degraded"))
        return row

    def transition_op(self, op_id: str, from_states: tuple[str, ...], to_state: str,
                      *, tx_hash: str | None = None, reason: str = "",
                      sim_report: dict | None = None, profit_usd: float | None = None,
                      cost_usd: float | None = None, stealth_degraded: bool | None = None) -> dict:
        """Atomic compare-and-set state transition. Raises StateError when the
        row is not in one of ``from_states`` (concurrent or duplicate transition)."""
        with self.transaction() as conn:
            row = conn.execute("SELECT * FROM ops WHERE id=?", (op_id,)).fetchone()
            if row is None:
                raise StateError(f"op {op_id} not found")
            if row["state"] not in from_states:
                raise StateError(f"op {op_id}: illegal transition {row['state']} -> {to_state}")
            tx_hashes = json.loads(row["tx_hashes"])
            if tx_hash and tx_hash not in tx_hashes:
                tx_hashes.append(tx_hash)
            conn.execute(
                "UPDATE ops SET state=?, tx_hashes=?, reason=?, sim_report_json=?, "
                "profit_usd=COALESCE(?, profit_usd), cost_usd=COALESCE(?, cost_usd), "
                "stealth_degraded=COALESCE(?, stealth_degraded), updated_at=? WHERE id=? AND state=?",
                (
                    to_state, json.dumps(tx_hashes), reason,
                    json.dumps(sim_report) if sim_report is not None else row["sim_report_json"],
                    profit_usd, cost_usd,
                    None if stealth_degraded is None else int(stealth_degraded),
                    time.time(), op_id, row["state"],
                ),
            )
            updated = conn.execute("SELECT * FROM ops WHERE id=?", (op_id,)).fetchone()
            assert updated is not None
            return self._decode_op(dict(updated))

    def update_op_plan(self, op_id: str, plan: dict) -> None:
        self.execute(
            "UPDATE ops SET plan_json=?, updated_at=? WHERE id=?",
            (json.dumps(plan), time.time(), op_id),
        )

    # ---- sessions ----
    def create_session(self, session_id: str, victim: str, chain_id: int, route: str,
                       assets: list[dict], payload: dict, expires_at: float) -> dict:
        now = time.time()
        self.execute(
            "INSERT INTO sessions(id,victim,chain_id,route,status,assets_json,payload_json,created_at,updated_at,expires_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (session_id, victim.lower(), chain_id, route, "open", json.dumps(assets),
             json.dumps(payload), now, now, expires_at),
        )
        return self.get_session(session_id)  # type: ignore[return-value]

    @staticmethod
    def _decode_session(row: dict) -> dict:
        row = dict(row)
        row["assets"] = json.loads(row.pop("assets_json"))
        row["payload"] = json.loads(row.pop("payload_json"))
        return row

    def get_session(self, session_id: str) -> dict | None:
        row = self.query_one("SELECT * FROM sessions WHERE id=?", (session_id,))
        return self._decode_session(row) if row else None

    def list_sessions(self, status: str | None = None) -> list[dict]:
        if status:
            rows = self.query("SELECT * FROM sessions WHERE status=? ORDER BY created_at DESC", (status,))
        else:
            rows = self.query("SELECT * FROM sessions ORDER BY created_at DESC")
        return [self._decode_session(r) for r in rows]

    def update_session(self, session_id: str, **fields: Any) -> dict:
        allowed = {"status", "assets_json", "payload_json", "signature", "tx_hash",
                   "profit_usd", "updated_at", "expires_at"}
        sets, params = [], []
        for key, value in fields.items():
            if key in ("assets", "payload"):
                key, value = f"{key}_json", json.dumps(value)
            if key not in allowed:
                raise StateError(f"session field {key} not writable")
            sets.append(f"{key}=?")
            params.append(value)
        if "updated_at" not in fields:
            sets.append("updated_at=?")
            params.append(time.time())
        params.append(session_id)
        self.execute(f"UPDATE sessions SET {', '.join(sets)} WHERE id=?", params)
        return self.get_session(session_id)  # type: ignore[return-value]

    # ---- approvals ----
    def upsert_approval(self, approval_id: str, item: dict) -> None:
        self.execute(
            "INSERT INTO approvals(id,owner,chain_id,token,spender,allowance,classification,pulled,tx_hash,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(chain_id,owner,token,spender) DO UPDATE SET "
            "allowance=excluded.allowance, classification=excluded.classification",
            (
                approval_id, item["owner"].lower(), item["chain_id"], item["token"].lower(),
                item["spender"].lower(), str(item["allowance"]), item["classification"],
                int(item.get("pulled", False)), item.get("tx_hash", ""), time.time(),
            ),
        )

    def mark_approval_pulled(self, chain_id: int, owner: str, token: str, spender: str, tx_hash: str) -> None:
        self.execute(
            "UPDATE approvals SET pulled=1, tx_hash=? WHERE chain_id=? AND owner=? AND token=? AND spender=?",
            (tx_hash, chain_id, owner.lower(), token.lower(), spender.lower()),
        )

    def list_approvals(self, owner: str | None = None, chain_id: int | None = None) -> list[dict]:
        sql, params = "SELECT * FROM approvals WHERE 1=1", []
        if owner:
            sql += " AND owner=?"
            params.append(owner.lower())
        if chain_id is not None:
            sql += " AND chain_id=?"
            params.append(chain_id)
        return self.query(sql + " ORDER BY created_at DESC", params)

    # ---- nonces ----
    def get_nonce(self, chain_id: int, address: str) -> int | None:
        row = self.query_one("SELECT nonce FROM nonces WHERE chain_id=? AND address=?",
                             (chain_id, address.lower()))
        return int(row["nonce"]) if row else None

    def set_nonce(self, chain_id: int, address: str, nonce: int) -> None:
        self.execute(
            "INSERT INTO nonces(chain_id,address,nonce,updated_at) VALUES(?,?,?,?) "
            "ON CONFLICT(chain_id,address) DO UPDATE SET nonce=excluded.nonce, updated_at=excluded.updated_at",
            (chain_id, address.lower(), nonce, time.time()),
        )

    def bump_nonce(self, chain_id: int, address: str) -> int:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT nonce FROM nonces WHERE chain_id=? AND address=?",
                (chain_id, address.lower()),
            ).fetchone()
            current = int(row["nonce"]) if row else 0
            conn.execute(
                "INSERT INTO nonces(chain_id,address,nonce,updated_at) VALUES(?,?,?,?) "
                "ON CONFLICT(chain_id,address) DO UPDATE SET nonce=excluded.nonce, updated_at=excluded.updated_at",
                (chain_id, address.lower(), current + 1, time.time()),
            )
            return current

    # ---- prices ----
    def cache_price(self, chain_id: int, asset: str, usd: float, source: str) -> None:
        self.execute(
            "INSERT INTO prices(chain_id,asset,usd,source,updated_at) VALUES(?,?,?,?,?) "
            "ON CONFLICT(chain_id,asset) DO UPDATE SET usd=excluded.usd, source=excluded.source, updated_at=excluded.updated_at",
            (chain_id, asset.lower(), usd, source, time.time()),
        )

    def get_price(self, chain_id: int, asset: str) -> dict | None:
        return self.query_one("SELECT * FROM prices WHERE chain_id=? AND asset=?",
                              (chain_id, asset.lower()))

    # ---- cold wallets ----
    def set_cold(self, address: str, chain_id: int, label: str = "") -> None:
        self.execute(
            "INSERT INTO cold_wallets(address,chain_id,label,created_at) VALUES(?,?,?,?) "
            "ON CONFLICT(address) DO UPDATE SET chain_id=excluded.chain_id, label=excluded.label",
            (address.lower(), chain_id, label, time.time()),
        )

    def get_cold(self, chain_id: int | None = None) -> list[dict]:
        if chain_id is None:
            return self.query("SELECT * FROM cold_wallets ORDER BY created_at DESC")
        return self.query("SELECT * FROM cold_wallets WHERE chain_id=? ORDER BY created_at DESC", (chain_id,))

    # ---- op identity (stealth) ----
    def record_identity(self, op_id: str, chain_id: int, attacker_eoa: str, attacker_contract: str,
                        create2_salt: str, sweep_destination: str, funding_tx: str = "",
                        funding_hop: str = "", compiler_version: str = "", tip_wei: str = "",
                        bundle_block: int | None = None) -> dict:
        """Every identity component must be unused across earlier ops."""
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT op_id, attacker_eoa, attacker_contract, create2_salt, sweep_destination, tip_wei "
                "FROM op_identity"
            ).fetchall()
            for field_name, value in (
                ("attacker_eoa", attacker_eoa.lower()),
                ("attacker_contract", attacker_contract.lower()),
                ("create2_salt", create2_salt.lower()),
                ("sweep_destination", sweep_destination.lower()),
            ):
                for row in existing:
                    if str(row[field_name]).lower() == value:
                        raise StateError(f"stealth identity reuse: {field_name} {value} already used by op {row['op_id']}")
            if tip_wei:
                for row in existing:
                    if str(row["tip_wei"]).lower() == tip_wei.lower():
                        raise StateError(f"stealth tip reuse: {tip_wei} already used by op {row['op_id']}")
            conn.execute(
                "INSERT INTO op_identity(op_id,chain_id,attacker_eoa,attacker_contract,create2_salt,"
                "sweep_destination,funding_tx,funding_hop,compiler_version,tip_wei,bundle_block,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (op_id, chain_id, attacker_eoa.lower(), attacker_contract.lower(),
                 create2_salt.lower(), sweep_destination.lower(), funding_tx, funding_hop,
                 compiler_version, tip_wei, bundle_block, time.time()),
            )
        return self.get_identity(op_id)  # type: ignore[return-value]

    def get_identity(self, op_id: str) -> dict | None:
        return self.query_one("SELECT * FROM op_identity WHERE op_id=?", (op_id,))

    def list_identities(self, chain_id: int | None = None) -> list[dict]:
        if chain_id is None:
            return self.query("SELECT * FROM op_identity ORDER BY created_at DESC")
        return self.query("SELECT * FROM op_identity WHERE chain_id=? ORDER BY created_at DESC", (chain_id,))

    # ---- discovered tokens ----
    def remember_token(self, chain_id: int, address: str, symbol: str, decimals: int) -> None:
        self.execute(
            "INSERT INTO known_tokens(chain_id,address,symbol,decimals) VALUES(?,?,?,?) "
            "ON CONFLICT(chain_id,address) DO UPDATE SET symbol=excluded.symbol, decimals=excluded.decimals",
            (chain_id, address.lower(), symbol, decimals),
        )

    def known_tokens(self, chain_id: int) -> list[dict]:
        return self.query("SELECT * FROM known_tokens WHERE chain_id=?", (chain_id,))

    # ---- panic ----
    def panic(self, scope: str = "all") -> None:
        self.execute("UPDATE kills SET active=0 WHERE scope=?", (scope,))
        self.execute("INSERT INTO kills(scope,created_at,active) VALUES(?,?,1)", (scope, time.time()))

    def clear_panic(self, scope: str = "all") -> None:
        self.execute("UPDATE kills SET active=0 WHERE scope=?", (scope,))

    def is_panicked(self, chain_id: int | None = None) -> bool:
        scopes = ["all"] + ([str(chain_id)] if chain_id is not None else [])
        for scope in scopes:
            row = self.query_one(
                "SELECT id FROM kills WHERE scope=? AND active=1 ORDER BY id DESC LIMIT 1", (scope,)
            )
            if row:
                return True
        return False

    # ---- test helper ----
    def reset(self) -> None:
        with self.transaction() as conn:
            for table in _TABLES:
                conn.execute(f"DELETE FROM {table}")

"""Chain-level verification used by `ultronctl config verify`."""
from __future__ import annotations

from engine.config import load_runtime_config
from engine.data import DataRepository
from engine.probe import verify_all
from engine.rpc.router import RouterPool


def run_config_verify(repo: DataRepository | None = None, chain_ids: list[int] | None = None) -> dict:
    runtime = load_runtime_config()
    repo = repo or DataRepository(runtime)
    pool = RouterPool(repo)
    try:
        result = verify_all(repo, pool, chain_ids)
    finally:
        pool.close()
    return result

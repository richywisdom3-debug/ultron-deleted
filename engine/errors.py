"""Domain errors used across ULTRON."""
from __future__ import annotations


class UltronError(Exception):
    """Base error with a stable machine-readable code."""

    code = "ultron_error"

    def __init__(self, message: str, *, code: str | None = None, details: dict | None = None):
        super().__init__(message)
        if code:
            self.code = code
        self.details = details or {}


class ConfigError(UltronError):
    code = "config_error"


class DataError(UltronError):
    code = "data_error"


class AbiError(DataError):
    code = "abi_error"


class RpcError(UltronError):
    code = "rpc_error"


class DivergentStateError(RpcError):
    code = "divergent_state"


class SimulationError(UltronError):
    code = "simulation_error"


class ProfitBelowThreshold(UltronError):
    code = "profit_below_threshold"


class BroadcastBlocked(UltronError):
    code = "broadcast_blocked"


class StealthViolation(UltronError):
    code = "stealth_violation"


class StateError(UltronError):
    code = "state_error"


class KeystoreError(UltronError):
    code = "keystore_error"


class RouteError(UltronError):
    code = "route_error"


class PanicActive(UltronError):
    code = "panic_active"


class RevertError(SimulationError):
    code = "revert"

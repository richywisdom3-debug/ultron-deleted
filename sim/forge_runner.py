"""Foundry bridge: generate self-contained Solidity tests from a finding and
run them on a pinned fork, parsing the JSON test report.

Also compiles the attack templates and returns creation bytecode so the
executor can deploy them via CREATE2.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from engine.errors import SimulationError


def find_forge() -> str:
    path = shutil.which("forge")
    if path:
        return path
    home = os.path.expanduser("~")
    for cand in (os.path.join(home, ".foundry", "bin", "forge"),
                 os.path.join(home, ".foundry", "bin", "forge.exe")):
        if os.path.exists(cand):
            return cand
    raise SimulationError("forge binary not found on PATH or ~/.foundry/bin")


@dataclass
class ForgeResult:
    ok: bool
    passed: int = 0
    failed: int = 0
    tests: list[dict] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""

    def as_dict(self) -> dict:
        return {"ok": self.ok, "passed": self.passed, "failed": self.failed,
                "tests": self.tests, "stdout": self.stdout[-4000:], "stderr": self.stderr[-4000:]}


class ForgeRunner:
    def __init__(self, project_dir: str | Path):
        self.project_dir = Path(project_dir)
        self.forge = find_forge()

    def test(self, *, fork_url: str | None = None, fork_block: int | None = None,
             match: str | None = None, timeout_s: int = 300) -> ForgeResult:
        cmd = [self.forge, "test", "--json"]
        if fork_url:
            cmd += ["--fork-url", fork_url]
        if fork_block is not None:
            cmd += ["--fork-block-number", str(fork_block)]
        if match:
            cmd += ["--match-test", match]
        env = dict(os.environ)
        env["PATH"] = os.path.dirname(self.forge) + os.pathsep + env.get("PATH", "")
        proc = subprocess.run(cmd, cwd=str(self.project_dir), capture_output=True, text=True,
                              timeout=timeout_s, env=env)
        tests: list[dict] = []
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                payload = json.loads(line)
            except Exception:
                continue
            if isinstance(payload, dict):
                for name, info in payload.items():
                    tests.append({"suite": name, "passed": info.get("status") == "Success",
                                  "status": info.get("status"), "gas": info.get("gas")})
        passed = sum(1 for t in tests if t["passed"])
        failed = len(tests) - passed
        ok = proc.returncode == 0
        return ForgeResult(ok=ok, passed=passed, failed=failed, tests=tests,
                           stdout=proc.stdout or "", stderr=proc.stderr or "")

    def build(self, timeout_s: int = 300) -> ForgeResult:
        cmd = [self.forge, "build", "--json"]
        env = dict(os.environ)
        env["PATH"] = os.path.dirname(self.forge) + os.pathsep + env.get("PATH", "")
        proc = subprocess.run(cmd, cwd=str(self.project_dir), capture_output=True, text=True,
                              timeout=timeout_s, env=env)
        return ForgeResult(ok=proc.returncode == 0, stdout=proc.stdout or "", stderr=proc.stderr or "")

    def creation_code(self, contract_name: str) -> str:
        """Return creation bytecode of a compiled contract (after build)."""
        out = self.project_dir / "out"
        for candidate in out.glob(f"{contract_name}.sol/{contract_name}.json"):
            try:
                data = json.loads(candidate.read_text())
                return "0x" + data["bytecode"]["object"].removeprefix("0x")
            except Exception:
                continue
        raise SimulationError(f"creation bytecode for {contract_name} not found (run forge build)")

    def creation_code_hash(self, contract_name: str) -> str:
        from eth_utils import keccak
        return "0x" + keccak(bytes.fromhex(self.creation_code(contract_name)[2:])).hex()

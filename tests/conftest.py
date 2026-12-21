"""Shared pytest fixtures for ULTRON tests."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("ULTRON_KEYSTORE_PASSWORD", "unit-test-passphrase")
os.environ.setdefault("ULTRON_HOME", str(Path(tempfile.gettempdir()) / "ultron_test_home"))


@pytest.fixture()
def store(tmp_path):
    from state.db import Store
    s = Store(path=tmp_path / "state.sqlite3")
    yield s
    s.reset()


@pytest.fixture()
def keystore(tmp_path):
    from state.keystore import Keystore
    ks = Keystore(directory=tmp_path / "keystore")
    ks.unlock("unit-test-passphrase")
    return ks


@pytest.fixture()
def repo():
    from engine.data import DataRepository
    return DataRepository()

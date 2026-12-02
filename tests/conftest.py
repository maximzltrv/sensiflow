"""Shared fixtures and test setup."""

from __future__ import annotations

import logging
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.support import FIXTURE_PROJECT


@pytest.fixture(autouse=True)
def _capture_server_logs(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """The server logger does not propagate (ADR-0005), so attach caplog to it directly."""
    logger = logging.getLogger("sensiflow.server")
    logger.addHandler(caplog.handler)
    yield
    logger.removeHandler(caplog.handler)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A private, writable copy of the synthetic dbt project in tests/fixtures/dbt_project."""
    target = tmp_path / "proj"
    shutil.copytree(FIXTURE_PROJECT, target)
    return target

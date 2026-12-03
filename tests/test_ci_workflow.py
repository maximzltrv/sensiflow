"""Guard the security invariants of the CI workflow so they cannot rot silently."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SHA_PIN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


@pytest.fixture(scope="module")
def workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(WORKFLOW.read_text())
    assert isinstance(loaded, dict)
    return loaded


def _steps(workflow: dict[Any, Any]) -> list[dict[str, Any]]:
    return [step for job in workflow["jobs"].values() for step in job["steps"]]


def test_every_action_is_pinned_to_a_commit_sha(workflow: dict[Any, Any]) -> None:
    uses = [step["uses"] for step in _steps(workflow) if "uses" in step]
    assert uses
    assert [ref for ref in uses if not SHA_PIN.match(ref)] == []


def test_top_level_permissions_are_read_only_contents(workflow: dict[Any, Any]) -> None:
    assert workflow["permissions"] == {"contents": "read"}


def test_no_pull_request_target_trigger(workflow: dict[Any, Any]) -> None:
    # PyYAML follows YAML 1.1, where the bare key `on` loads as boolean True.
    triggers = workflow.get("on", workflow.get(True))
    assert triggers is not None
    assert "pull_request_target" not in triggers
    assert set(triggers) == {"pull_request", "push"}
    assert triggers["push"]["branches"] == ["master"]


def test_checkout_does_not_persist_credentials(workflow: dict[Any, Any]) -> None:
    checkouts = [s for s in _steps(workflow) if s.get("uses", "").startswith("actions/checkout@")]
    assert checkouts
    assert all(s.get("with", {}).get("persist-credentials") is False for s in checkouts)


def test_every_job_has_a_timeout(workflow: dict[Any, Any]) -> None:
    assert all("timeout-minutes" in job for job in workflow["jobs"].values())


def test_run_blocks_do_not_interpolate_event_data(workflow: dict[Any, Any]) -> None:
    runs = [step["run"] for step in _steps(workflow) if "run" in step]
    assert [run for run in runs if "github.event" in run or "${{" in run] == []


def test_matrix_matches_declared_python_classifiers(workflow: dict[Any, Any]) -> None:
    # tomllib is 3.11+ and the suite runs on 3.10, so read the classifier lines directly.
    text = (ROOT / "pyproject.toml").read_text()
    declared = re.findall(r'"Programming Language :: Python :: (3\.\d+)"', text)
    assert declared
    assert workflow["jobs"]["test"]["strategy"]["matrix"]["python-version"] == declared


def test_ci_ok_gates_every_other_job(workflow: dict[Any, Any]) -> None:
    jobs = workflow["jobs"]
    assert set(jobs["ci-ok"]["needs"]) == set(jobs) - {"ci-ok"}
    assert jobs["ci-ok"]["if"] == "always()"

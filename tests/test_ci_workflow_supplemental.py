"""QA supplement to test_ci_workflow.py: close the gaps found by mutating the workflow.

Each test below catches a mutation of ``.github/workflows/ci.yml`` (or of the
``pyproject.toml`` facts the workflow mirrors) that the original guard tests let
through: widened job-level permissions, masked failures, dropped gate commands,
a fail-open ``ci-ok`` script, a non-default shell, self-hosted runners, a
case-variant checkout, and matrix drift that the classifier regex cannot see.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
PYPROJECT = ROOT / "pyproject.toml"
PY_CLASSIFIER = "Programming Language :: Python :: "


@pytest.fixture(scope="module")
def workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


@pytest.fixture(scope="module")
def pyproject() -> dict[str, Any]:
    # tomllib is 3.11+; on the 3.10 leg these cross-checks skip and the regex test
    # in test_ci_workflow.py stays the only guard.
    tomllib = pytest.importorskip("tomllib")
    parsed: dict[str, Any] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    return parsed


def _jobs(workflow: dict[Any, Any]) -> dict[str, dict[str, Any]]:
    jobs: dict[str, dict[str, Any]] = workflow["jobs"]
    return jobs


def _runs(job: dict[str, Any]) -> list[str]:
    return [step["run"].strip() for step in job["steps"] if "run" in step]


def _matrix(workflow: dict[Any, Any]) -> list[str]:
    versions: list[str] = _jobs(workflow)["test"]["strategy"]["matrix"]["python-version"]
    return versions


# --- permissions and runners ------------------------------------------------------


def test_no_job_widens_the_top_level_permissions(workflow: dict[Any, Any]) -> None:
    # Job-level `permissions` replace the top-level block for that job, so a job could
    # grant itself `write-all` while the top-level guard stays green.
    for name, job in _jobs(workflow).items():
        if "permissions" not in job:
            continue
        perms = job["permissions"]
        assert isinstance(perms, dict), f"{name}: permissions must be a mapping, got {perms!r}"
        widened = {
            scope: level
            for scope, level in perms.items()
            if level != "none" and (scope, level) != ("contents", "read")
        }
        assert widened == {}, f"{name} widens permissions: {widened}"


def test_every_job_runs_on_a_github_hosted_runner(workflow: dict[Any, Any]) -> None:
    # The workflow runs fork PR code; a self-hosted runner would execute it on our host.
    for name, job in _jobs(workflow).items():
        assert "self-hosted" not in str(job["runs-on"]), name


# --- failures must not be masked --------------------------------------------------


def test_no_job_or_step_continues_on_error(workflow: dict[Any, Any]) -> None:
    # continue-on-error turns a red job into `success` in needs.*.result, so ci-ok
    # would pass over a failing test leg.
    offenders = [name for name, job in _jobs(workflow).items() if "continue-on-error" in job]
    offenders += [
        f"{name}/{step.get('name', step.get('uses', step.get('run')))}"
        for name, job in _jobs(workflow).items()
        for step in job["steps"]
        if "continue-on-error" in step
    ]
    assert offenders == []


def test_run_steps_use_the_runner_default_shell(workflow: dict[Any, Any]) -> None:
    # The default on ubuntu runners is `bash -e {0}`: any failing command fails the
    # step. A custom shell (for example `bash +e {0}`) could silently drop that.
    assert "defaults" not in workflow
    for name, job in _jobs(workflow).items():
        assert "defaults" not in job, name
        assert all("shell" not in step for step in job["steps"]), name


def test_test_job_runs_each_gate_command_as_its_own_step(workflow: dict[Any, Any]) -> None:
    # Whole-step equality rejects both a removed gate and `poetry run pytest || true`.
    runs = _runs(_jobs(workflow)["test"])
    for command in (
        "poetry install --all-extras --no-interaction",
        "poetry run ruff check .",
        "poetry run mypy",
        "poetry run pytest",
    ):
        assert command in runs, f"missing gate step: {command}"


def test_poetry_is_pinned_to_an_exact_version(workflow: dict[Any, Any]) -> None:
    installs = [run for run in _runs(_jobs(workflow)["test"]) if run.startswith("pipx install")]
    assert len(installs) == 1
    assert re.fullmatch(r"pipx install poetry==\d+\.\d+\.\d+", installs[0])


def test_minimal_install_has_no_extras_and_smokes_the_cli(workflow: dict[Any, Any]) -> None:
    job = _jobs(workflow)["minimal-install"]
    runs = _runs(job)
    assert "python -m pip install ." in runs
    assert not any("[" in run for run in runs if "pip install" in run)
    assert "sensiflow report --source mock" in runs
    setup = [s for s in job["steps"] if s.get("uses", "").startswith("actions/setup-python@")]
    assert len(setup) == 1
    assert setup[0]["with"]["python-version"] in _matrix(workflow)


# --- ci-ok behaviour --------------------------------------------------------------


def _ci_ok_step(workflow: dict[Any, Any]) -> dict[str, Any]:
    steps = _jobs(workflow)["ci-ok"]["steps"]
    assert len(steps) == 1
    step: dict[str, Any] = steps[0]
    return step


def test_ci_ok_reads_the_results_of_its_needs(workflow: dict[Any, Any]) -> None:
    env = _ci_ok_step(workflow)["env"]
    assert env == {"NEEDS_RESULTS": "${{ join(needs.*.result, ' ') }}"}


@pytest.mark.parametrize(
    ("results", "passes"),
    [
        ("success success", True),
        ("success failure", False),
        ("failure success", False),
        ("cancelled success", False),
        ("success skipped", False),
        ("skipped skipped", False),
        ("cancelled cancelled", False),
    ],
)
def test_ci_ok_script_passes_only_when_every_result_is_success(
    workflow: dict[Any, Any], tmp_path: Path, results: str, passes: bool
) -> None:
    # Run the real script under the runner default shell with crafted needs results.
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not available")
    script = tmp_path / "ci_ok.sh"
    script.write_text(_ci_ok_step(workflow)["run"], encoding="utf-8")
    completed = subprocess.run(
        [bash, "-e", str(script)],
        env={"NEEDS_RESULTS": results, "PATH": "/usr/bin:/bin"},
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert (completed.returncode == 0) is passes, completed.stdout + completed.stderr


# --- checkout credentials, case-insensitively -------------------------------------


def test_every_checkout_drops_credentials_whatever_the_case(workflow: dict[Any, Any]) -> None:
    # GitHub resolves owner/repo case-insensitively; `Actions/Checkout@<sha>` would
    # escape a case-sensitive prefix match.
    checkouts = [
        step
        for job in _jobs(workflow).values()
        for step in job["steps"]
        if step.get("uses", "").lower().startswith("actions/checkout@")
    ]
    assert checkouts
    assert all(step.get("with", {}).get("persist-credentials") is False for step in checkouts)


# --- matrix vs pyproject, through a real TOML parser (3.11+) ----------------------


def test_matrix_matches_classifiers_parsed_as_toml(
    workflow: dict[Any, Any], pyproject: dict[str, Any]
) -> None:
    # The regex guard reads only double-quoted lines; TOML also allows 'literal' strings
    # and comments, which the regex would miss or misread.
    declared = [
        c.removeprefix(PY_CLASSIFIER)
        for c in pyproject["project"]["classifiers"]
        if re.fullmatch(re.escape(PY_CLASSIFIER) + r"3\.\d+", c)
    ]
    assert _matrix(workflow) == declared


def test_matrix_floor_matches_requires_python_and_mypy_target(
    workflow: dict[Any, Any], pyproject: dict[str, Any]
) -> None:
    floor = _matrix(workflow)[0]
    assert pyproject["project"]["requires-python"] == f">={floor}"
    assert pyproject["tool"]["poetry"]["dependencies"]["python"] == f">={floor}"
    assert pyproject["tool"]["mypy"]["python_version"] == floor

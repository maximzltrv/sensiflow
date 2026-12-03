"""Guard the security and gating invariants of the CI workflow so they cannot rot silently.

Tests that take ``any_workflow`` run against every file in ``.github/workflows/``: the
security rules must hold for any workflow that is ever added. Tests that take
``workflow`` check ``ci.yml`` specifically (matrix, ``ci-ok`` gate, pinned tooling).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS_DIR / "ci.yml"
WORKFLOW_FILES = sorted([*WORKFLOWS_DIR.glob("*.yml"), *WORKFLOWS_DIR.glob("*.yaml")])
PYPROJECT = ROOT / "pyproject.toml"
DOCKERFILE = ROOT / "Dockerfile"
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"

PY_CLASSIFIER = "Programming Language :: Python :: "
SHA_PIN = re.compile(r"^(?P<action>[^@\s]+)@(?P<sha>[0-9a-f]{40})$")
ALLOWED_ACTIONS = {"actions/checkout", "actions/setup-python"}
ALLOWED_RUNNERS = {"ubuntu-26.04"}
# Lower Poetry releases have published advisories (fixed in 2.5.2).
MIN_POETRY = (2, 5, 2)
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}")
ALLOWED_EXPRESSIONS = {
    "github.workflow",
    "github.ref",
    "github.event_name == 'pull_request'",
    "matrix.python-version",
    "join(needs.*.result, ' ')",
}
FORBIDDEN_CONTEXT = ("github.event.", "github.head_ref", "inputs.")


def _load(path: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict), path
    # PyYAML follows YAML 1.1, where the bare key `on` loads as boolean True.
    if True in loaded:
        loaded["on"] = loaded.pop(True)
    return loaded


@pytest.fixture(scope="module")
def workflow() -> dict[str, Any]:
    return _load(WORKFLOW)


@pytest.fixture(scope="module", params=WORKFLOW_FILES, ids=lambda p: p.name)
def any_workflow(request: pytest.FixtureRequest) -> dict[str, Any]:
    return _load(request.param)


@pytest.fixture(scope="module")
def pyproject() -> dict[str, Any]:
    # tomllib is 3.11+; on the 3.10 leg these cross-checks skip and the regex-based
    # tests below stay the only guard.
    tomllib = pytest.importorskip("tomllib")
    parsed: dict[str, Any] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    return parsed


# --- helpers -----------------------------------------------------------------------


def _jobs(workflow: dict[str, Any]) -> dict[str, dict[str, Any]]:
    jobs: dict[str, dict[str, Any]] = workflow["jobs"]
    return jobs


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = job.get("steps", [])
    return steps


def _all_steps(workflow: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [(name, step) for name, job in _jobs(workflow).items() for step in _steps(job)]


def _uses(workflow: dict[str, Any]) -> list[str]:
    """Every `uses:` reference: reusable workflows (job level) and actions (step level)."""
    refs = [job["uses"] for job in _jobs(workflow).values() if "uses" in job]
    return refs + [step["uses"] for _, step in _all_steps(workflow) if "uses" in step]


def _runs(job: dict[str, Any]) -> list[str]:
    return [step["run"].strip() for step in _steps(job) if "run" in step]


def _strings(node: Any) -> Iterator[str]:
    """Every string value anywhere in a parsed YAML document."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _classifier_versions(text: str) -> list[str]:
    """Python versions from the `classifiers` array, tolerant of quote style and comments."""
    block = re.search(r"^classifiers\s*=\s*\[(.*?)^\]", text, re.DOTALL | re.MULTILINE)
    assert block, "classifiers array not found in pyproject.toml"
    lines = [line for line in block.group(1).splitlines() if not line.lstrip().startswith("#")]
    found = re.findall(
        r"""["']""" + re.escape(PY_CLASSIFIER) + r"""(3\.\d+)["']""", "\n".join(lines)
    )
    return sorted(found, key=_version_key)


def _declared_versions() -> list[str]:
    versions = _classifier_versions(PYPROJECT.read_text(encoding="utf-8"))
    assert versions
    return versions


def _matrix(workflow: dict[str, Any], job: str = "test") -> list[str]:
    versions: list[str] = _jobs(workflow)[job]["strategy"]["matrix"]["python-version"]
    return versions


# --- every workflow file -----------------------------------------------------------


def test_workflows_directory_has_workflow_files() -> None:
    assert WORKFLOW in WORKFLOW_FILES


def test_every_uses_reference_is_pinned_to_a_commit_sha(any_workflow: dict[str, Any]) -> None:
    refs = _uses(any_workflow)
    assert refs
    assert [ref for ref in refs if not SHA_PIN.match(ref)] == []


def test_every_job_has_steps_or_calls_a_reusable_workflow(any_workflow: dict[str, Any]) -> None:
    assert [n for n, job in _jobs(any_workflow).items() if "steps" not in job] == []


def test_only_known_actions_are_used_each_at_one_pin(any_workflow: dict[str, Any]) -> None:
    pins: dict[str, set[str]] = {}
    for ref in _uses(any_workflow):
        match = SHA_PIN.match(ref)
        assert match, ref
        pins.setdefault(match["action"].lower(), set()).add(match["sha"])
    assert set(pins) == ALLOWED_ACTIONS
    assert {action: shas for action, shas in pins.items() if len(shas) > 1} == {}


def test_top_level_permissions_are_read_only_contents(any_workflow: dict[str, Any]) -> None:
    # A string such as `read-all` or `write-all` must not pass either.
    assert any_workflow["permissions"] == {"contents": "read"}


def test_no_job_widens_the_top_level_permissions(any_workflow: dict[str, Any]) -> None:
    # Job-level `permissions` replace the top-level block for that job, so a job could
    # grant itself `write-all` while the top-level guard stays green.
    offenders: list[str] = []
    for name, job in _jobs(any_workflow).items():
        if "permissions" not in job:
            continue
        perms = job["permissions"]
        if not isinstance(perms, dict):
            offenders.append(f"{name}: permissions must be a mapping, got {perms!r}")
            continue
        offenders += [
            f"{name}: {scope}: {level}"
            for scope, level in perms.items()
            if level != "none" and (scope, level) != ("contents", "read")
        ]
    assert offenders == []


def test_no_pull_request_target_trigger(any_workflow: dict[str, Any]) -> None:
    triggers = any_workflow["on"]
    assert "pull_request_target" not in triggers
    assert set(triggers) == {"pull_request", "push"}
    assert triggers["push"]["branches"] == ["master"]


def test_every_checkout_drops_credentials_whatever_the_case(any_workflow: dict[str, Any]) -> None:
    # GitHub resolves owner/repo case-insensitively; `Actions/Checkout@<sha>` would
    # escape a case-sensitive prefix match.
    checkouts = [
        (name, step)
        for name, step in _all_steps(any_workflow)
        if step.get("uses", "").lower().startswith("actions/checkout@")
    ]
    assert checkouts
    offenders = [
        name
        for name, step in checkouts
        if step.get("with", {}).get("persist-credentials") is not False
    ]
    assert offenders == []


def test_every_job_has_a_timeout(any_workflow: dict[str, Any]) -> None:
    assert [n for n, job in _jobs(any_workflow).items() if "timeout-minutes" not in job] == []


def test_every_job_runs_on_an_explicit_github_hosted_runner(any_workflow: dict[str, Any]) -> None:
    # The workflow runs fork PR code, so no self-hosted runner. A floating label such as
    # `ubuntu-latest` changes the image under us, so the allowlist names the version.
    offenders = [
        n for n, job in _jobs(any_workflow).items() if job["runs-on"] not in ALLOWED_RUNNERS
    ]
    assert offenders == []


def test_no_job_or_step_continues_on_error(any_workflow: dict[str, Any]) -> None:
    # continue-on-error turns a red job into `success` in needs.*.result, so ci-ok
    # would pass over a failing test leg.
    offenders = [name for name, job in _jobs(any_workflow).items() if "continue-on-error" in job]
    offenders += [
        f"{name}/{step.get('name', step.get('uses', step.get('run')))}"
        for name, step in _all_steps(any_workflow)
        if "continue-on-error" in step
    ]
    assert offenders == []


def test_run_steps_use_the_runner_default_shell(any_workflow: dict[str, Any]) -> None:
    # The default on ubuntu runners is `bash -e {0}`: any failing command fails the
    # step. A custom shell (for example `bash +e {0}`) could silently drop that.
    assert "defaults" not in any_workflow
    assert [n for n, job in _jobs(any_workflow).items() if "defaults" in job] == []
    assert [n for n, step in _all_steps(any_workflow) if "shell" in step] == []


def test_workflow_does_not_reference_secrets(any_workflow: dict[str, Any]) -> None:
    assert [s for s in _strings(any_workflow) if "secrets." in s] == []


def test_setup_python_does_not_enable_a_dependency_cache(any_workflow: dict[str, Any]) -> None:
    setups = [
        name
        for name, step in _all_steps(any_workflow)
        if step.get("uses", "").lower().startswith("actions/setup-python@")
        and any(key.startswith("cache") for key in step.get("with", {}))
    ]
    assert setups == []


def test_run_blocks_do_not_write_to_the_runner_environment_files(
    any_workflow: dict[str, Any],
) -> None:
    runs = [step["run"] for _, step in _all_steps(any_workflow) if "run" in step]
    assert [r for r in runs if "GITHUB_ENV" in r or "GITHUB_PATH" in r] == []


def test_no_value_reads_attacker_controlled_context(any_workflow: dict[str, Any]) -> None:
    offenders = [s for s in _strings(any_workflow) if any(c in s for c in FORBIDDEN_CONTEXT)]
    assert offenders == []


def test_run_blocks_contain_no_expression_interpolation(any_workflow: dict[str, Any]) -> None:
    # Values reach scripts through `env`, never by `${{ }}` inside the script text.
    runs = [step["run"] for _, step in _all_steps(any_workflow) if "run" in step]
    assert [r for r in runs if "${{" in r] == []


def test_only_allow_listed_expressions_are_used(any_workflow: dict[str, Any]) -> None:
    used = {m.strip() for s in _strings(any_workflow) for m in EXPRESSION.findall(s)}
    assert used - ALLOWED_EXPRESSIONS == set()


# --- ci.yml: gating and tooling ----------------------------------------------------


def test_workflow_cancels_only_superseded_pull_request_runs(workflow: dict[str, Any]) -> None:
    concurrency = workflow["concurrency"]
    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
    assert "github.ref" in concurrency["group"]


def test_test_job_runs_each_gate_command_as_its_own_step(workflow: dict[str, Any]) -> None:
    # Whole-step equality rejects both a removed gate and `poetry run pytest || true`.
    runs = _runs(_jobs(workflow)["test"])
    missing = [
        command
        for command in (
            "poetry install --all-extras --no-interaction",
            "poetry run ruff check .",
            "poetry run mypy",
            "poetry run pytest",
        )
        if command not in runs
    ]
    assert missing == []


def test_test_job_verifies_the_interpreter_it_runs_on(workflow: dict[str, Any]) -> None:
    steps = [s for s in _steps(_jobs(workflow)["test"]) if s.get("name") == "Check the interpreter"]
    assert len(steps) == 1
    assert steps[0]["env"] == {"EXPECTED_PYTHON": "${{ matrix.python-version }}"}
    assert "poetry run python --version" in steps[0]["run"]
    assert '"${EXPECTED_PYTHON}"' in steps[0]["run"]


def test_poetry_is_installed_with_pip_at_an_exact_version(workflow: dict[str, Any]) -> None:
    installs = [r for r in _runs(_jobs(workflow)["test"]) if "install poetry" in r]
    assert len(installs) == 1
    assert re.fullmatch(r"python -m pip install poetry==\d+\.\d+\.\d+", installs[0])


def _pinned_poetry(text: str) -> str:
    pins: list[str] = re.findall(r"\bpoetry==(\d+\.\d+\.\d+)", text)
    assert len(pins) == 1, pins
    return pins[0]


def test_poetry_pin_matches_the_dockerfile_and_is_not_vulnerable() -> None:
    ci_pin = _pinned_poetry(WORKFLOW.read_text(encoding="utf-8"))
    docker_pin = _pinned_poetry(DOCKERFILE.read_text(encoding="utf-8"))
    assert ci_pin == docker_pin
    assert _version_key(ci_pin) >= MIN_POETRY


def test_minimal_install_has_no_extras_and_smokes_the_cli(workflow: dict[str, Any]) -> None:
    job = _jobs(workflow)["minimal-install"]
    runs = _runs(job)
    assert "python -m pip install ." in runs
    assert [r for r in runs if "pip install" in r and "[" in r] == []
    assert "sensiflow report --source mock" in runs


def test_minimal_install_runs_on_the_lowest_and_highest_declared_python(
    workflow: dict[str, Any],
) -> None:
    # Unlike the test job (every declared version), this job needs only the two ends.
    declared = _declared_versions()
    assert sorted(_matrix(workflow, "minimal-install"), key=_version_key) == [
        declared[0],
        declared[-1],
    ]


def test_ci_ok_reads_the_results_of_its_needs(workflow: dict[str, Any]) -> None:
    env = _ci_ok_step(workflow)["env"]
    assert env["NEEDS_RESULTS"] == "${{ join(needs.*.result, ' ') }}"
    assert set(env) == {"NEEDS_RESULTS", "EXPECTED_JOBS"}


def test_ci_ok_expects_exactly_the_jobs_it_needs(workflow: dict[str, Any]) -> None:
    jobs = _jobs(workflow)
    ci_ok = jobs["ci-ok"]
    assert set(ci_ok["needs"]) == set(jobs) - {"ci-ok"}
    assert ci_ok["if"] == "always()"
    assert _ci_ok_step(workflow)["env"]["EXPECTED_JOBS"] == str(len(ci_ok["needs"]))


def _ci_ok_step(workflow: dict[str, Any]) -> dict[str, Any]:
    steps = _steps(_jobs(workflow)["ci-ok"])
    assert len(steps) == 1
    return steps[0]


@pytest.mark.parametrize(
    ("results", "passes"),
    [
        ("success success", True),
        ("", False),
        ("   ", False),
        ("success", False),
        ("success success success", False),
        ("success failure", False),
        ("failure success", False),
        ("cancelled success", False),
        ("success skipped", False),
        ("skipped skipped", False),
        ("cancelled cancelled", False),
        ("success successful", False),
    ],
)
def test_ci_ok_script_passes_only_when_every_result_is_success(
    workflow: dict[str, Any], tmp_path: Path, results: str, passes: bool
) -> None:
    # Run the real script under the runner default shell with crafted needs results.
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not available")
    step = _ci_ok_step(workflow)
    script = tmp_path / "ci_ok.sh"
    script.write_text(step["run"], encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", **step["env"], "NEEDS_RESULTS": results}
    completed = subprocess.run(
        [bash, "-e", str(script)],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert (completed.returncode == 0) is passes, completed.stdout + completed.stderr


# --- ci.yml: matrix vs pyproject ---------------------------------------------------


def test_test_matrix_equals_the_declared_python_classifiers(workflow: dict[str, Any]) -> None:
    assert sorted(_matrix(workflow), key=_version_key) == _declared_versions()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('classifiers = [\n  "Programming Language :: Python :: 3.12",\n]\n', ["3.12"]),
        ("classifiers = [\n  'Programming Language :: Python :: 3.12',\n]\n", ["3.12"]),
        (
            'classifiers = [\n  # "Programming Language :: Python :: 3.9",\n'
            '  "Programming Language :: Python :: 3.13",\n'
            '  "Programming Language :: Python :: 3.10",\n]\n',
            ["3.10", "3.13"],
        ),
        (
            '# classifiers = ["Programming Language :: Python :: 3.8"]\n'
            'keywords = ["Programming Language :: Python :: 3.7"]\n'
            'classifiers = [\n  "Programming Language :: Python :: 3",\n'
            '  "Programming Language :: Python :: 3.9",\n]\n',
            ["3.9"],
        ),
    ],
)
def test_classifier_parser_handles_quotes_comments_and_order(
    text: str, expected: list[str]
) -> None:
    assert _classifier_versions(text) == expected


def test_matrix_matches_classifiers_parsed_as_toml(
    workflow: dict[str, Any], pyproject: dict[str, Any]
) -> None:
    # Cross-check the regex parser against a real TOML parser.
    declared = [
        c.removeprefix(PY_CLASSIFIER)
        for c in pyproject["project"]["classifiers"]
        if re.fullmatch(re.escape(PY_CLASSIFIER) + r"3\.\d+", c)
    ]
    assert sorted(_matrix(workflow), key=_version_key) == sorted(declared, key=_version_key)


def test_matrix_floor_matches_requires_python_and_mypy_target(
    workflow: dict[str, Any], pyproject: dict[str, Any]
) -> None:
    floor = sorted(_matrix(workflow), key=_version_key)[0]
    assert pyproject["project"]["requires-python"] == f">={floor}"
    assert pyproject["tool"]["poetry"]["dependencies"]["python"] == f">={floor}"
    assert pyproject["tool"]["mypy"]["python_version"] == floor


# --- other files the CI relies on --------------------------------------------------


def test_build_backend_has_an_upper_bound() -> None:
    text = PYPROJECT.read_text(encoding="utf-8")
    section = re.search(r"^\[build-system\](.*?)(?=^\[|\Z)", text, re.DOTALL | re.MULTILINE)
    assert section
    requirement = re.search(r"""["'](poetry-core[^"']*)["']""", section.group(1))
    assert requirement, "poetry-core is not required by [build-system]"
    assert "<" in requirement.group(1)


def test_codeowners_covers_the_github_directory() -> None:
    rules = [
        line.split()
        for line in CODEOWNERS.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert [rule for rule in rules if rule[0] == "/.github/" and rule[1:]] != []
    assert [rule for rule in rules if not all(o.startswith("@") for o in rule[1:])] == []

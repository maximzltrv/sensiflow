"""Guard the security and gating invariants of the CI workflow so they cannot rot silently.

Tests that take ``any_workflow`` run against every file in ``.github/workflows/``: the
security rules must hold for any workflow that is ever added. Tests that take
``workflow`` check ``ci.yml`` specifically (matrix, gate scripts, pinned tooling).

The approach is allowlists, not deny-lists: a key, trigger, permission, action or
expression that is not named here fails the suite, so every widening of the workflow
is a deliberate, reviewed edit of this file (which CODEOWNERS routes to the owner).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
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
BUILD_TOOLS = ROOT / "build-tools"
LOCK_SCRIPT = ROOT / "scripts" / "lock-build-tools.sh"

PY_CLASSIFIER = "Programming Language :: Python :: "
MATRIX_EXPR = "${{ matrix.python-version }}"

# action -> (commit SHA, release the SHA belongs to). A bump is an edit of this map.
# A SHA that is merely 40-hex is not enough: a commit that exists only in a fork
# resolves under the parent repository name.
ACTION_PINS = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1"),
    "actions/setup-python": ("6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "v7.1.0"),
}
USES_LINE = re.compile(r"\buses:\s*(?P<action>[^@\s]+)@(?P<sha>\S+)(?:\s+#\s*(?P<version>\S+))?")
ALLOWED_RUNNERS = {"ubuntu-26.04"}
# Lower Poetry releases have published advisories (fixed in 2.5.2).
MIN_POETRY = (2, 5, 2)
EXPECTED_EXPORT_PLUGIN = "1.10.2"
# The toolchain (Poetry) always runs on this interpreter, in CI and in the Docker builder.
TOOLCHAIN_PYTHON = "3.13"
TOOLCHAIN_FILE = f"build-tools/requirements-py{TOOLCHAIN_PYTHON}.txt"
GENERATOR_FILE = f"lock-tools-py{TOOLCHAIN_PYTHON}.txt"
# One pip pin ties the CI equality checks, pip.txt, floors.txt and the lock generator's
# own lock. Releases below 26.3 vendor dependencies with published advisories.
PIP_PIN = "26.3"
MIN_PIP_PIN = (26, 3)
PIP_FILE = "build-tools/pip.txt"
# The flag set of both install sites (CI and the Docker builder), from one place.
INSTALL_FLAGS = "--require-hashes --no-deps --only-binary :all:"
INSTALL_TOOLCHAIN = f'"${{TOOLCHAIN_PYTHON}}" -I -m pip install {INSTALL_FLAGS} -r {TOOLCHAIN_FILE}'
INSTALL_PIP = f'"${{TOOLCHAIN_PYTHON}}" -I -m pip install {INSTALL_FLAGS} -r {PIP_FILE}'
INSTALL_PIP_MINIMAL = f"python -I -m pip install {INSTALL_FLAGS} -r {PIP_FILE}"
DOCKER_TOOLCHAIN_COPY = f"COPY {PIP_FILE} {TOOLCHAIN_FILE} ./build-tools/"
DOCKER_PIP_INSTALL = f"RUN pip install --no-cache-dir {INSTALL_FLAGS} -r {PIP_FILE}"
DOCKER_TOOLCHAIN_INSTALL = f"RUN pip install --no-cache-dir {INSTALL_FLAGS} -r {TOOLCHAIN_FILE}"
DOCKER_RUNTIME_PIP_INSTALL = f"pip install --no-cache-dir {INSTALL_FLAGS} -r /build/{PIP_FILE} \\"
TOOLCHAIN_EXPR = "${{ steps.toolchain.outputs.python-path }}"
BUILDER_DIGEST = "sha256:0bb0e853c470a5226d6c32322c4acf37db1d13ec430f053b1967fa1b29e8210c"
RUNTIME_DIGEST = "sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
# Floors that floors.txt must keep (at these versions or higher); the lock files are
# then checked against the file, so the floors live in one place.
REQUIRED_FLOORS = {
    "virtualenv": "21.15.11",
    "filelock": "4.3.0",
    "platformdirs": "4.14.8",
    "python-discovery": "1.9.9",
    "msgpack": "1.2.4",
    "certifi": "2026.10.18",
    "httpx2": "2.12.0",
    "httpcore2": "2.10.0",
    "truststore": "0.10.5",
    "pip": PIP_PIN,
    "cryptography": "51.0.0",
    "backports-zstd": "1.8.1",
    "urllib3": "2.8.0",
    "dulwich": "1.2.9",
    "anyio": "4.14.2",
    "idna": "3.15",
    "h11": "0.16.0",
    "requests": "2.33.0",
    "setuptools": "84.1.0",
    "wheel": "0.46.2",
}
LOCK_REQUIREMENT = re.compile(
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>\d+(?:\.\d+)*)"
    r"(?P<hashes>(?: --hash=sha256:[0-9a-f]{64})+)"
)

TOP_KEYS = {"name", "on", "permissions", "concurrency", "jobs"}
JOB_KEYS = {"name", "runs-on", "timeout-minutes", "strategy", "steps", "needs", "if"}
STEP_KEYS = {"id", "name", "uses", "with", "run", "env"}
WITH_KEYS = {
    "actions/checkout": {"persist-credentials"},
    "actions/setup-python": {"python-version", "update-environment"},
}

EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
ALLOWED_EXPRESSIONS = {
    "github.workflow",
    "github.ref",
    "github.event_name == 'pull_request'",
    "matrix.python-version",
    "steps.toolchain.outputs.python-path",
    "join(needs.*.result, ' ')",
}
FORBIDDEN_SUBSTRINGS = (
    "github.event.",
    "github.head_ref",
    "inputs.",
    "secrets",
    "tojson(github",
    "github.token",
)

PIP_CHECK_RUN = (
    '[ "$("${PIP_PYTHON}" -I -c \'import pip; print(pip.__version__)\')" = "${PIP_VERSION}" ]'
)
INTERPRETER_CHECK_SCRIPT = """\
"${TOOLCHAIN_PYTHON}" -I -m poetry run python --version
actual="$("${TOOLCHAIN_PYTHON}" -I -m poetry run python -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
[ "${actual}" = "${EXPECTED_PYTHON}" ]
"""  # noqa: E501
CI_OK_SCRIPT = """\
echo "needed job results: ${NEEDS_RESULTS}"
[ -n "${NEEDS_RESULTS}" ] || exit 1
count=0
# The expansion is unquoted on purpose: it splits the results into words.
for result in ${NEEDS_RESULTS}; do
  [ "${result}" = "success" ] || exit 1
  count=$((count + 1))
done
[ "${count}" -eq "${EXPECTED_JOBS}" ] || exit 1
"""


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


def _strings(node: Any) -> Iterator[str]:
    """Every string key and value anywhere in a parsed YAML document."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _expression_problems(document: Any) -> list[str]:
    """Expressions that are unbalanced, not allow-listed, or reach forbidden context.

    GitHub accepts an expression that spans lines inside a block scalar, so the pattern
    uses DOTALL and the `${{` count must equal the number of matched expressions.
    """
    problems: list[str] = []
    for text in _strings(document):
        matches = EXPRESSION.findall(text)
        if text.count("${{") != len(matches):
            problems.append(f"unbalanced expression: {text!r}")
        problems += [
            f"expression not allow-listed: {m.strip()!r}"
            for m in matches
            if m.strip() not in ALLOWED_EXPRESSIONS
        ]
        problems += [
            f"forbidden {word!r} in {text!r}"
            for word in FORBIDDEN_SUBSTRINGS
            if word in text.lower()
        ]
    return problems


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


def _pinned(text: str, package: str) -> str:
    pins: list[str] = re.findall(rf"\b{re.escape(package)}==(\d+\.\d+\.\d+)", text)
    assert len(pins) == 1, pins
    return pins[0]


def _step(name: str, **fields: Any) -> dict[str, Any]:
    return {"name": name, **fields}


def _action_step(name: str, action: str, **with_: Any) -> dict[str, Any]:
    sha, _ = ACTION_PINS[action]
    return _step(name, uses=f"{action}@{sha}", **({"with": with_} if with_ else {}))


def _poetry(name: str, command: str, **env: str) -> dict[str, Any]:
    return _step(
        name,
        env={"TOOLCHAIN_PYTHON": TOOLCHAIN_EXPR, **env},
        run=f'"${{TOOLCHAIN_PYTHON}}" -I -m poetry {command}',
    )


def _expected_steps() -> dict[str, list[dict[str, Any]]]:
    """The exact step list of every ci.yml job (whole-step equality, no substring checks)."""
    checkout = _action_step("Check out", "actions/checkout", **{"persist-credentials": False})
    setup = _action_step(
        "Set up Python",
        "actions/setup-python",
        **{"python-version": MATRIX_EXPR},
    )
    toolchain = {
        **_action_step(
            "Set up the toolchain Python",
            "actions/setup-python",
            **{
                "python-version": TOOLCHAIN_PYTHON,
                "update-environment": False,
            },
        ),
        "id": "toolchain",
    }
    return {
        "test": [
            checkout,
            toolchain,
            setup,
            _step("Upgrade pip", env={"TOOLCHAIN_PYTHON": TOOLCHAIN_EXPR}, run=INSTALL_PIP),
            _step(
                "Check pip version",
                env={"PIP_PYTHON": TOOLCHAIN_EXPR, "PIP_VERSION": PIP_PIN},
                run=PIP_CHECK_RUN,
            ),
            _step(
                "Install Poetry", env={"TOOLCHAIN_PYTHON": TOOLCHAIN_EXPR}, run=INSTALL_TOOLCHAIN
            ),
            _step(
                "Install dependencies",
                env={"TOOLCHAIN_PYTHON": TOOLCHAIN_EXPR},
                run=(
                    '"${TOOLCHAIN_PYTHON}" -I -m poetry env use "$(command -v python)"\n'
                    '"${TOOLCHAIN_PYTHON}" -I -m poetry install --all-extras --no-interaction\n'
                ),
            ),
            _step(
                "Check the interpreter",
                env={"TOOLCHAIN_PYTHON": TOOLCHAIN_EXPR, "EXPECTED_PYTHON": MATRIX_EXPR},
                run=INTERPRETER_CHECK_SCRIPT,
            ),
            _poetry("Ruff", "run ruff check ."),
            _poetry("Mypy", "run mypy"),
            _poetry("Pytest", "run pytest"),
        ],
        "minimal-install": [
            checkout,
            setup,
            _step("Upgrade pip", run=INSTALL_PIP_MINIMAL),
            _step(
                "Check pip version",
                env={"PIP_PYTHON": "python", "PIP_VERSION": PIP_PIN},
                run=PIP_CHECK_RUN,
            ),
            _step("Install the package without extras", run="python -I -m pip install ."),
            _step(
                "Import the core",
                run='python -c "import sensiflow; print(sensiflow.__version__)"',
            ),
            _step("Offline smoke", run="sensiflow report --source mock"),
        ],
        "ci-ok": [
            _step(
                "Require every job to succeed",
                env={
                    "NEEDS_RESULTS": "${{ join(needs.*.result, ' ') }}",
                    "EXPECTED_JOBS": "2",
                },
                run=CI_OK_SCRIPT,
            )
        ],
    }


# --- every workflow file: structure allowlists --------------------------------------


def test_workflows_directory_has_workflow_files() -> None:
    assert WORKFLOW in WORKFLOW_FILES


def test_only_allow_listed_keys_are_used(any_workflow: dict[str, Any]) -> None:
    # Keys such as `defaults`, `env`, `services`, `container`, `continue-on-error`,
    # `shell`, `working-directory`, a step-level `if` or `permissions` per job change
    # what runs or whether a failure counts; none is allowed.
    offenders = [f"top-level: {k}" for k in set(any_workflow) - TOP_KEYS]
    for name, job in _jobs(any_workflow).items():
        offenders += [f"job {name}: {k}" for k in set(job) - JOB_KEYS]
        offenders += [
            f"job {name} step {step.get('name')}: {k}"
            for step in _steps(job)
            for k in set(step) - STEP_KEYS
        ]
    assert offenders == []


def test_job_level_if_is_only_the_always_gate(any_workflow: dict[str, Any]) -> None:
    # A skipped job reports `skipped`, which branch protection counts as passed.
    offenders = [
        n
        for n, job in _jobs(any_workflow).items()
        if "if" in job and (n, job["if"]) != ("ci-ok", "always()")
    ]
    assert offenders == []


def test_every_job_defines_steps(any_workflow: dict[str, Any]) -> None:
    # Reusable-workflow jobs (`uses:` without `steps`) are rejected outright.
    assert [n for n, job in _jobs(any_workflow).items() if "steps" not in job] == []


def test_triggers_are_unfiltered_pull_request_and_master_push(
    any_workflow: dict[str, Any],
) -> None:
    # A path or branch filter on pull_request could skip the run and leave a required
    # check pending forever; pull_request_target would run fork code with a write token.
    triggers = any_workflow["on"]
    assert "pull_request_target" not in triggers
    assert set(triggers) == {"pull_request", "push"}
    assert triggers["pull_request"] is None
    assert triggers["push"] == {"branches": ["master"]}


def test_top_level_permissions_are_read_only_contents(any_workflow: dict[str, Any]) -> None:
    # A string such as `read-all` or `write-all` must not pass either.
    assert any_workflow["permissions"] == {"contents": "read"}


def test_concurrency_cancels_only_superseded_pull_request_runs(
    any_workflow: dict[str, Any],
) -> None:
    concurrency = any_workflow["concurrency"]
    assert set(concurrency) == {"group", "cancel-in-progress"}
    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
    assert "github.ref" in concurrency["group"]


def test_every_job_has_a_sane_timeout(any_workflow: dict[str, Any]) -> None:
    # `timeout-minutes: 0` or a huge value would defeat the point of a timeout.
    offenders = [
        n
        for n, job in _jobs(any_workflow).items()
        if type(job.get("timeout-minutes")) is not int or not 1 <= job["timeout-minutes"] <= 30
    ]
    assert offenders == []


def test_every_job_runs_on_an_explicit_github_hosted_runner(any_workflow: dict[str, Any]) -> None:
    # The workflow runs fork PR code, so no self-hosted runner. A floating label such as
    # `ubuntu-latest` changes the image under us, so the allowlist names the version.
    offenders = [
        n for n, job in _jobs(any_workflow).items() if job["runs-on"] not in ALLOWED_RUNNERS
    ]
    assert offenders == []


def test_strategy_only_sets_fail_fast_false_and_the_python_matrix(
    any_workflow: dict[str, Any],
) -> None:
    # `include`, `exclude` or `max-parallel` would change which legs run.
    offenders: list[str] = []
    for name, job in _jobs(any_workflow).items():
        strategy = job.get("strategy")
        if strategy is None:
            continue
        if set(strategy) != {"fail-fast", "matrix"} or strategy["fail-fast"] is not False:
            offenders.append(f"{name}: strategy {strategy}")
        elif set(strategy["matrix"]) != {"python-version"}:
            offenders.append(f"{name}: matrix keys {set(strategy['matrix'])}")
        elif not all(re.fullmatch(r"3\.\d+", v) for v in strategy["matrix"]["python-version"]):
            offenders.append(f"{name}: matrix values {strategy['matrix']['python-version']}")
    assert offenders == []


def _setup_steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in _steps(job) if s.get("uses", "").lower().startswith("actions/setup-python@")]


def test_matrix_jobs_have_one_setup_python_that_reads_the_matrix(
    any_workflow: dict[str, Any],
) -> None:
    # Exactly one setup-python step reads the matrix and updates the environment; every
    # other one (the toolchain interpreter) has a literal version and leaves PATH alone.
    offenders: list[str] = []
    for name, job in _jobs(any_workflow).items():
        if "strategy" not in job:
            continue
        setups = _setup_steps(job)
        reading = [
            s
            for s in setups
            if s.get("with", {}).get("python-version") == MATRIX_EXPR
            and "update-environment" not in s["with"]
        ]
        others = [s for s in setups if s not in reading]
        if len(reading) != 1 or any(
            not isinstance(s["with"].get("python-version"), str)
            or "${{" in s["with"]["python-version"]
            or s["with"].get("update-environment") is not False
            for s in others
        ):
            offenders.append(name)
    assert offenders == []


def test_no_setup_python_step_upgrades_pip_itself(any_workflow: dict[str, Any]) -> None:
    # `pip-version` runs an unhashed `pip install --upgrade pip==X`; pip comes from pip.txt.
    offenders = [
        f"{name}: {s.get('name')}"
        for name, job in _jobs(any_workflow).items()
        for s in _setup_steps(job)
        if "pip-version" in s["with"]
    ]
    assert offenders == []


def test_pip_pin_is_not_below_the_advisory_floor() -> None:
    assert _version_key(PIP_PIN) >= MIN_PIP_PIN


# --- every workflow file: actions and expressions -----------------------------------


def test_every_uses_reference_is_the_exact_known_pin(any_workflow: dict[str, Any]) -> None:
    # Subset check: a workflow may use fewer actions, never an unknown one or another SHA.
    refs = _uses(any_workflow)
    assert refs
    expected = {f"{action}@{sha}" for action, (sha, _) in ACTION_PINS.items()}
    assert [ref for ref in refs if ref not in expected] == []


def test_with_blocks_only_carry_allow_listed_keys(any_workflow: dict[str, Any]) -> None:
    offenders = [
        f"{name}: {step['uses']}: {key}"
        for name, step in _all_steps(any_workflow)
        if "uses" in step
        for key in set(step.get("with", {}))
        - WITH_KEYS.get(step["uses"].split("@")[0].lower(), set())
    ]
    assert offenders == []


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


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_version_comments_match_the_recorded_release(path: Path) -> None:
    lines = [
        m for line in path.read_text(encoding="utf-8").splitlines() if (m := USES_LINE.search(line))
    ]
    assert lines
    offenders = [
        m.group(0)
        for m in lines
        if m["action"].lower() not in ACTION_PINS
        or m["sha"] != ACTION_PINS[m["action"].lower()][0]
        or m["version"] != ACTION_PINS[m["action"].lower()][1]
    ]
    assert offenders == []


def test_expressions_are_balanced_allow_listed_and_free_of_forbidden_context(
    any_workflow: dict[str, Any],
) -> None:
    # Covers secrets, github.event.*, github.head_ref, inputs.*, toJSON(github), the token.
    assert _expression_problems(any_workflow) == []


@pytest.mark.parametrize(
    "snippet",
    [
        "env:\n  X: ${{ toJSON(github) }}\n",
        "env:\n  X: |\n    ${{\n    toJSON(github) }}\n",
        "env:\n  X: |\n    ${{\n    secrets['X'] }}\n",
        "env:\n  X: |\n    ${{ secrets.X }}\n",
        "env:\n  X: |\n    ${{ github.event.pull_request.title }}\n",
        "env:\n  X: |\n    ${{\n    github.head_ref\n    }}\n",
        "env:\n  X: ${{ github.token }}\n",
        "env:\n  X: ${{ matrix.python-version\n",
        "env:\n  X: ${{ matrix.python-version }} ${{ github.actor }}\n",
        "run: echo secrets\n",
        "env:\n  ? ${{ secrets.X }}\n  : value\n",
        'env:\n  "${{ github.token }}": value\n',
    ],
)
def test_expression_checker_rejects_multiline_and_hidden_forms(snippet: str) -> None:
    assert _expression_problems(yaml.safe_load(snippet)) != []


def test_expression_checker_accepts_the_allow_listed_forms() -> None:
    document = yaml.safe_load(
        "a: ${{ matrix.python-version }}\nb: |\n  ${{ join(needs.*.result, ' ') }}\n"
    )
    assert _expression_problems(document) == []


def test_run_blocks_do_not_write_to_the_runner_environment_files(
    any_workflow: dict[str, Any],
) -> None:
    runs = [step["run"] for _, step in _all_steps(any_workflow) if "run" in step]
    assert [r for r in runs if "GITHUB_ENV" in r or "GITHUB_PATH" in r] == []


def test_run_blocks_contain_no_expression_interpolation(any_workflow: dict[str, Any]) -> None:
    # Values reach scripts through `env`, never by `${{ }}` inside the script text.
    runs = [step["run"] for _, step in _all_steps(any_workflow) if "run" in step]
    assert [r for r in runs if "${{" in r] == []


# --- ci.yml: the exact step lists ---------------------------------------------------


def test_ci_workflow_steps_equal_the_expected_golden_steps(workflow: dict[str, Any]) -> None:
    # Whole-step equality: nothing can be appended (`|| true`), reordered, hard-coded
    # or dropped without editing this test.
    expected = _expected_steps()
    assert set(_jobs(workflow)) == set(expected)
    assert {name: _steps(job) for name, job in _jobs(workflow).items()} == expected


def _requirements_in() -> dict[str, str]:
    lines = [
        line.strip()
        for line in (BUILD_TOOLS / "requirements.in").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    pins = [line.split("==") for line in lines]
    assert all(len(pin) == 2 for pin in pins), lines
    return {name: version for name, version in pins}


def test_poetry_pin_comes_from_requirements_in_and_is_not_vulnerable() -> None:
    pins = _requirements_in()
    assert set(pins) == {"poetry", "poetry-plugin-export"}
    assert _version_key(pins["poetry"]) >= MIN_POETRY
    assert pins["poetry-plugin-export"] == EXPECTED_EXPORT_PLUGIN


def _builder_stage() -> str:
    text = DOCKERFILE.read_text(encoding="utf-8")
    stage = re.search(r"^FROM .* AS builder$(.*?)(?=^FROM |\Z)", text, re.DOTALL | re.MULTILINE)
    assert stage
    return stage.group(1)


def test_docker_builder_installs_the_hash_locked_toolchain_and_nothing_else() -> None:
    stage = _builder_stage()
    lines = [line.strip() for line in stage.splitlines()]
    # `pip3 install`, `python -m pip install` and `poetry add` count as installs too.
    installs = [
        ln for ln in lines if re.search(r"\bpip\S*\s+(?:\S+\s+)*install\b|poetry\s+add", ln)
    ]
    # pip first (from its own hash-locked file), then the toolchain.
    assert installs == [DOCKER_PIP_INSTALL, DOCKER_TOOLCHAIN_INSTALL]
    assert DOCKER_TOOLCHAIN_COPY in lines
    assert "poetry==" not in stage


def test_docker_runtime_stage_upgrades_pip_from_the_hash_locked_file_first() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    runtime = text[text.index(" AS builder") :].split("\nFROM ", 1)[1]
    run = " ".join(runtime.split("USER 10001")[0].replace("\\\n", " ").split())
    first = run.split(" && ")[0]
    assert first.endswith(DOCKER_RUNTIME_PIP_INSTALL.removesuffix(" \\"))
    assert "--mount=type=bind,from=builder,source=/build,target=/build" in first


def test_docker_base_images_are_the_current_pinned_python_313_builds() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    python = re.escape(TOOLCHAIN_PYTHON)
    assert re.search(rf"^FROM python:{python}\.\d+@{BUILDER_DIGEST} AS builder$", text, re.M)
    assert re.search(rf"^FROM python:{python}\.\d+-slim@{RUNTIME_DIGEST}$", text, re.M)
    # No other digest (for example a stale one) may linger in the file.
    assert set(re.findall(r"sha256:[0-9a-f]{64}", text)) == {BUILDER_DIGEST, RUNTIME_DIGEST}


def test_docker_context_ships_only_the_builder_lock_file() -> None:
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert [line for line in ignore if "build-tools" in line] == [
        f"!{PIP_FILE}",
        f"!{TOOLCHAIN_FILE}",
    ]


def test_minimal_install_runs_on_the_lowest_and_highest_declared_python(
    workflow: dict[str, Any],
) -> None:
    # Unlike the test job (every declared version), this job needs only the two ends.
    declared = _declared_versions()
    assert sorted(_matrix(workflow, "minimal-install"), key=_version_key) == [
        declared[0],
        declared[-1],
    ]


def _ci_ok_step(workflow: dict[str, Any]) -> dict[str, Any]:
    steps = _steps(_jobs(workflow)["ci-ok"])
    assert len(steps) == 1
    return steps[0]


def test_ci_ok_keeps_the_stable_required_check_name(workflow: dict[str, Any]) -> None:
    # Branch protection refers to this name; renaming the job would leave the required
    # check pending forever. `needs` of the other jobs would reorder or block the gate.
    jobs = _jobs(workflow)
    assert jobs["ci-ok"]["name"] == "ci-ok"
    assert [n for n, job in jobs.items() if n != "ci-ok" and "needs" in job] == []


def test_ci_ok_expects_exactly_the_jobs_it_needs(workflow: dict[str, Any]) -> None:
    jobs = _jobs(workflow)
    ci_ok = jobs["ci-ok"]
    assert set(ci_ok["needs"]) == set(jobs) - {"ci-ok"}
    assert ci_ok["if"] == "always()"
    assert _ci_ok_step(workflow)["env"]["EXPECTED_JOBS"] == str(len(ci_ok["needs"]))


def _run_script(
    script: str, directory: Path, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not available")
    path = directory / "script.sh"
    path.write_text(script, encoding="utf-8")
    return subprocess.run(
        [bash, "-e", str(path)],
        env=env,
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )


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
    step = _ci_ok_step(workflow)
    env = {"PATH": "/usr/bin:/bin", **step["env"], "NEEDS_RESULTS": results}
    completed = _run_script(step["run"], tmp_path, env)
    assert (completed.returncode == 0) is passes, completed.stdout + completed.stderr


def _pip_check_step(workflow: dict[str, Any], job: str) -> dict[str, Any]:
    return next(s for s in _steps(_jobs(workflow)[job]) if s["name"] == "Check pip version")


def _installed_pip() -> str:
    return subprocess.run(
        [sys.executable, "-I", "-c", "import pip; print(pip.__version__)"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@pytest.mark.parametrize("job", ["test", "minimal-install"])
def test_pip_check_passes_only_for_exactly_the_pinned_version(
    workflow: dict[str, Any], tmp_path: Path, job: str
) -> None:
    # Run the real line with the current interpreter as the pip under test.
    run = _pip_check_step(workflow, job)["run"]
    base = {"PATH": "/usr/bin:/bin", "PIP_PYTHON": sys.executable}
    installed = _installed_pip()
    assert _run_script(run, tmp_path, {**base, "PIP_VERSION": installed}).returncode == 0
    for other in ("", "0.1", f"{installed}.1", installed.rsplit(".", 1)[0]):
        assert _run_script(run, tmp_path, {**base, "PIP_VERSION": other}).returncode != 0, other


def test_pip_check_ignores_a_pip_package_in_the_working_directory(
    workflow: dict[str, Any], tmp_path: Path
) -> None:
    # Without isolated mode (`-I`) the working directory comes first on sys.path and a
    # fake `pip` there could report any version, including the pinned one.
    run = _pip_check_step(workflow, "test")["run"]
    shadow = tmp_path / "pip"
    shadow.mkdir()
    (shadow / "__init__.py").write_text('__version__ = "99.0"\n', encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "PIP_PYTHON": sys.executable, "PIP_VERSION": "99.0"}
    completed = _run_script(run, tmp_path, env)
    assert completed.returncode != 0, "the check was fooled by a shadowing pip package"


# --- the hash-locked build toolchain -------------------------------------------------


LOCK_FILES = [BUILD_TOOLS / f"requirements-py{TOOLCHAIN_PYTHON}.txt", BUILD_TOOLS / GENERATOR_FILE]


def _in_pins(name: str) -> dict[str, str]:
    lines = [
        line.strip()
        for line in (BUILD_TOOLS / name).read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    pins = [line.split("==") for line in lines]
    assert all(len(pin) == 2 for pin in pins), lines
    return {n: v for n, v in pins}


def _floors() -> dict[str, str]:
    lines = [
        line.strip()
        for line in (BUILD_TOOLS / "floors.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    parsed = [re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)>=(\d+(?:\.\d+)*)", ln) for ln in lines]
    assert all(parsed), lines
    return {m[1]: m[2] for m in parsed if m}


def _exception_problems(text: str) -> list[str]:
    """Pins without a directly preceding comment that names a reason and an upload date."""
    problems: list[str] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*==\d+(?:\.\d+)*", line.strip()):
            problems.append(f"not an exact pin: {line!r}")
            continue
        previous = lines[index - 1] if index else ""
        if not (
            previous.lstrip().startswith("#")
            and re.search(r"\d{4}-\d{2}-\d{2}", previous)
            and re.search(r"floor|required|advisory|security", previous, re.I)
        ):
            problems.append(f"no reason and date comment above: {line!r}")
    return problems


def _parse_lock(text: str) -> tuple[dict[str, str], list[str]]:
    """Return ({name: version}, offending logical lines) for a pip-compile lock file."""
    logical = [
        " ".join(line.split())
        for line in text.replace("\\\n", " ").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    pins: dict[str, str] = {}
    offenders: list[str] = []
    for line in logical:
        match = LOCK_REQUIREMENT.fullmatch(line)
        if match is None:
            offenders.append(line)
        else:
            pins[match["name"].lower()] = match["version"]
    return pins, offenders


@pytest.mark.parametrize("path", LOCK_FILES, ids=lambda p: p.name)
def test_lock_file_has_only_exact_hashed_pins(path: Path) -> None:
    # Anything that is not `name==x.y.z --hash=sha256:...` (URLs, `-e`, index options,
    # unhashed or range pins) lands in the offender list.
    pins, offenders = _parse_lock(path.read_text(encoding="utf-8"))
    assert pins
    assert offenders == []


@pytest.mark.parametrize("path", LOCK_FILES, ids=lambda p: p.name)
def test_lock_file_satisfies_the_floors(path: Path) -> None:
    pins, _ = _parse_lock(path.read_text(encoding="utf-8"))
    below = [
        f"{name}=={pins[name]} < {floor}"
        for name, floor in _floors().items()
        if name in pins and _version_key(pins[name]) < _version_key(floor)
    ]
    assert below == []


def test_toolchain_lock_carries_exactly_the_reviewed_requirements() -> None:
    pins, _ = _parse_lock(LOCK_FILES[0].read_text(encoding="utf-8"))
    wanted = _in_pins("requirements.in")
    assert {name: pins.get(name) for name in wanted} == wanted


def test_generator_lock_carries_pip_tools_and_the_shared_pip_pin() -> None:
    pins, _ = _parse_lock(LOCK_FILES[1].read_text(encoding="utf-8"))
    wanted = _in_pins("lock-tools.in")
    assert wanted["pip"] == PIP_PIN
    assert set(wanted) == {"pip-tools", "pip"}
    assert {name: pins.get(name) for name in wanted} == wanted


def test_floors_file_keeps_every_required_floor() -> None:
    floors = _floors()
    missing = [
        name
        for name, version in REQUIRED_FLOORS.items()
        if name not in floors or _version_key(floors[name]) < _version_key(version)
    ]
    assert missing == []


def test_cooldown_exceptions_are_exact_pins_with_a_reason_and_a_date() -> None:
    text = (BUILD_TOOLS / "cooldown-exceptions.txt").read_text(encoding="utf-8")
    assert _exception_problems(text) == []
    floors = _floors()
    pins = {
        ln.split("==")[0]: ln.split("==")[1]
        for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }
    # An exception exists only because a floor demands that release.
    unjustified = [
        n for n, v in pins.items() if n not in floors or _version_key(v) < _version_key(floors[n])
    ]
    assert unjustified == []


@pytest.mark.parametrize(
    "text",
    [
        "python-discovery==1.9.9\n",
        "# python-discovery 1.9.9\npython-discovery==1.9.9\n",
        "# floor fix, no date\npython-discovery==1.9.9\n",
        "# 2026-11-30\npython-discovery==1.9.9\n",
        "# floor fix 2026-11-30\n\npython-discovery==1.9.9\n",
        "# floor fix 2026-11-30\npython-discovery>=1.9.9\n",
    ],
)
def test_exception_checker_rejects_pins_without_reason_and_date(text: str) -> None:
    assert _exception_problems(text) != []


def test_requirements_in_comment_names_only_the_real_lock_file() -> None:
    text = (BUILD_TOOLS / "requirements.in").read_text(encoding="utf-8")
    assert f"requirements-py{TOOLCHAIN_PYTHON}.txt" in text
    assert "py3.X" not in text


def test_tool_files_are_tied_to_the_toolchain_python() -> None:
    present = sorted(p.name for p in BUILD_TOOLS.glob("*-py*.txt"))
    assert present == sorted([f"requirements-py{TOOLCHAIN_PYTHON}.txt", GENERATOR_FILE])
    headers = [
        f"autogenerated by pip-compile with Python {TOOLCHAIN_PYTHON}"
        in path.read_text(encoding="utf-8")[:300]
        for path in LOCK_FILES
    ]
    assert headers == [True, True]


def test_lock_script_runs_one_pinned_amd64_image_equal_to_the_runtime_base() -> None:
    script = LOCK_SCRIPT.read_text(encoding="utf-8")
    images = re.findall(r"python:[\w.-]+@sha256:[0-9a-f]{64}", script)
    assert [i.split("@")[1] for i in images] == [RUNTIME_DIGEST]
    assert images[0].startswith(f"python:{TOOLCHAIN_PYTHON}-slim@")
    assert "--platform linux/amd64" in script
    assert "set -euo pipefail" in script


def test_lock_script_installs_the_generator_from_its_hash_lock() -> None:
    script = LOCK_SCRIPT.read_text(encoding="utf-8")
    logical = [" ".join(ln.split()) for ln in re.sub(r"\\\n", " ", script).splitlines()]
    installs = [ln for ln in logical if "pip install" in ln]
    hashed = f"/tmp/lock/bin/python -I -m pip install --quiet --no-cache-dir {INSTALL_FLAGS}"
    assert hashed + f" -r {GENERATOR_FILE}" in installs
    # The only unhashed install is the one-off bootstrap of the pinned pip-tools.
    unhashed = [ln for ln in installs if "--require-hashes" not in ln]
    assert len(unhashed) == 1
    tools = _in_pins("lock-tools.in")
    assert unhashed[0].endswith(f"pip-tools=={tools['pip-tools']} pip=={tools['pip']}")
    branch = script.index('if [ "${MODE}" = bootstrap ]')
    assert branch < script.index("pip-tools==", branch) < script.index("else", branch)


def test_lock_script_applies_the_cooldown_in_both_passes_and_audits_it() -> None:
    script = LOCK_SCRIPT.read_text(encoding="utf-8")
    assert re.search(r'^COOLDOWN_CUTOFF="\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"$', script, re.M)
    assert '--pip-args "--uploaded-prior-to ${COOLDOWN_CUTOFF}"' in script
    assert "-c floors.txt" in script
    assert "-c cooldown-exceptions.txt" in script
    assert "cooldown audit failed" in script


def test_lock_script_refuses_a_cutoff_younger_than_seven_days() -> None:
    script = LOCK_SCRIPT.read_text(encoding="utf-8")
    check = script.index("timedelta(days=7)")
    assert "it must be at least 7 days" in script
    assert check < script.index("python -m venv")  # fails before any resolution


def test_lock_script_audits_upload_times_of_every_locked_hash() -> None:
    script = LOCK_SCRIPT.read_text(encoding="utf-8")
    assert "upload_time_iso_8601" in script
    assert "uploaded > cutoff" in script
    assert "if name in excepted:" in script
    assert "https://pypi.org/pypi/" in script


def test_lock_script_canonicalises_names_and_accepts_foreign_exceptions() -> None:
    script = LOCK_SCRIPT.read_text(encoding="utf-8")
    assert script.count('re.sub(r"[-_.]+", "-", name).lower()') == 2
    assert "if n in locked and locked[n] != v" in script
    assert "not in the lock" in script


def test_lock_script_writes_pip_txt_from_the_generator_lock() -> None:
    script = LOCK_SCRIPT.read_text(encoding="utf-8")
    assert 'open("lock-tools-py3.13.txt")' in script
    assert 'open("pip.txt", "w")' in script


def test_ci_toolchain_step_uses_the_toolchain_python_literal(workflow: dict[str, Any]) -> None:
    step = next(s for s in _steps(_jobs(workflow)["test"]) if s.get("id") == "toolchain")
    assert step["with"]["python-version"] == TOOLCHAIN_PYTHON
    assert step["with"]["update-environment"] is False


def test_install_sites_share_one_flag_set() -> None:
    ci = WORKFLOW.read_text(encoding="utf-8")
    docker = DOCKERFILE.read_text(encoding="utf-8")
    ci_flags = re.findall(r"pip install (.*?) -r ", ci)
    docker_flags = re.findall(r"pip install --no-cache-dir (.*?) -r ", docker)
    # CI: pip upgrade and toolchain in `test`, pip upgrade in `minimal-install`.
    assert ci_flags == [INSTALL_FLAGS] * 3
    # Docker: pip and toolchain in the builder, pip in the runtime stage.
    assert docker_flags == [INSTALL_FLAGS] * 3


def _pip_block(text: str) -> tuple[str, set[str]]:
    match = re.search(
        r"^pip==(\S+) \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)", text, re.MULTILINE
    )
    assert match, "no pip block"
    return match[1], set(re.findall(r"sha256:([0-9a-f]{64})", match[2]))


def test_pip_txt_equals_the_pip_block_of_the_generator_lock() -> None:
    generator = (BUILD_TOOLS / GENERATOR_FILE).read_text(encoding="utf-8")
    pip_txt = (BUILD_TOOLS / "pip.txt").read_text(encoding="utf-8")
    version, hashes = _pip_block(generator)
    assert (version, hashes) == _pip_block(pip_txt)
    assert version == PIP_PIN
    assert hashes
    pins, offenders = _parse_lock(pip_txt)
    assert pins == {"pip": PIP_PIN}
    assert offenders == []


@pytest.mark.parametrize(
    "line",
    [
        "requests>=2.0 --hash=sha256:" + "a" * 64,
        "requests==2.0",
        "requests==2.0 --hash=sha256:abc",
        "requests @ https://example.invalid/r.whl",
        "git+https://example.invalid/r.git",
        "-e .",
        "--extra-index-url https://example.invalid/simple",
        "--index-url https://example.invalid/simple",
        "--find-links https://example.invalid",
        "--trusted-host example.invalid",
    ],
)
def test_lock_parser_flags_everything_but_hashed_exact_pins(line: str) -> None:
    assert _parse_lock(line + "\n")[1] == [line]
    good = "requests==2.0 \\\n    --hash=sha256:" + "a" * 64 + " \\\n    --hash=sha256:" + "b" * 64
    assert _parse_lock(good + "\n    # via x\n") == ({"requests": "2.0"}, [])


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


def test_codeowners_covers_the_workflows_and_their_guard_test() -> None:
    rules = [
        line.split()
        for line in CODEOWNERS.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    covered = {rule[0] for rule in rules if rule[1:]}
    assert {
        "/.github/",
        "/tests/test_ci_workflow.py",
        "/build-tools/",
        "/scripts/lock-build-tools.sh",
    } <= covered
    assert [rule for rule in rules if not all(o.startswith("@") for o in rule[1:])] == []

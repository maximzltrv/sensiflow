"""Guard: the package must not start subprocesses or shell commands.

Compensating control for anyio advisory GHSA-g36m-r6gw-cj73 (`anyio.run_process()` and
`anyio.open_process()` pass a single path-like command to the shell; no patched release).
Remove the anyio part when a patched anyio is locked. The general rule (no `subprocess`,
no shell or process helpers) stays: the library only reads catalogs and files.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).parent.parent / "src" / "sensiflow"
FORBIDDEN = (
    "subprocess",
    "anyio.run_process",
    "anyio.open_process",
    "anyio.to_process",
    "asyncio.create_subprocess_shell",
    "asyncio.create_subprocess_exec",
    "os.system",
    "os.popen",
)


def _is_forbidden(qualified: str) -> bool:
    return any(qualified == name or qualified.startswith(name + ".") for name in FORBIDDEN)


def _qualified(node: ast.expr, aliases: dict[str, str]) -> str | None:
    """Resolve `a.b.c` through import aliases to its dotted module path, if it is one."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    base = aliases.get(node.id, node.id)
    return ".".join([base, *reversed(parts)])


def violations(source: str) -> list[str]:
    """Forbidden imports and references in one module's source."""
    tree = ast.parse(source)
    aliases: dict[str, str] = {}
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]] = (
                    item.name if item.asname else item.name.split(".")[0]
                )
                if _is_forbidden(item.name):
                    found.append(f"import {item.name}")
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            if _is_forbidden(node.module):
                found.append(f"from {node.module} import ...")
            for item in node.names:
                qualified = f"{node.module}.{item.name}"
                aliases[item.asname or item.name] = qualified
                if _is_forbidden(qualified):
                    found.append(f"from {node.module} import {item.name}")
        elif isinstance(node, ast.Attribute):
            dotted = _qualified(node, aliases)
            if dotted and _is_forbidden(dotted):
                found.append(f"reference {dotted}")
    return found


def test_the_package_starts_no_subprocesses() -> None:
    files = sorted(SRC.rglob("*.py"))
    assert files
    offenders = {
        str(path.relative_to(SRC)): hits
        for path in files
        if (hits := violations(path.read_text(encoding="utf-8")))
    }
    assert offenders == {}


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess\n",
        "import subprocess.x\n",
        "from subprocess import run\n",
        "import anyio\nanyio.run_process(['x'])\n",
        "import anyio as a\na.open_process('x')\n",
        "from anyio import run_process\n",
        "from anyio import to_process\n",
        "import anyio.to_process\n",
        "from anyio.to_process import run_sync\n",
        "import asyncio\nasyncio.create_subprocess_shell('x')\n",
        "from asyncio import create_subprocess_exec\n",
        "import os\nos.system('x')\n",
        "import os as o\no.popen('x')\n",
        "from os import system\n",
    ],
)
def test_the_checker_flags_process_apis(source: str) -> None:
    assert violations(source) != []


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.environ.get('X')\n",
        "import asyncio\nasyncio.sleep(1)\n",
        "import anyio\nanyio.sleep(1)\n",
        "from pathlib import Path\n",
    ],
)
def test_the_checker_accepts_harmless_code(source: str) -> None:
    assert violations(source) == []

#!/usr/bin/env bash
# Regenerate build-tools/requirements-py3.X.txt (hash-locked Poetry toolchain).
#
# The lock is specific to the platform and the Python minor version, so each file is
# compiled inside the official python:3.X-slim Linux image, never on the host.
# pip-tools exists only inside that throwaway container; it is not a project
# dependency and is installed nowhere else.
#
# Usage: scripts/lock-build-tools.sh
# Keep the version list below equal to the Python classifiers in pyproject.toml (a test checks it).
# Bump an image digest or PIP_TOOLS deliberately and review the resulting diff.
set -euo pipefail

PIP_TOOLS="7.7.0"

image_for() {
    case "$1" in
        3.10) echo "python:3.10-slim@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d" ;;
        3.11) echo "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34" ;;
        3.12) echo "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016" ;;
        3.13) echo "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7" ;;
        *) echo "no image for Python $1" >&2; return 1 ;;
    esac
}

cd "$(git rev-parse --show-toplevel)"

for version in 3.10 3.11 3.12 3.13; do
    echo "locking for Python ${version}" >&2
    docker run --rm --user "$(id -u):$(id -g)" \
        -v "${PWD}/build-tools:/work" -w /work \
        -e HOME=/tmp -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
        "$(image_for "${version}")" \
        sh -euc "
            python -m venv /tmp/lock
            /tmp/lock/bin/python -m pip install --quiet --no-cache-dir pip-tools==${PIP_TOOLS}
            /tmp/lock/bin/python -m pip --version >&2
            /tmp/lock/bin/pip-compile --generate-hashes --strip-extras --no-emit-index-url \
                --output-file requirements-py${version}.txt requirements.in
        "
done

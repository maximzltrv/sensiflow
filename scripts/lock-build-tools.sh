#!/usr/bin/env bash
# Regenerate the hash-locked build toolchain in build-tools/:
#   lock-tools-py3.13.txt     the lock generator (pip-tools and pip)
#   requirements-py3.13.txt   Poetry and its plugin, used by CI and the Docker builder
#   pip.txt                   the pip pin with hashes (copy of the pip block of the
#                             generator lock), installed before everything else
#
# Everything runs in one throwaway linux/amd64 python:3.13-slim container (the lock is
# specific to platform and Python minor version), never on the host. The generator is
# installed from its own hash-locked file; pip-tools is not a project dependency.
#
# Cooldown: pass 1 resolves with `--uploaded-prior-to` (releases newer than the cutoff
# are ignored). Pass 2 resolves with hashes, constrained to the pass 1 pins plus
# floors.txt, with cooldown-exceptions.txt replacing the pins of the named packages.
# A cooled pin below a floor without an exception fails the run, and so does a locked
# hash that belongs to a file uploaded after the cutoff (except for excepted pins). The
# run also fails when the cutoff is less than 7 days in the past. Move COOLDOWN_CUTOFF
# forward deliberately when you re-lock; keep it at least 7 days in the past.
#
# Usage:  scripts/lock-build-tools.sh              regenerate both lock files
#         scripts/lock-build-tools.sh bootstrap    one-off: install pip-tools==7.7.0
#                                                  WITHOUT hashes to create the first
#                                                  lock-tools-py3.13.txt; a later normal
#                                                  run must produce an empty diff.
set -euo pipefail

IMAGE="python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
COOLDOWN_CUTOFF="2026-11-26T12:00:00Z"
MODE="${1:-lock}"

cd "$(git rev-parse --show-toplevel)"

docker run --rm -i --platform linux/amd64 --user "$(id -u):$(id -g)" \
    -v "${PWD}/build-tools:/work" -w /work \
    -e HOME=/tmp -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
    -e "COOLDOWN_CUTOFF=${COOLDOWN_CUTOFF}" -e "MODE=${MODE}" \
    "${IMAGE}" sh -eu <<'INNER'
python -I - <<'PY'
import datetime
import os

cutoff = datetime.datetime.fromisoformat(os.environ["COOLDOWN_CUTOFF"])
age = datetime.datetime.now(datetime.timezone.utc) - cutoff
if age < datetime.timedelta(days=7):
    raise SystemExit(f"COOLDOWN_CUTOFF is only {age} in the past; it must be at least 7 days")
PY
python -m venv /tmp/lock
if [ "${MODE}" = bootstrap ]; then
    /tmp/lock/bin/python -I -m pip install --quiet --no-cache-dir \
        --uploaded-prior-to "${COOLDOWN_CUTOFF}" pip-tools==7.7.0 pip==26.3
else
    /tmp/lock/bin/python -I -m pip install --quiet --no-cache-dir \
        --require-hashes --no-deps --only-binary :all: -r lock-tools-py3.13.txt
fi
/tmp/lock/bin/python -I -m pip --version >&2

lock() {
    source_file="$1"
    output_file="$2"
    /tmp/lock/bin/pip-compile --quiet --strip-extras --no-emit-index-url --allow-unsafe \
        --no-header --no-annotate --pip-args "--uploaded-prior-to ${COOLDOWN_CUTOFF}" \
        --output-file /tmp/cooled.txt "${source_file}"
    python -I - <<'PY'
import re


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


excepted = {
    canonical(line.split("==")[0].strip())
    for line in open("cooldown-exceptions.txt")
    if line.strip() and not line.lstrip().startswith("#")
}
with open("/tmp/cooled.txt") as src, open("/tmp/cooled-constraints.txt", "w") as dst:
    for line in src:
        name = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", line)
        if line.strip() and not line.startswith("#") and name:
            if canonical(name.group(0)) in excepted:
                continue
        dst.write(line)
PY
    /tmp/lock/bin/pip-compile --quiet --generate-hashes --strip-extras --no-emit-index-url \
        --allow-unsafe -c /tmp/cooled-constraints.txt -c floors.txt \
        -c cooldown-exceptions.txt --output-file "${output_file}" "${source_file}"
    python -I - "${output_file}" <<'PY'
import datetime
import json
import os
import re
import sys
import urllib.request


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(path):
    found = {}
    for line in open(path):
        match = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)", line)
        if match:
            found[canonical(match[1])] = match[2]
    return found


def hashes(path):
    text = open(path).read().replace("\\\n", " ")
    found = {}
    for line in text.splitlines():
        match = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)(.*)", line)
        if match:
            found[canonical(match[1])] = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", match[3]))
    return found


cooled = pins("/tmp/cooled.txt")
excepted = pins("cooldown-exceptions.txt")
locked = pins(sys.argv[1])
problems = [
    f"{name}=={version}: not the cooled pin {cooled.get(name)}"
    for name, version in locked.items()
    if name not in excepted and cooled.get(name) != version
]
problems += [
    f"exception {n}=={v} not in the lock"
    for n, v in excepted.items()
    if n in locked and locked[n] != v
]
cutoff = datetime.datetime.fromisoformat(os.environ["COOLDOWN_CUTOFF"])
for name, digests in hashes(sys.argv[1]).items():
    if name in excepted:
        continue
    url = f"https://pypi.org/pypi/{name}/{locked[name]}/json"
    with urllib.request.urlopen(url, timeout=60) as response:
        files = json.load(response)["urls"]
    for entry in files:
        uploaded = datetime.datetime.fromisoformat(entry["upload_time_iso_8601"])
        if entry["digests"]["sha256"] in digests and uploaded > cutoff:
            problems.append(f"{name}=={locked[name]}: {entry['filename']} uploaded {uploaded}")
if problems:
    raise SystemExit("cooldown audit failed:\n" + "\n".join(problems))
PY
}

lock lock-tools.in lock-tools-py3.13.txt
lock requirements.in requirements-py3.13.txt

python -I - <<'PY'
import re

text = open("lock-tools-py3.13.txt").read()
block = re.search(r"^pip==\S+ \\\n(?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+", text, re.M)
if block is None:
    raise SystemExit("no pip block in lock-tools-py3.13.txt")
with open("pip.txt", "w") as out:
    out.write("# Copy of the pip block of lock-tools-py3.13.txt (scripts/lock-build-tools.sh).\n")
    out.write(block.group(0))
PY
INNER

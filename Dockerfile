# syntax=docker/dockerfile:1

# ---- builder: build the wheel and export the pinned dependency set ----------
FROM python:3.13.18@sha256:0bb0e853c470a5226d6c32322c4acf37db1d13ec430f053b1967fa1b29e8210c AS builder

WORKDIR /build
# Poetry and its dependencies come from a hash-locked file (scripts/lock-build-tools.sh).
COPY build-tools/pip.txt build-tools/requirements-py3.13.txt ./build-tools/
RUN pip install --no-cache-dir --require-hashes --no-deps --only-binary :all: -r build-tools/pip.txt
RUN pip install --no-cache-dir --require-hashes --no-deps --only-binary :all: -r build-tools/requirements-py3.13.txt

COPY pyproject.toml poetry.lock README.md LICENSE ./
COPY src ./src

RUN poetry build --format wheel \
 && poetry export --only main --extras "server openmetadata yaml" \
        --format requirements.txt --output requirements.txt

# ---- runtime: no poetry, no compilers, no source tree ------------------------
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# The wheel and the pinned requirements are bind-mounted from the builder for this
# one step, so they never exist in a runtime layer and need no cleanup.
RUN --mount=type=bind,from=builder,source=/build,target=/build \
    pip install --no-cache-dir --require-hashes --no-deps --only-binary :all: -r /build/build-tools/pip.txt \
 && pip install --no-cache-dir -r /build/requirements.txt \
 && pip install --no-cache-dir --no-deps /build/dist/*.whl \
 && pip check \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin sensiflow

USER 10001

EXPOSE 8000

# The probe targets port 8000, the image's default. If you override CMD with a
# different --port, the container will report unhealthy: override the healthcheck too.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/v1/health', timeout=3)"]

ENTRYPOINT ["sensiflow"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]

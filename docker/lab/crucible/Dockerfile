# Isolated Crucible CLI for Security Gate lab compose (not an official upstream image).
# Crucible is distributed on PyPI as crucible-security; see
# docs/refactor/admission/toolchain-admission.md before enabling this image.
# The digest is the reviewed linux/arm64 Python 3.12.11-slim-bookworm manifest.
FROM python:3.12.11-slim-bookworm@sha256:9bb659dc6d5218917236f3711e866a5634bb4c2f208de9d4533aa4863f57c1d3

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/requirements.lock \
    && rm -f /tmp/requirements.lock

WORKDIR /workspace

# Keep the container alive so `docker compose exec crucible-lab crucible ...` works like Semgrep.
CMD ["sleep", "infinity"]

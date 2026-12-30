# Fetching and static scanning. Never executes the target.
ARG RUST_IMAGE PYTHON_IMAGE
FROM ${RUST_IMAGE} AS rust
FROM ${PYTHON_IMAGE}
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt /tmp/requirements.txt
RUN --mount=type=secret,id=ca,target=/run/ca.crt \
    if [ -s /run/ca.crt ]; then export PIP_CERT=/run/ca.crt; fi; \
    pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/requirements.txt
COPY bin/ /usr/local/bin/
USER 65532:65532

# The image untrusted code runs in. Holds toolchains and nothing private.
ARG RUST_IMAGE NODEJS_IMAGE
FROM ${NODEJS_IMAGE} AS nodejs
FROM ${RUST_IMAGE}
ARG NIGHTLY=nightly-2026-12-10
RUN --mount=type=secret,id=ca,target=/run/ca.crt \
    if [ -s /run/ca.crt ]; then export SSL_CERT_FILE=/run/ca.crt CARGO_HTTP_CAINFO=/run/ca.crt; fi; \
    rustup component add clippy && \
    rustup toolchain install $NIGHTLY --profile minimal --component miri,rust-src && \
    MIRI_SYSROOT=/opt/miri-sysroot cargo +$NIGHTLY miri setup && \
    chmod -R a+rX /opt/miri-sysroot /usr/local/rustup && rm -rf /usr/local/cargo/registry
COPY --from=nodejs /usr/local/bin/node /usr/local/bin/node
ENV MIRI_TOOLCHAIN=$NIGHTLY MIRI_SYSROOT=/opt/miri-sysroot
USER 65532:65532

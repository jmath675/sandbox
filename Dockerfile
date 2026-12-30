# docker build --target gateway -t gateway . ; docker build --target agent -t agent .
FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p gateway-server -p conformance --bins \
    && mkdir /out && cp target/release/gateway target/release/demo-agent /out/

FROM gcr.io/distroless/cc-debian13:nonroot AS gateway
COPY --from=build /out/gateway /gateway
ENTRYPOINT ["/gateway"]

FROM gcr.io/distroless/cc-debian13:nonroot AS agent
COPY --from=build /out/demo-agent /demo-agent
ENTRYPOINT ["/demo-agent"]

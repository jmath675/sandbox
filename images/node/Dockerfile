# kind node + gVisor + our capture tool. Context: the prepared .cache/ctx/node.
ARG GO_IMAGE NODE_IMAGE
FROM ${GO_IMAGE} AS build
COPY labnet /src
WORKDIR /src
RUN CGO_ENABLED=0 GOFLAGS=-mod=mod GOPROXY=off go build -trimpath -ldflags=-s -o /labnet .

FROM scratch AS sinkhole
COPY --from=build /labnet /labnet
USER 65532:65532
ENTRYPOINT ["/labnet"]

FROM ${NODE_IMAGE} AS node
COPY gvisor/ /usr/local/bin/
COPY --from=build /labnet /usr/local/bin/labnet
COPY runsc.toml /etc/containerd/runsc.toml
COPY audit-policy.yaml /etc/kubernetes/audit/policy.yaml
RUN chmod 600 /etc/systemd/system/kubelet.service.d/*.conf /etc/systemd/system/kubelet.service 2>/dev/null || true

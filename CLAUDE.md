# Where to find things

| Question | File |
|---|---|
| Which architecture, benchmarks, behaviour, crate layout | `README.md` |
| Open problems and test gaps, numbered | `docs/audit.md` |
| Linkerd, Istio, AWS setup, live test results | `docs/kubernetes.md` |
| How AWS, Google and Azure do service-to-service calls | `docs/cloud-native.md` |
| mTLS, PKI, DLL packaging, gRPC wire format | `docs/secure-networking.md` |

Search these before researching again. Add new results to the matching file, with a source link, the date and
whether it was tested. Keep downloads and scratch work out of the repository.

`README.md`, `docs/kubernetes.md` and `docs/secure-networking.md` are written for the owner: change them only
when asked or when they become wrong.

# Checks

- `cargo test --workspace` (126 tests)
- `deploy/test/verify.sh` needs a cluster; read finding 4 in `docs/audit.md` first
- Test strength: `cargo mutants -p gateway-core -p transcode-layer --test-package conformance --test-package transcode-layer --test-package gateway-core`

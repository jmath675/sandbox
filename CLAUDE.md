# Where to find things

| Question | File |
|---|---|
| Which architecture, benchmarks, behaviour, crate layout | `README.md` |
| How to write a router and add an endpoint, step by step | `setup.md` |
| Audit findings, what was fixed, what is open | `docs/audit.md` |
| Linkerd, Istio, AWS setup, live test results | `docs/kubernetes.md` |
| How AWS, Google and Azure do service-to-service calls | `docs/cloud-native.md` |
| mTLS, PKI, DLL packaging, gRPC wire format | `docs/secure-networking.md` |

Search these before researching again. Add new results to the matching file, with a source link, the date and
whether it was tested. Keep downloads and scratch work out of the repository.

`README.md`, `setup.md`, `docs/kubernetes.md` and `docs/secure-networking.md` are written for the owner: change them only
when asked or when they become wrong.

# Checks

- `cargo test --workspace` (140 tests; `.github/workflows/test.yml` runs them on every push)
- `deploy/test/verify.sh` needs a cluster. It creates and deletes the namespace `mesh-test-outside`
- Test strength: `cargo mutants -p gateway-core -p transcode-layer --test-package conformance --test-package transcode-layer --test-package gateway-core`

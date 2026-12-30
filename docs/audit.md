# Code and test audit, 30 December 2026

Method: the `ponytail-audit` checklist from
[DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) (commit `c018488`), applied to commit
`b470f99`. Every finding was reproduced unless it says otherwise.

## Status, 30 December 2026

Fixed in commit `c1394ef`: 1 to 13 and 15. For 14, the owner decided to keep the prototypes: this is a
sandbox, and work on `secure-proxy` will continue.
The findings below describe the code before the fixes.

| Finding | How the fix was checked |
|---|---|
| 1 | 256 clients with the worst 249 KB body: peak 142 MB, all 200. Bodies over the limit: 413 at 7 MB |
| 2 | Added to both ignore files |
| 3, 9 | Live cluster: another PKI folder is refused; an issuer with 10 days left is renewed under the same root |
| 4, 8 | Live cluster: 5 of 5 checks pass, and an unrelated namespace `outside` survives. Not run on AWS |
| 5 | A stalled upload gets 408 after 10 seconds |
| 6, 7, 12 | New tests, 140 in total. The gateway's tests now catch 118 of 135 deliberate bugs (87%, was 79%) |
| 10 | Rolling restarts at about 80 requests/s: 0 of 2,226 failed, against 9 timeouts without the pause |
| 11 | `.github/workflows/test.yml` |

`deploy/linkerd/install.sh` also ran from start to finish for the first time, on Kubernetes 1.36 without the
high-availability option.

Unexplained: one overloaded test round (about 15,000 connections in 26 seconds) returned 57 responses with
status 403 from a namespace without a mesh, on a cluster that also ran Linkerd. Three later rounds did not.

**What this repo does:** it puts an HTTP/JSON API in front of a gRPC agent, and deploys both to Kubernetes
behind a service mesh. Load assumed: a public endpoint with many clients at once.

**Verdict:** the main paths are correct and tested. Fix 1 to 4 before anyone else uses it.

| Check | Result |
|---|---|
| Tests | 126 of 126 pass |
| Deliberate bugs caught by tests (`cargo mutants`) | 158 of 202 (78%). Gateway 104/131, A and C 34/41, secure-proxy 20/30 |
| Known vulnerabilities (`cargo audit`) | None in 198 dependencies. `chrono` is unmaintained; it comes in through `pbjson-types` |
| Lint | Clippy: only generated code. ShellCheck: nothing that matters |

## Must fix

1. **A few requests can crash the gateway** (`crates/gateway-server/src/main.rs`, `deploy/base/gateway.yaml`)
   - **What this is:** the gateway accepts bodies up to 2 MB and is deployed with a 128 MB memory limit.
   - **Problem:** a 2 MB body of many empty strings grows to about 40 MB in memory. Four at once peaked at
     161 MB, sixteen at 587 MB. Kubernetes kills the pod at 128 MB. No login is needed.
   - **Fix:** `max_body_bytes(256 * 1024)`, a `GlobalConcurrencyLimitLayer::new(16)` around the API, and a
     256 MB limit. Measured with 256 clients: peak 171 MB, no errors. A limit of 64 was not enough (508 MB).
     Sixteen slow calls would then make others wait, so raise it together with memory.
   - **If we skip it:** one client can keep every gateway pod restarting.
2. **The mesh's root key can be committed by accident** (`.gitignore`, `.dockerignore`)
   - **What this is:** `deploy/linkerd/install.sh` writes `linkerd-pki/ca.key` in the current folder.
   - **Problem:** neither file ignores it, so `git add -A` commits it and `docker build` copies it.
   - **Fix:** add `linkerd-pki` to both files.
   - **If we skip it:** whoever has the key can create any identity in the mesh.
3. **Running the Linkerd installer from another folder replaces the root certificate** (`deploy/linkerd/install.sh`)
   - **What this is:** the script reuses `./linkerd-pki` if it exists, otherwise it creates a new one.
   - **Problem:** two runs from two folders gave two different roots. The second run upgrades the live mesh to
     a root that running pods do not trust. The break in a live mesh was not reproduced.
   - **Fix:** stop with an error if the cluster already has `linkerd-identity-trust-roots` and no local PKI is found.
   - **If we skip it:** a routine upgrade can stop all traffic between services.
4. **`verify.sh` deletes any namespace called `outside`** (`deploy/test/verify.sh:16`)
   - **What this is:** the test cleans up at the start and end.
   - **Problem:** it deletes the namespace by a common name, without checking that it made it.
   - **Fix:** rename it to `mesh-test-outside` here and in `clients.yaml`.
   - **If we skip it:** a test can delete someone's real workloads.

## Should fix

5. **Stalled uploads are never closed** (`crates/gateway-core/src/request.rs`, `read_json_body`)
   - **What this is:** the 10-second timeout covers only the call to the agent.
   - **Problem:** a client that sends one byte of a 100-byte body was still connected after 25 seconds. It also
     delayed shutdown for more than 8 seconds.
   - **Fix:** put a `tokio::time::timeout` around reading the body, and answer 408.
   - **If we skip it:** idle connections pile up. With fix 1 they would also use up the 16 slots, so do both.
6. **Two RPCs on the same path are accepted silently** (`crates/transcode-layer/src/lib.rs`, `layer`)
   - **What this is:** the layer builds its route table at startup.
   - **Problem:** `get: "/x/{id}"` and `get: "/x/{b}"` on two RPCs start without error, and only the first can
     ever be called. Architecture C rejects the same proto.
   - **Fix:** after sorting, return a `BuildError` if two neighbours have the same verb and segments.
   - **If we skip it:** a new RPC looks deployed but its calls go to another one.
7. **Risky behaviour has no test** (`crates/conformance`)
   - **What this is:** the 44 deliberate bugs that no test noticed. Most are harmless; these are not.
   - **Problem:** tests still pass if a custom `forward_headers` list is ignored, `max_body_bytes` is
     ignored, requests with a `Content-Length` header are refused, `UNKNOWN` from the agent becomes 503,
     `grpc-timeout` is sent on streams, or bad path variables are accepted at startup. Also untested, though
     it works today: the path must win over an `id` in the body.
   - **Fix:** one short test for each, in `arch_b_mounting.rs`.
   - **If we skip it:** a later edit can break header filtering or real clients while the tests stay green.
8. **`verify.sh` does not work on AWS, and can stop halfway** (`deploy/test/`)
   - **What this is:** the script that checks a deployed mesh.
   - **Problem:** its test pods use the image `gateway:dev`, which exists only on a local cluster (found by
     reading, not run on AWS). When calls fail, it prints one FAIL and exits without the other checks.
   - **Fix:** read the image from the `gateway` deployment, and add `|| true` to the `served=` line.
   - **If we skip it:** the AWS setup has no working check.
9. **The issuer certificate has no renewal step** (`deploy/linkerd/install.sh`)
   - **What this is:** outside AWS, the issuer certificate lasts one year.
   - **Problem:** running the script again reuses the old one. If creating it was interrupted, a rerun never
     finishes the job, because only `ca.crt` is checked.
   - **Fix:** check `issuer.crt` separately, so deleting `issuer.*` and rerunning renews it.
   - **If we skip it:** after a year, services stop being able to connect.
10. **Deployments may drop a few requests** (`deploy/base/gateway.yaml`)
    - **What this is:** on update, Kubernetes tells the old pod to stop and the load balancer to forget it.
    - **Problem:** the gateway stops accepting at once, while the load balancer may still send to it. Not tested.
    - **Fix:** `lifecycle: {preStop: {sleep: {seconds: 10}}}`.
    - **If we skip it:** short bursts of errors on each release.
11. **Nothing runs the tests automatically** (no `.github` folder)
    - **What this is:** the 126 tests run only when someone remembers.
    - **Problem:** a push that breaks them goes unnoticed.
    - **Fix:** one GitHub Actions job running `cargo test --workspace --locked`.
    - **If we skip it:** the tests protect less over time.

## Nice to have

12. **A mistyped path parameter fails per request, not at startup** (`transcode-layer`, `method`)
    - **What this is:** `method()` attaches one RPC to an axum route.
    - **Problem:** mounting `GetAgent` on `/a/{id}` starts, then every call returns 400 `unknown parameter "id"`.
      Likewise `{f}` naming a whole message is accepted.
    - **Fix:** reject message fields in `check_path`. The axum path is not visible to the layer, so document that.
    - **If we skip it:** the mistake shows up on the first call instead.
13. **Unused code** (`transcode-layer`, `gateway-core`)
    - **What this is:** `emit_default_fields` and `max_message_bytes` have no caller; `gateway-core` lists `serde` but does not use it.
    - **Problem:** untested options must still be maintained.
    - **Fix:** delete them until someone needs them.
    - **If we skip it:** nothing breaks.
14. **Prototypes that were not chosen are still built** (`typed-handler`, `gateway-codegen`, `generated-gateway`, `secure-proxy`)
    - **What this is:** architectures A and C, and the mTLS wrapper that a mesh replaces.
    - **Problem:** about 1,900 lines to build and update. The README's comparison and benchmark depend on A and C.
    - **Fix:** the owner's decision. A is still the faster choice for large responses.
    - **If we skip it:** slower builds, more dependencies.
15. **Dead reference** (`deploy/aws/terraform/main.tf`)
    - **What this is:** a comment says "see README for its source"; the README does not say.
    - **Problem:** nobody can tell where to update the policy from.
    - **Fix:** link [the upstream file](https://raw.githubusercontent.com/kubernetes-sigs/aws-load-balancer-controller/main/docs/install/iam_policy.json).
    - **If we skip it:** the policy goes stale.

**Lean:** about -20 lines and -1 dependency now; about -1,900 lines if 14 is accepted.

**Not checked:** anything on real AWS, the meshes (last verified live on 28 December), Windows and macOS.

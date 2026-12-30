# sandbox: supply-chain audit lab

Check a Rust crate, agent skill or GitHub repo **before** you adopt it. The lab builds and runs it in a
disposable Kubernetes sandbox with a fake internet, records every network request it attempts, scans it
for vulnerabilities, and writes a report.

```
./audit up                                       # build images, start the cluster, prove it is isolated
./audit crate smallvec@1.6.0                     # crates.io (leave out @version for the latest)
./audit skill anthropics/skills@main skills/pdf  # one skill's folder inside a repo
./audit repo owner/repo@v1.2.3                   # any repo; non-Rust ones need --cmd to run something
./audit crate ./path/to/crate                    # local code works for all three
./audit selftest                                 # run the deliberately bad fixtures and check they are caught
./audit harden                                   # scan the lab's own cluster and images
./audit down                                     # delete the cluster and images
```

## Reading the result

| Verdict | Meaning | Exit code |
|---|---|---|
| **FAIL** | It sent a planted secret, made a network request while building, or has a high or critical advisory | 2 |
| **REVIEW** | Something needs a person to look at it, or part of the audit did not complete | 1 |
| **NO FINDINGS** | Nothing was found. **This does not mean safe**, see [limits](docs/threat-model.md#what-it-can-miss) | 0 |

Exit code 3 means the lab itself failed. Reports are in `reports/<target>/<version>/`: start with
`report.md`; the packet captures, sinkhole log and output of each phase are next to it.

## How it works

1. **Fetch** (network, runs nothing). Downloads by checksum or commit, vendors dependencies, and removes
   Cargo config files that could make Cargo run programs.
2. **Scan** (no network). cargo-audit, cargo-deny, osv-scanner, gitleaks, semgrep, zizmor, and our own checks
   for build scripts, look-alike names, published code that differs from git, and hidden instructions.
3. **Detonate** (fake network only). Builds, tests and runs it under gVisor, once as a desktop and once as CI.
   Dependencies are already there, so the expected number of network requests is **zero**.
4. **Report.**

Fake AWS, GitHub, SSH and crates.io credentials are planted in the sandbox. If any leaves, even encoded,
split up or hidden in DNS names, the target fails.

## Requirements

A Linux x86-64 machine with Docker, Python 3.12+, about 4 CPUs, 8 GB of memory and 25 GB of disk. Use a
**dedicated VM**, not your everyday machine: the sandbox shares its host's kernel. Everything else is
downloaded and checked against `tools.lock`. Behind a proxy that intercepts TLS, set `HTTPS_PROXY` and
`AUDIT_EXTRA_CA=/path/to/ca.crt`. If gVisor pods fail with an OOM score error, see `dev/compat-shim.sh`.

## Hardening your own setup

- **Rust projects:** copy `templates/rust/`. It has a strict `deny.toml` and a CI workflow with pinned actions.
  Commit `Cargo.lock`, build with `--locked`, and wait about a week before taking brand-new releases.
- **Claude Code:** merge `templates/agent/settings.json` into `~/.claude/settings.json` and adjust
  the allowed domains. It hides credentials, requires the Bash sandbox, and stops skills running commands
  as they load. The sandbox needs macOS, Linux or WSL2 (`bubblewrap` and `socat` on the last two).
- **Installed skills:** after an audit, record it with
  `./audit verify-skills --add reports/<skill>/<commit>/report.json`. After that, `./audit verify-skills`
  reports any installed skill that was never audited or has changed since.

## Development

`python3 -m unittest discover tests` and `(cd images/labnet && go test ./...)` need no cluster.
**`fixtures/` is deliberately vulnerable or malicious-looking code.** It is harmless by construction (it
reads only the lab's marker file and contacts only reserved addresses), but do not copy from it.

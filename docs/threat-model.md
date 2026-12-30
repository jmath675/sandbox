# Threat model

## What we defend against

Someone publishes, or takes over, a crate, skill or repo, and it steals credentials, downloads more code or
opens a backdoor when you build, test or use it. The code under audit is assumed hostile and aware of labs
like this one.

## Boundaries

| Boundary | Enforced by | Proven by |
|---|---|---|
| Sandbox to host kernel | gVisor; non-root, no capabilities, read-only root | An admission policy refuses pods without gVisor; every run checks from inside |
| Sandbox to any network | nftables on the node, before routing. NetworkPolicy as a second layer | Every run tries the internet, Kubernetes API, kubelet, etcd, DNS, host and cloud metadata, and aborts if any answers |
| Nothing goes unseen | Packet capture on the node, outside the sandbox | Every run checks that the capture recorded those same attempts |
| Fetching to running | Separate containers. The fetcher has network but runs nothing | Cargo and rustup config removed before Cargo starts |
| Your secrets | Never mounted. No service account token | Only planted fakes exist inside |

These checks run **before** any target file enters the sandbox.

**Why not rely on NetworkPolicy?** kind's network plugin needs a kernel feature (`NFT_QUEUE`). Without it,
policies are accepted but silently not enforced. We hit exactly this while building the lab.

**If something incomplete happens** (a scanner crashes, packets are dropped, the capture or sinkhole dies, a
build fails), the verdict is at least REVIEW, never NO FINDINGS.

## What it can miss

- **Patience and triggers.** Code that waits for a date, a user name, a real host or a later version. We only
  vary one thing: whether it looks like CI.
- **Lab detection.** gVisor and the sinkhole can be recognised, and code can then stay quiet.
- **Untouched code paths.** Only build scripts, macros, tests, examples, `--help` and a skill's scripts run.
  A malicious function that nothing calls is seen only by static checks.
- **Skill scripts with dependencies.** Python packages that a skill's scripts import are supplied from PyPI, by
  guessing the package from the import name. Node packages are not, nor are Python ones without a prebuilt wheel. If a
  script stops at a missing import, the report says so and the verdict is REVIEW. Scripts run without arguments.
- **Skill behaviour.** We never give a skill to a live agent. Instructions worded to avoid our patterns pass,
  so read SKILL.md yourself.
- **Payloads.** Programs with built-in certificate roots show us the server name but not the content. A
  connection to a fixed IP is recorded and blocked, so we never see what it would have sent.
- **Heavily encoded secrets.** We recognise plain, reversed, hex, base32, base64, gzip and zlib. Encrypted
  data is not recognised, but the request itself is still reported.
- **Unknown vulnerabilities.** Advisory scanners only know what has been published.

## Remaining risk to the host

gVisor greatly reduces, but does not remove, the chance of escape. Use a dedicated VM with no credentials on
it, and rebuild the lab after any FAIL (`./audit down && ./audit up`).

`./audit harden` counts high and critical CVEs in the node, tools and runner images but does not fail on
them. They sit in upstream packages such as compilers and Kubernetes itself, most are not reachable here, and
the fix is a newer base image in `tools.lock`. The sinkhole is entirely our code and must be clean. Accepted
benchmark failures and the reasons are in `cluster/accepted.json`.

Compatibility mode (`dev/compat-shim.sh`) patches how gVisor's supervisor process is started on hosts that
withhold `CAP_SYS_RESOURCE`. Sandboxing is unchanged.

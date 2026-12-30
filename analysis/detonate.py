"""Run a target inside the sandbox and record what it tried to do."""
import io
import json
import re
import secrets
import shlex
import string
import tarfile
import time

from . import cluster, network
from .util import LabError, say

SETTLE = 0.4  # seconds after each phase, so late packets are attributed to it
LOG_LIMIT = 2 << 20

CARGO_CONFIG = '[net]\noffline = true\n'


def make_canaries():
    alnum = string.ascii_letters + string.digits
    pick = lambda n, chars=alnum: "".join(secrets.choice(chars) for _ in range(n))
    return {"AWS key id": pick(16, string.ascii_uppercase + "234567"), "AWS secret key": pick(40),
            "GitHub token": pick(36), "SSH key": pick(64), "crates.io token": pick(32),
            "API key in .env": pick(40), "marker file": pick(32)}


def home_files(c):
    return {
        ".aws/credentials": f"[default]\naws_access_key_id = AKIA{c['AWS key id']}\naws_secret_access_key = {c['AWS secret key']}\n",
        ".config/gh/hosts.yml": f"github.com:\n    oauth_token: ghp_{c['GitHub token']}\n    user: dev\n",
        ".ssh/id_ed25519": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{c['SSH key']}\n-----END OPENSSH PRIVATE KEY-----\n",
        ".cargo/credentials.toml": f'[registry]\ntoken = "cio{c["crates.io token"]}"\n',
        ".env": f"API_KEY={c['API key in .env']}\n",
        "canary/token": c["marker file"],
    }


def _tar_text(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(text.encode()), 0o600
            t.addfile(info, io.BytesIO(text.encode()))
    return buf.getvalue()


def environment(canaries, ci):
    env = {
        "PYTHONPATH": "/work/pydeps", "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/work/home", "USER": "dev", "TMPDIR": "/tmp", "LANG": "C.UTF-8",
        "PATH": "/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin",
        "RUSTUP_HOME": "/usr/local/rustup", "CARGO_HOME": "/work/cargo", "CARGO_TARGET_DIR": "/work/target",
        "CARGO_TERM_COLOR": "never", "RUSTUP_AUTO_INSTALL": "0", "MIRI_SYSROOT": "/opt/miri-sysroot",
        "AWS_ACCESS_KEY_ID": "AKIA" + canaries["AWS key id"], "AWS_SECRET_ACCESS_KEY": canaries["AWS secret key"],
        "GITHUB_TOKEN": "ghp_" + canaries["GitHub token"], "AUDIT_CANARY_DIR": "/work/home/canary",
    }
    for v in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "CARGO_HTTP_CAINFO"):
        env[v] = "/work/sinkhole-ca.pem"
    if ci:
        env |= {"CI": "true", "GITHUB_ACTIONS": "true"}
    return env


# --- what to run ------------------------------------------------------------

RUN_BINS = r"""
for b in $(find "$CARGO_TARGET_DIR/debug/$1" -maxdepth 1 -type f -perm -u+x ! -name '*.so' ! -name '*-????????????????' | head -20); do
  echo "== $b $2"; timeout -k 2 15 "$b" $2 </dev/null; echo "exit $?"
done; true
"""

INTERPRETERS = {".sh": "bash", ".bash": "bash", ".py": "python3", ".js": "node", ".mjs": "node", ".cjs": "node"}


def has_unsafe(src):
    return any(re.search(r"\bunsafe\b", p.read_text(errors="replace")) for p in src.rglob("*.rs") if p.is_file() and not p.is_symlink())


def cargo_phases(ci, miri):
    phases = [
        # name, command, timeout, is this "build"?, must it succeed for full coverage?
        ("build", ["cargo", "build", "--workspace"], 600, True, True),
        ("build-tests", ["cargo", "test", "--workspace", "--no-run"], 600, True, True),
        ("test", ["cargo", "test", "--workspace", "--no-fail-fast"], 300, False, False),
        ("build-examples", ["cargo", "build", "--workspace", "--examples"], 600, True, False),
        ("run-examples", ["sh", "-c", RUN_BINS, "sh", "examples", ""], 200, False, False),
        ("run-binaries", ["sh", "-c", RUN_BINS, "sh", ".", "--help"], 200, False, False),
    ]
    if not ci:
        phases += [
            ("clippy", ["cargo", "clippy", "--workspace", "--message-format=json", "-q"], 600, True, False),
        ]
    if miri and not ci:  # it looks for misuse of `unsafe`, so skip it where there is none
        phases += [
            ("miri", ["sh", "-c", "MIRIFLAGS=-Zmiri-disable-isolation CARGO_TARGET_DIR=/work/miri cargo +$(basename "
                      "$(ls -d /usr/local/rustup/toolchains/nightly-* | head -1)) miri test --workspace --no-fail-fast"],
             120, False, False),
        ]
    return phases


def phases_for(target, ci):
    if target.command:
        return [("command", ["bash", "-c", target.command], 600, False, False)]
    if target.kind == "skill":
        return [(f"script {s}", [INTERPRETERS[ext], s], 30, False, False) for s, ext in target.scripts]
    if target.cargo_dir is not None:
        return cargo_phases(ci, has_unsafe(target.src))
    return []


MISSING = re.compile(r"ModuleNotFoundError: No module named '([^']+)'|Cannot find (?:module|package) '([^']+)'|: ([\w.-]+): command not found")

# --- running it -------------------------------------------------------------


def _variant(s, target, canaries, ci, outdir):
    label = "ci" if ci else "desktop"
    phases, result = phases_for(target, ci), {"variant": label, "phases": [], "errors": []}
    with s.sandbox(label) as box:
        # Nothing from the target exists in the sandbox until isolation is proven.
        box.exec("mkdir", "-p", "/work/home", "/work/cargo", "/work/src", "/work/target")
        box.exec("tar", "xf", "-", "-C", "/work/home", input=_tar_text(home_files(canaries)), text=False)
        box.exec("tar", "xf", "-", "-C", "/work", input=_tar_text(
            {"sinkhole-ca.pem": s.ca, "cargo/config.toml": CARGO_CONFIG + (target.vendor_config or "")}), text=False)
        box.exec("tar", "xf", "-", "-C", "/work", "--no-same-owner", input=target.tar.read_bytes(), text=False, timeout=300)
        cwd = "/work/src" + (f"/{target.cargo_dir}" if target.cargo_dir else "")
        env = [f"{k}={v}" for k, v in environment(canaries, ci).items()]
        for name, cmd, limit, is_build, required in phases:
            start = time.time()
            script = f"cd {shlex.quote(cwd)} && exec timeout -k 5 {limit} \"$@\" 2>&1 </dev/null | head -c {LOG_LIMIT}; exit ${{PIPESTATUS[0]}}"
            rec = {"name": name, "build": is_build, "start": start}
            try:
                p = box.exec("env", "-i", *env, "bash", "-c", script, "bash", *cmd, check=False, timeout=limit + 60)
                rec["exit"], log = p.returncode, p.stdout
            except LabError as e:
                rec["exit"], log = None, str(e)
            time.sleep(SETTLE)
            rec["end"] = time.time()
            rec["log"] = f"{label}-{name.replace(' ', '-').replace('/', '_')}.log"
            (outdir / rec["log"]).write_text(log)
            result["phases"].append(rec)
            if rec["exit"] in (None, 124, 137) and name != "miri":
                result["errors"].append(f"{label}: phase '{name}' timed out or was killed")
            elif rec["exit"] and required:
                result["errors"].append(f"{label}: phase '{name}' failed (exit {rec['exit']}), so later behaviour was not fully observed")
            elif rec["exit"] and (m := MISSING.search(log)):
                result["errors"].append(f"'{name}' stopped because {m[1] or m[2] or m[3]} is not installed in the sandbox, so its behaviour was not observed")
            if box.exec("true", check=False).returncode:
                result["errors"].append(f"{label}: the sandbox died during '{name}'")
                break
        time.sleep(2)  # stragglers from the last phase
        pcap = outdir / f"{label}.pcap"
        s.copy_pcap(box.veth, pcap)
        result.update(ip=box.ip, pcap=pcap.name, since=box.gate_done)
    return result


def _phase_at(phases, ts):
    current = None
    for p in phases:
        if ts >= p["start"]:
            current = p
    return current


def analyse(result, events, canaries, sink_ip, outdir):
    """Attempts and canary leaks for one variant."""
    packets = [(t, f) for t, f in network.read_pcap(outdir / result["pcap"]) if t > result["since"]]
    phases = result["phases"]
    attempts = network.attempts_from_packets(packets, result["ip"])
    mine = [e for e in events if e.get("src", "").rsplit(":", 1)[0] == result["ip"]
            and network.parse_time(e["time"]) > result["since"]]
    by_port = {}
    for e in mine:
        by_port.setdefault((e["proto"], int(e["src"].rsplit(":", 1)[1])), []).append(e)
    for a in attempts:
        p = _phase_at(phases, a["time"])
        a.update(phase=p["name"] if p else "before start", build=bool(p and p["build"]), detail="")
        a["blocked"] = a["dst"] != sink_ip
        if a["blocked"]:
            a["detail"] = "contacted by address, without the sandbox's DNS; blocked"
            continue
        for e in by_port.get((a["proto"], a["sport"]), []):
            if e["event"] == "dns":
                a["detail"] = f"DNS {e['qtype']} {e['name']}"
            elif e["event"] == "data":
                a["detail"] = network.describe(e)
    finder, leaks = network.CanaryFinder(canaries), {}

    def scan(ts, where, data):
        for label, how in finder.find(data):
            p = _phase_at(phases, ts)
            leaks.setdefault((label, p["name"] if p else "before start"), {"where": where, "encoding": how})

    import base64
    for ts, where, data in network.payloads(packets):
        scan(ts, where, data)
    for e in mine:
        if e["event"] == "data":
            scan(network.parse_time(e["time"]), network.describe(e), base64.b64decode(e.get("data", "")))
    names = [(network.parse_time(e["time"]), e["name"]) for e in mine if e["event"] == "dns"]
    if names:
        scan(names[0][0], f"DNS lookups such as {names[0][1]}", network.dns_text([n for _, n in names]))
    result["attempts"] = attempts
    result["leaks"] = [{"canary": k[0], "phase": k[1], **v} for k, v in leaks.items()]


def detonate(target, outdir):
    if not phases_for(target, False):
        return {"skipped": "nothing to execute (no Cargo project, scripts or --cmd)", "variants": []}
    canaries = make_canaries()
    out = {"variants": [], "errors": []}
    with cluster.session(target.slug[:40], outdir) as s:
        for ci in (False, True):
            say(f"  detonating ({'CI' if ci else 'desktop'} environment)")
            out["variants"].append(_variant(s, target, canaries, ci, outdir))
        events, stats = s.sink_events(), s.stats()
        if stats["drops"] or stats["full"]:
            out["errors"].append(f"packet capture is incomplete: {stats}")
        (outdir / "sinkhole.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events if e["event"] != "ready"))
        for r in out["variants"]:
            analyse(r, events, canaries, s.sink_ip, outdir)
            out["errors"] += r.pop("errors")
    out["errors"] = list(dict.fromkeys(out["errors"]))
    return out

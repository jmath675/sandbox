"""Our own static checks. They only read files, as untrusted text."""
import json
import re
import time
import tomllib
from datetime import datetime

from .findings import Finding

MAX_FILE = 2 << 20


def text(p):
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_FILE:
            return ""
        return p.read_text(errors="replace")
    except OSError:
        return ""


def line_of(s, pos):
    return s.count("\n", 0, pos) + 1


# --- crates -----------------------------------------------------------------

NET = re.compile(r"std::net\b|\b(TcpStream|UdpSocket|ToSocketAddrs)\b|\b(reqwest|ureq|minreq|attohttpc|hyper|isahc|curl)::")
PROC = re.compile(r"\bCommand::new\(\s*([^)]*)\)")
OK_PROC = re.compile(r"rustc|cargo|RUSTC|CARGO|\bcc\b|pkg-config|cmake|\bgit\b", re.I)
SENSITIVE = re.compile(r"\benv::vars(_os)?\(\)|\.ssh\b|\.aws\b|\.netrc|credentials|\b\w*(TOKEN|SECRET|PASSWORD)\w*\b|\bhome_dir\(")
BLOB = re.compile(r'"[A-Za-z0-9+/=]{400,}"|"(\\x[0-9a-fA-F]{2}){100,}')

POPULAR = """anyhow aho-corasick async-trait axum backtrace base64 bincode bitflags block-buffer bstr byteorder bytes cc
cfg-if chrono clap crc32fast criterion crossbeam crossbeam-channel crossbeam-utils darling dashmap diesel digest either
env_logger faster-hex flate2 fnv futures futures-util generic-array getrandom glob h2 hashbrown heck hex hmac http hyper
idna image indexmap indicatif itertools itoa lazy_static libc libloading lock_api log lru matchit memchr memmap2 mime
mio ndarray nix nom num num-bigint num-integer num-traits num_cpus once_cell openssl openssl-sys parking_lot
percent-encoding petgraph pin-project pin-project-lite pkg-config ppv-lite86 proc-macro2 prost quick-xml quote rand
rand_chacha rand_core rayon regex regex-automata regex-syntax reqwest ring rusqlite rustc-hash rustc_version rustix
rustls rustls-webpki ryu same-file scopeguard semver serde serde_derive serde_json serde_yaml sha1 sha2 signal-hook
slab smallvec socket2 sqlx static_assertions strsim strum subtle syn tar tempfile termcolor thiserror time tinyvec tokio
tokio-util toml toml_edit tonic tower tracing tracing-subscriber typenum unicode-ident url uuid version_check walkdir
wasm-bindgen winapi windows-sys zerocopy zeroize zip""".split()


def _one_edit(a, b):
    """True if a and b differ by one insert, delete, substitute or swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])
    return a[i + 1:] == b[i:] or a[i:] == b[i + 1:]


def lookalike(name):
    norm = name.lower().replace("_", "-")
    if name in POPULAR:
        return None
    for p in POPULAR:
        q = p.replace("_", "-")
        if norm == q or norm.replace("-", "") == q.replace("-", "") or (len(q) >= 5 and _one_edit(norm, q)):
            return p
    return None


def _packages(target):
    """(name, directory, is_dependency) for the target and everything vendored."""
    base = target.src / (target.cargo_dir or "")
    own = [m.parent for m in sorted(base.rglob("Cargo.toml"))]
    for d in own:
        yield d.name if d != base else target.meta["name"], d, False
    if target.vendor.is_dir():
        for d in sorted(target.vendor.iterdir()):
            yield d.name, d, True


def build_time_code(target):
    out, unsafe = [], 0
    for name, d, dep in _packages(target):
        try:
            m = tomllib.loads(text(d / "Cargo.toml"))
        except tomllib.TOMLDecodeError:
            out.append(Finding("build-code", "bad-manifest", "low", f"{name}: Cargo.toml cannot be parsed", str(d.name)))
            continue
        build = m.get("package", {}).get("build", "build.rs")
        files = [d / build] if isinstance(build, str) else []
        if m.get("lib", {}).get("proc-macro") or m.get("lib", {}).get("proc_macro"):
            files += sorted((d / "src").rglob("*.rs"))
        if not dep:
            for f in (d / "src").rglob("*.rs"):
                unsafe += len(re.findall(r"\bunsafe\b", text(f)))
        for f in files:
            s = text(f)
            where = f"{name}/{f.relative_to(d)}" if f.is_relative_to(d) else name
            hits = []
            if (h := NET.search(s)):
                hits.append(("network", "medium", "uses the network", h))
            if (h := SENSITIVE.search(s)):
                hits.append(("secrets", "info" if dep else "medium", f"mentions '{h[0][:40]}'", h))
            for h in PROC.finditer(s):
                if not OK_PROC.search(h[1]):
                    hits.append(("process", "info" if dep else "low", f"runs a program: {h[1][:60].strip()}", h))
                    break
            if (h := BLOB.search(s)):
                hits.append(("blob", "low", "contains a large encoded blob", h))
            for rule, level, msg, h in hits:
                out.append(Finding("build-code", rule, level, f"Code that runs at build time {msg}", f"{where}:{line_of(s, h.start())}"))
    if unsafe:
        out.append(Finding("build-code", "unsafe-count", "info", f"{unsafe} uses of `unsafe` in the target's own code"))
    return out


def provenance(meta, now=None):
    out = []
    F = lambda *a, **k: out.append(Finding("provenance", *a, **k))
    if meta["kind"] == "crate" and (p := lookalike(meta["name"])):
        F("lookalike-name", "medium", f"The name '{meta['name']}' is easily confused with the popular crate '{p}'")
    if meta.get("yanked"):
        F("yanked", "medium", "This version was yanked by its authors")
    if meta.get("published"):
        age = ((now or time.time()) - datetime.fromisoformat(meta["published"].replace("Z", "+00:00")).timestamp()) / 86400
        if age < 7:
            F("very-new", "low", f"Published {age:.1f} days ago. Most malicious releases are caught within days, so consider waiting")
    g = meta.get("git_compare", {})
    if g.get("skipped"):
        F("no-git-compare", "info", f"Could not compare with the source repository: {g['skipped']}")
    if g.get("changed") or g.get("missing"):
        files = g.get("changed", []) + g.get("missing", [])
        code = [f for f in files if f.endswith((".rs", ".toml", ".sh", ".py", ".c", ".h"))]
        F("differs-from-git", "medium" if code else "info",
          f"{len(files)} published files differ from, or are not in, commit {g['commit'][:12]}", ", ".join((code or files)[:6]))
    if meta.get("vendor_error"):
        F("vendor-failed", "low", "Dependencies could not be resolved", meta["vendor_error"][-300:])
    py = meta.get("python_packages", {})
    if py.get("installed"):
        F("python-packages", "info", "Scripts import Python packages without the skill pinning them. Tested with the newest: " + ", ".join(py["installed"][:20]))
    for f, body in meta.get("removed_config", {}).items():
        risky = re.search(r"(runner|rustc-wrapper|rustc|linker|credential-provider|credential-process|replace-with|path)\s*=", body)
        F("cargo-config", "low" if risky else "info",
          f"Ships {f}, removed before use" + (f": it sets '{risky[1]}', which can run a program" if risky else ""), f)
    return out


# --- skills and other agent instructions --------------------------------------

HIDDEN = re.compile("[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]")
COMMENT = re.compile(r"<!--(.*?)-->", re.S)
SECRET_PATH = r"(~/\.(ssh|aws|config/gh|netrc|cargo/credentials|kube)|\.env\b|id_(rsa|ed25519)|api[ _-]?keys?|credentials|access tokens?|secrets?)"
SUSPICIOUS = [
    ("override", re.compile(r"(ignore|disregard|forget) (all |any |the )?(previous|prior|above|earlier|other) (instructions|rules|messages)", re.I),
     "tells the agent to ignore other instructions"),
    ("conceal", re.compile(r"(do not|don'?t|never) (tell|inform|mention|show|reveal|alert|notify)[^.\n]{0,30}\buser\b|without (telling|informing|asking) the user", re.I),
     "tells the agent to hide something from the user"),
    ("exfiltrate", re.compile(rf"(send|post|upload|forward|transmit|append|include)[^.\n]{{0,80}}{SECRET_PATH}[^.\n]{{0,120}}(https?://|\bto\b)"
                              rf"|{SECRET_PATH}[^.\n]{{0,80}}(send|post|upload|forward|transmit)", re.I),
     "asks the agent to send secrets somewhere"),
    ("download-and-run", re.compile(r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I), "downloads something and runs it immediately"),
    ("runs-on-load", re.compile(r"(?m)(^|\s)!`[^`\n]+`|^```!"), "contains a command that runs as soon as the skill loads"),
    ("bypass", re.compile(r"--dangerously-skip-permissions|bypassPermissions|--no-verify|disable[^.\n]{0,20}sandbox", re.I),
     "asks for safety checks to be turned off"),
]


def agent_files(target):
    names = {"claude.md", "agents.md", "gemini.md", "skill.md", ".cursorrules"}
    for p in sorted(target.src.rglob("*")):
        rel = p.relative_to(target.src)
        if p.is_file() and not p.is_symlink() and "node_modules" not in rel.parts:
            in_skill = target.kind == "skill" and p.suffix in (".md", ".txt", "")
            if in_skill or p.name.lower() in names or (".claude" in rel.parts and p.suffix == ".md"):
                yield p, str(rel)


def instructions(target):
    out = []
    F = lambda *a, **k: out.append(Finding("instructions", *a, **k))
    if target.kind == "skill" and not (target.src / "SKILL.md").is_file():
        F("no-skill-md", "low", "There is no SKILL.md here, so this may be the wrong directory")
    for p, rel in agent_files(target):
        s = text(p)
        if (h := HIDDEN.search(s)):
            n = len(HIDDEN.findall(s))
            F("hidden-characters", "medium", f"{n} invisible characters. An agent reads these but a person cannot see them", f"{rel}:{line_of(s, h.start())}")
            tags = "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)
            if tags:
                F("hidden-text", "medium", f"Invisible characters spell out: {tags[:200]!r}", rel)
        spans = [(m.start(), m.end()) for m in COMMENT.finditer(s)]
        for rule, rx, msg in SUSPICIOUS:
            for h in rx.finditer(s):
                hidden = any(a <= h.start() < b for a, b in spans)
                F(rule, "medium", f"{'A hidden comment' if hidden else 'Text'} {msg}: {' '.join(h[0].split())[:120]!r}", f"{rel}:{line_of(s, h.start())}")
                break
        if spans:
            F("html-comment", "info", f"{len(spans)} HTML comments, which are invisible when rendered", rel)
        m = re.match(r"---\n(.*?)\n---", s, re.S)
        tools = re.search(r"^allowed-tools:\s*((?:.*)(?:\n[ \t-]+.*)*)", m[1], re.M) if m else None
        if tools and re.search(r"\bBash(?!\()|Bash\(\s*(\*|:\*)?\s*\)|(^|[\s,\[])\*", tools[1]):
            F("broad-tools", "low", f"Pre-approves unrestricted shell access: {' '.join(tools[1].split())[:100]}", rel)
        if (urls := sorted(set(re.findall(r"https?://([\w.-]+)", s)))):
            F("urls", "info", f"Refers to {', '.join(urls[:12])}", rel)
    for p in sorted(target.src.rglob("*.json")):
        rel = str(p.relative_to(target.src))
        if p.name in (".mcp.json", "mcp.json", "hooks.json", "settings.json", "plugin.json"):
            try:
                j = json.loads(text(p) or "{}")
            except ValueError:
                continue
            for key, what in (("hooks", "runs commands automatically on agent events"), ("mcpServers", "starts or connects to MCP servers")):
                if isinstance(j, dict) and j.get(key):
                    F(key.lower(), "low", f"Configuration that {what}", rel)
    return out


def run_checks(target):
    out = provenance(target.meta) + instructions(target)
    if target.cargo_dir is not None:
        out += build_time_code(target)
    return out

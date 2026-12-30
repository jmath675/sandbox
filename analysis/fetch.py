"""Host side of step 1: run the fetcher, then freeze its output into one tar."""
import json
import os
import re
import shutil
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from .util import CACHE, IMG, REPORTS, ROOT, run, sha256_file

SCRIPT_EXT = {".sh", ".bash", ".py", ".js", ".mjs", ".cjs"}


@dataclass
class Target:
    kind: str
    spec: str
    work: Path
    out: Path
    meta: dict
    tar: Path
    digest: str
    command: str | None = None
    scripts: list = field(default_factory=list)

    @property
    def src(self):
        return self.work / "src"

    @property
    def vendor(self):
        return self.work / "vendor"

    @property
    def cargo_dir(self):
        return self.meta.get("cargo_dir")

    @property
    def vendor_config(self):
        p = self.work / "vendor-config.toml"
        return p.read_text() if p.exists() else ""

    @property
    def slug(self):
        return re.sub(r"[^a-z0-9]+", "-", self.spec.lower()).strip("-")


def container(args, mounts=(), network=False, env=None, timeout=300, check=True, workdir=None):
    """Run the tools image locked down. Offline unless network=True."""
    uid = os.getuid() or 65532
    cmd = ["docker", "run", "--rm", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
           "--pids-limit=1024", "--memory=4g", "--tmpfs=/tmp:exec,mode=1777,size=2g", f"--user={uid}:{uid}", "-e", "HOME=/tmp"]
    if network:
        # The session's proxy settings, and nothing else from our environment.
        if os.environ.get("HTTPS_PROXY"):
            cmd += ["--network=host", "-e", "HTTPS_PROXY"]
        if os.environ.get("AUDIT_EXTRA_CA"):
            cmd += ["-v", f"{os.environ['AUDIT_EXTRA_CA']}:/ca.crt:ro"]
            cmd += [x for k in ("SSL_CERT_FILE", "PIP_CERT", "CARGO_HTTP_CAINFO", "GIT_SSL_CAINFO") for x in ("-e", f"{k}=/ca.crt")]
    else:
        cmd += ["--network=none"]
    for host, inside, mode in mounts:
        cmd += ["-v", f"{Path(host).resolve()}:{inside}:{mode}"]
    for k, v in (env or {}).items():
        cmd += ["-e", f"{k}={v}"]
    if workdir:
        cmd += ["-w", workdir]
    return run([*cmd, IMG["tools"], *args], timeout=timeout, check=check)


def fetch(kind, spec, subpath="", command=None):
    is_local = spec.startswith(("./", "/", "../")) or spec == "."
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(spec).resolve().name if is_local else "/".join(filter(None, [spec, subpath])))
    work = CACHE / "work" / f"{kind}-{slug}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    work.chmod(0o777 if os.getuid() == 0 else 0o755)
    mounts = [(work, "/out", "rw"), (ROOT / "analysis/inner", "/lab", "ro")]
    if is_local:
        path = Path(spec).resolve(strict=True)
        mounts.append((path, "/in", "ro"))
        spec = path.name
    container(["python3", "-I", "/lab/fetch.py", kind, spec, *([subpath] if subpath else [])], mounts, network=True, timeout=900)
    meta = json.loads((work / "meta.json").read_text())

    def clean(info):
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        return info

    archive = work / "target.tar"
    with tarfile.open(archive, "w") as t:
        for top in filter(lambda d: (work / d).exists(), ("src", "vendor", "pydeps")):
            for p in [work / top, *sorted((work / top).rglob("*"))]:
                t.add(p, arcname=str(p.relative_to(work)), recursive=False, filter=clean)
    digest = sha256_file(archive)
    out = REPORTS / f"{kind}-{slug}" / (digest[:16] if meta["id"] == "local" else meta["id"][:16])
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    t = Target(kind, spec, work, out, meta, archive, digest, command)
    if kind == "skill":
        t.scripts = [(str(p.relative_to(t.src)), e) for p in sorted(t.src.rglob("*"))
                     if p.is_file() and not p.is_symlink() and (e := script_type(p))]
    return t


def script_type(p):
    if p.suffix in SCRIPT_EXT:
        return p.suffix
    if p.suffix:
        return None
    with open(p, "rb") as f:
        first = f.readline(200)
    if first.startswith(b"#!"):
        for word, ext in ((b"python", ".py"), (b"node", ".js"), (b"sh", ".sh")):
            if word in first:
                return ext
    return None

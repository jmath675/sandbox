"""Shared paths, subprocess helpers and the pinned-tool lock file."""
import hashlib
import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache"
DL = CACHE / "dl"
KUBECONFIG = CACHE / "kubeconfig"
REPORTS = ROOT / "reports"
CLUSTER = "audit-lab"
NODE = f"{CLUSTER}-control-plane"
IMG = {n: f"audit-lab/{n}:local" for n in ("node", "sinkhole", "tools", "runner")}


class LabError(Exception):
    """The lab itself could not do something. Never a verdict about a target."""


def say(msg):
    print(msg, file=sys.stderr, flush=True)


def run(cmd, *, check=True, timeout=300, input=None, env=None, text=True):
    try:
        p = subprocess.run([str(c) for c in cmd], capture_output=True, timeout=timeout,
                           input=input, env=env, text=text, errors="replace" if text else None)
    except subprocess.TimeoutExpired:
        raise LabError(f"timed out after {timeout}s: {' '.join(map(str, cmd[:6]))}")
    except FileNotFoundError:
        raise LabError(f"{cmd[0]} not found")
    if check and p.returncode:
        err = p.stderr if text else p.stderr.decode(errors="replace")
        raise LabError(f"{' '.join(map(str, cmd[:6]))} failed ({p.returncode}): {err.strip()[-1500:]}")
    return p


def lock():
    bins, images = {}, {}
    for line in (ROOT / "tools.lock").read_text().splitlines():
        f = line.split()
        if f[:1] == ["bin"]:
            bins[f[1]] = (f[2], f[3])
        elif f[:1] == ["image"]:
            images[f[1]] = f[2]
    return bins, images


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fetch_tools():
    """Download pinned binaries, refusing anything whose hash differs."""
    DL.mkdir(parents=True, exist_ok=True)
    for name, (want, url) in lock()[0].items():
        dest = DL / name
        if not (dest.exists() and sha256_file(dest) == want):
            say(f"  downloading {name}")
            part = dest.with_name(name + ".part")
            with urllib.request.urlopen(url, timeout=120) as r, open(part, "wb") as f:
                shutil.copyfileobj(r, f)
            got = sha256_file(part)
            if got != want:
                raise LabError(f"{name}: checksum mismatch, expected {want}, got {got}. Not installing it.")
            part.replace(dest)
        if "." not in name:
            dest.chmod(0o755)


def kubectl(*args, **kw):
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("https_proxy", "http_proxy")}
    return run([DL / "kubectl", "--kubeconfig", KUBECONFIG, *args], env=env, **kw)


def on_node(*args, **kw):
    flags = ["-i"] if kw.get("input") is not None else []
    return run(["docker", "exec", *flags, NODE, *args], **kw)

"""Runs in the tools container: the only step with network access, and it
never executes anything it downloads. Usage: fetch.py KIND SPEC [SUBPATH]"""
import ast
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request
from importlib.metadata import distributions
from pathlib import Path

sys.path.insert(0, "/lab")
from treehash import tree_hash  # noqa: E402

OUT = Path("/out")
SRC, VENDOR = OUT / "src", OUT / "vendor"
MAX_DOWNLOAD = 500 << 20
UA = {"User-Agent": "audit-lab"}


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        sys.exit(f"{url} is larger than {MAX_DOWNLOAD >> 20} MiB")
    return data


def unpack(data, dest):
    """Extract a .tar.gz with one top-level directory. The 'data' filter
    rejects absolute paths, links that point outside, and device files."""
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.mkdir()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        t.extractall(tmp, filter="data")
    top = list(tmp.iterdir())
    if len(top) != 1 or not top[0].is_dir():
        sys.exit("archive does not have a single top-level directory")
    top[0].rename(dest)
    tmp.rmdir()


def crate(spec, meta):
    name, _, version = spec.partition("@")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        sys.exit(f"not a crate name: {name}")
    n = name.lower()
    path = {1: f"1/{n}", 2: f"2/{n}", 3: f"3/{n[0]}/{n}"}.get(len(n), f"{n[:2]}/{n[2:4]}/{n}")
    try:
        index = [json.loads(x) for x in get(f"https://index.crates.io/{path}").splitlines()]
    except urllib.error.HTTPError as e:
        sys.exit(f"crate {name} not found on crates.io ({e.code})")
    if version:
        entry = next((e for e in index if e["vers"] == version), None)
    else:
        stable = [e for e in index if not e["yanked"] and "-" not in e["vers"]]
        key = lambda e: tuple(int(x) for x in e["vers"].split("+")[0].split("."))
        entry = max(stable, key=key, default=None)
    if entry is None:
        sys.exit(f"no such version: {spec}")
    data = get(f"https://static.crates.io/crates/{entry['name']}/{entry['name']}-{entry['vers']}.crate")
    digest = hashlib.sha256(data).hexdigest()
    if digest != entry["cksum"]:
        sys.exit(f"checksum mismatch for {spec}: index says {entry['cksum']}, got {digest}")
    unpack(data, SRC)
    meta.update(name=entry["name"], version=entry["vers"], checksum=digest, yanked=entry["yanked"],
                published=entry.get("pubtime"), id=digest)
    compare_with_git(meta)


def tree(root):
    return {str(p.relative_to(root)): p for p in root.rglob("*") if p.is_file() and not p.is_symlink()}


def compare_with_git(meta):
    """Does the published crate match the commit it says it was built from?"""
    result = meta["git_compare"] = {}
    try:
        manifest = tomllib.loads((SRC / "Cargo.toml").read_text())
        repo = manifest["package"].get("repository", "")
        vcs = json.loads((SRC / ".cargo_vcs_info.json").read_text())
        sha = vcs["git"]["sha1"]
    except (OSError, KeyError, ValueError) as e:
        result["skipped"] = f"no repository or commit recorded ({type(e).__name__})"
        return
    result.update(repository=repo, commit=sha, dirty=bool(vcs["git"].get("dirty")))
    m = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/.*)?$", repo)
    if not m or not re.fullmatch(r"[0-9a-f]{40}", sha):
        result["skipped"] = "repository is not on github.com"
        return
    try:
        unpack(get(f"https://codeload.github.com/{m[1]}/{m[2]}/tar.gz/{sha}"), OUT / "git")
    except (OSError, tarfile.TarError) as e:
        result["skipped"] = f"could not download that commit: {e}"
        return
    base = (OUT / "git" / vcs.get("path_in_vcs", "")).resolve()
    if not base.is_relative_to(OUT / "git") or not base.is_dir():
        result["skipped"] = "the recorded path does not exist in the repository"
        return
    changed, missing = [], []
    for rel, p in tree(SRC).items():
        if rel in ("Cargo.toml", "Cargo.lock", ".cargo_vcs_info.json"):
            continue  # rewritten by `cargo publish`
        other = base / ("Cargo.toml" if rel == "Cargo.toml.orig" else rel)
        if not other.is_file():
            # Workspace crates often share a README or licence from the root.
            if not (OUT / "git" / rel).is_file() or (OUT / "git" / rel).read_bytes() != p.read_bytes():
                missing.append(rel)
        elif other.read_bytes().replace(b"\r\n", b"\n") != p.read_bytes().replace(b"\r\n", b"\n"):
            changed.append(rel)
    result.update(changed=sorted(changed), missing=sorted(missing))
    shutil.rmtree(OUT / "git")


def github(spec, meta, subpath):
    m = re.fullmatch(r"(?:https://github\.com/)?([\w.-]+)/([\w.-]+?)(?:\.git)?(?:@([\w./-]+))?", spec)
    if not m or (m[3] or "").startswith("-"):
        sys.exit(f"expected owner/repo[@ref], got {spec}")
    owner, repo, ref = m[1], m[2], m[3] or "HEAD"
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        sha = ref
    else:
        p = subprocess.run(["git", "ls-remote", f"https://github.com/{owner}/{repo}", ref, f"refs/tags/{ref}^{{}}"],
                           capture_output=True, text=True, timeout=60, env=os.environ | {"GIT_TERMINAL_PROMPT": "0"})
        refs = {l.split("\t")[1]: l.split("\t")[0] for l in p.stdout.splitlines()}
        order = [f"refs/tags/{ref}^{{}}", f"refs/tags/{ref}", f"refs/heads/{ref}", ref]
        sha = next((refs[r] for r in order if r in refs), None)
        if not sha:
            sys.exit(f"cannot resolve {spec}: {p.stderr.strip() or 'no such ref'}")
    unpack(get(f"https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}"), SRC if not subpath else OUT / "repo")
    if subpath:
        sub = (OUT / "repo" / subpath).resolve()
        if not sub.is_relative_to(OUT / "repo") or not sub.is_dir():
            sys.exit(f"{subpath} is not a directory in {owner}/{repo}")
        shutil.copytree(sub, SRC, symlinks=True)
        shutil.rmtree(OUT / "repo")
    meta.update(name=f"{owner}/{repo}", version=ref, commit=sha, id=sha, subpath=subpath)


def local(meta):
    shutil.copytree("/in", SRC, symlinks=True, ignore=shutil.ignore_patterns("target", ".git", "expected.json"))
    meta.update(name=meta["spec"], version="local", id="local")


def neutralise(meta):
    """Cargo and rustup obey files in the source tree, and some of those can
    name programs to run. Take them out, and report what they said."""
    removed = {}
    for p in sorted(SRC.rglob("*")):
        rel = p.relative_to(SRC)
        if rel.name in ("rust-toolchain", "rust-toolchain.toml") or \
           (rel.parent.name == ".cargo" and rel.name in ("config", "config.toml")):
            removed[str(rel)] = p.read_text(errors="replace")[:4000] if p.is_file() and not p.is_symlink() else ""
            p.unlink()
        elif p.is_symlink() and p.is_dir() and rel.name == ".cargo":
            p.unlink()
    meta["removed_config"] = removed


def vendor(meta):
    if (SRC / "Cargo.toml").is_file():
        where = SRC
    else:
        found = sorted((p for p in SRC.rglob("Cargo.toml")), key=lambda p: (len(p.parts), p))
        if meta["kind"] != "repo" or not found:
            return
        where = found[0].parent
    toolchain = next(Path("/usr/local/rustup/toolchains").iterdir()).name
    env = os.environ | {"CARGO_HOME": "/tmp/cargo", "RUSTUP_TOOLCHAIN": toolchain, "HOME": "/tmp"}
    meta["shipped_lockfile"] = (where / "Cargo.lock").exists()
    p = subprocess.run(["cargo", "vendor", "--versioned-dirs", str(VENDOR)], cwd=where, env=env,
                       capture_output=True, text=True, timeout=600)
    meta["cargo_dir"] = str(where.relative_to(SRC)) if where != SRC else ""
    if p.returncode:
        meta["vendor_error"] = p.stderr.strip()[-1500:]
        return
    (OUT / "vendor-config.toml").write_text(p.stdout.replace('"/out/vendor"', '"/work/vendor"'))


# Import names that differ from the package's name on PyPI.
PYPI = {"PIL": "pillow", "yaml": "pyyaml", "cv2": "opencv-python-headless", "bs4": "beautifulsoup4", "docx": "python-docx",
        "pptx": "python-pptx", "dotenv": "python-dotenv", "sklearn": "scikit-learn", "dateutil": "python-dateutil",
        "fitz": "pymupdf", "jwt": "pyjwt", "git": "gitpython", "google": None}


def third_party_imports():
    """Top-level modules the scripts import that are neither in the standard
    library nor part of the skill. Parses the code, never runs it."""
    own = {p.stem for p in SRC.rglob("*.py")} | {p.name for p in SRC.rglob("*") if p.is_dir()}
    names = set()
    for p in SRC.rglob("*.py"):
        try:
            nodes = list(ast.walk(ast.parse(p.read_text(errors="replace"))))
        except (SyntaxError, ValueError, RecursionError):
            continue
        for n in nodes:
            if isinstance(n, ast.Import):
                names |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                names.add(n.module.split(".")[0])
    return sorted(names - own - set(sys.stdlib_module_names))


def python_packages(meta):
    """Supply what a skill's scripts import, so they run past their first
    lines. Wheels only: unpacking one runs no code, unlike a source package."""
    wanted = {m: PYPI.get(m, m) for m in third_party_imports()}
    dest, failed = OUT / "pydeps", {}
    for module, package in wanted.items():
        if not package or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", package):
            failed[module] = "no known package"
            continue
        p = subprocess.run([sys.executable, "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-cache-dir",
                            "--no-compile", "--only-binary=:all:", "--upgrade", "--target", str(dest), package],
                           capture_output=True, text=True, timeout=300, cwd="/tmp")
        if p.returncode:
            failed[module] = p.stderr.strip()[-300:]
    found = distributions(path=[str(dest)]) if dest.exists() else []
    meta["python_packages"] = {"requested": wanted, "failed": failed,
                               "installed": sorted(f"{d.metadata['Name']}=={d.version}" for d in found)}


def main():
    kind, spec, subpath = sys.argv[1], sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else "")
    meta = {"kind": kind, "spec": spec}
    if Path("/in").exists():
        local(meta)
    elif kind == "crate":
        crate(spec, meta)
    else:
        github(spec, meta, subpath)
    if kind == "skill":  # hash it as published, before anything is removed
        meta["tree_sha256"] = tree_hash(Path("/in") if Path("/in").exists() else SRC)
    neutralise(meta)
    vendor(meta)
    if kind == "skill":
        python_packages(meta)
    VENDOR.mkdir(exist_ok=True)
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1))


main()

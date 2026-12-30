"""Off-the-shelf scanners, each in its own container with no network. A
scanner that fails to run raises, and the caller records that as an error."""
import io
import json
import math
import os
import shutil
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .fetch import container
from .findings import Finding
from .util import CACHE, ROOT, LabError, say

DB = CACHE / "db"
MAX_AGE = 24 * 3600
ECOSYSTEMS = ["crates.io", "PyPI", "GitHub Actions", "npm"]


def update_db(ecosystems, force=False):
    def stale(p):
        return force or not p.exists() or time.time() - p.stat().st_mtime > MAX_AGE

    def get(url):
        with urllib.request.urlopen(url, timeout=120) as r:
            return r.read()

    def osv(eco):
        dest = DB / "osv" / "osv-scalibr" / eco / "all.zip"
        if stale(dest):
            say(f"  updating {eco} vulnerability data")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(get(f"https://osv-vulnerabilities.storage.googleapis.com/{urllib.request.quote(eco)}/all.zip"))

    def rustsec():
        dest = DB / "advisory-db"
        if stale(dest):
            say("  updating RustSec advisories")
            tmp = DB / "advisory-db.new"
            shutil.rmtree(tmp, ignore_errors=True)
            with tarfile.open(fileobj=io.BytesIO(get("https://codeload.github.com/rustsec/advisory-db/tar.gz/main"))) as t:
                t.extractall(tmp, filter="data")
            shutil.rmtree(dest, ignore_errors=True)
            next(tmp.iterdir()).rename(dest)
            tmp.rmdir()
            os.utime(dest)

    DB.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(5) as ex:
        for job in [ex.submit(rustsec), *(ex.submit(osv, e) for e in ecosystems)]:
            job.result()


def cvss3(vector):
    """CVSS 3.x base score from its vector, or None."""
    try:
        m = dict(x.split(":") for x in vector.split("/")[1:])
        w = {"AV": dict(N=.85, A=.62, L=.55, P=.2), "AC": dict(L=.77, H=.44), "UI": dict(N=.85, R=.62)}
        changed = m["S"] == "C"
        pr = dict(N=.85, L=.68 if changed else .62, H=.5 if changed else .27)[m["PR"]]
        cia = dict(H=.56, L=.22, N=0)
        iss = 1 - math.prod(1 - cia[m[k]] for k in "CIA")
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        if impact <= 0:
            return 0.0
        exploit = 8.22 * w["AV"][m["AV"]] * w["AC"][m["AC"]] * pr * w["UI"][m["UI"]]
        return math.ceil(min((1.08 if changed else 1) * (impact + exploit), 10) * 10 - 1e-6) / 10
    except (KeyError, ValueError, AttributeError):
        return None


def level_for(score):
    if score is None:
        return "medium"  # unknown is not harmless
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _json(p, ok, tool):
    if p.returncode not in ok:
        raise LabError(f"{tool} failed ({p.returncode}): {(p.stderr or p.stdout).strip()[-400:]}")
    try:
        return json.loads(p.stdout)
    except ValueError:
        raise LabError(f"{tool} gave unreadable output: {(p.stderr or p.stdout).strip()[-400:]}")


def _mounts(t):
    return [(t.src, "/t/src", "ro"), (t.vendor, "/t/vendor", "ro"), (DB, "/db", "ro"), (ROOT / "analysis/rules", "/rules", "ro")]


def as_dependency(lock, name, version, checksum):
    """A crate's own lock file lists it without a source, as local code, and
    scanners skip local code. Mark it as coming from crates.io, which it did,
    so that its own advisories are reported and not only its dependencies'."""
    entry = f'name = "{name}"\nversion = "{version}"\n'
    if lock.count(entry) != 1:
        raise LabError(f"{name} {version} is not in its own Cargo.lock exactly once")
    return lock.replace(entry, f'{entry}source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{checksum}"\n')


def scan_lock(t):
    """Directory holding the Cargo.lock that advisory scanners should read."""
    d = t.work / "scan-lock"
    if not d.exists():
        lock = (t.src / t.cargo_dir / "Cargo.lock").read_text()
        if t.meta.get("checksum"):
            lock = as_dependency(lock, t.meta["name"], t.meta["version"], t.meta["checksum"])
        d.mkdir()
        (d / "Cargo.lock").write_text(lock)
    return d


def shipped(t):
    """(name, version) of what users of this crate actually build, or None for
    a repo, where everything counts. `cargo tree` only reads manifests."""
    if t.kind != "crate":
        return None
    p = container(["sh", "-c", CARGO_HOME + "exec cargo tree --offline --prefix none --format '{p}' -e normal,build --target all "
                   '--all-features --workspace --manifest-path "$1"', "sh", manifest_path(t)], cargo_mounts(t), check=False, env={"CARGO_HOME": "/tmp/cargo"})
    if p.returncode:
        raise LabError(f"cargo tree failed: {p.stderr.strip()[-300:]}")
    return {(f[0], f[1].removeprefix("v")) for f in (l.split() for l in p.stdout.splitlines()) if len(f) > 1}


def advisory(detector, rule, level, name, version, title, where, used):
    if used is not None and (name, version) not in used:
        level, title = "info", f"{title} (used only by this crate's own tests, so not by its users)"
    return Finding(detector, rule, level, f"{name} {version}: {title}", where)


def cargo_audit(t):
    used = shipped(t)
    j = _json(container(["cargo-audit", "audit", "--json", "--no-fetch", "--stale", "--db", "/db/advisory-db", "-f", "/lock/Cargo.lock"],
                        [*_mounts(t), (t.work / "scan-lock", "/lock", "ro")], check=False), (0, 1), "cargo-audit")
    if j["database"]["advisory-count"] < 500:
        raise LabError("cargo-audit loaded an incomplete advisory database")
    for v in j["vulnerabilities"]["list"]:
        a, p = v["advisory"], v["package"]
        fix = ", ".join(v["versions"]["patched"]) or "none"
        level = level_for(cvss3(a["cvss"]) if a.get("cvss") else None)
        yield advisory("cargo-audit", a["id"], level, p["name"], p["version"], f"{a['title']} (fixed in {fix})", a.get("url") or "", used)
    for kind, items in j.get("warnings", {}).items():
        for w in items:
            a = w.get("advisory") or {}
            p = w["package"]
            yield advisory("cargo-audit", a.get("id", kind), "low", p["name"], p["version"], f"{kind}: {a.get('title', '')}", a.get("url") or "", used)


CARGO_HOME = "mkdir /tmp/cargo && cp /cfg/config.toml /tmp/cargo/ && "


def manifest_path(t):
    return "/".join(filter(None, ["/t/src", t.cargo_dir, "Cargo.toml"]))


def cargo_mounts(t):
    cfg = t.work / "cargo-home"
    cfg.mkdir(exist_ok=True)
    (cfg / "config.toml").write_text(t.vendor_config.replace('"/work/vendor"', '"/t/vendor"'))
    return [*_mounts(t), (cfg, "/cfg", "ro")]


def cargo_deny(t):
    p = container(["sh", "-c", CARGO_HOME + 'exec cargo-deny --offline --format json '
                   '--manifest-path "$1" --config /rules/deny.toml check bans licenses sources', "sh", manifest_path(t)],
                  cargo_mounts(t), check=False, env={"CARGO_HOME": "/tmp/cargo"})
    lines = [json.loads(x) for x in p.stderr.splitlines() if x.startswith("{")]
    if not any(x["type"] == "summary" for x in lines):
        raise LabError(f"cargo-deny failed ({p.returncode}): {p.stderr.strip()[-400:]}")
    for x in lines:
        f = x["fields"]
        if x["type"] == "diagnostic" and f.get("severity") == "error":
            source = "source" in (f.get("code") or "")
            where = (f.get("graphs") or [{}])[0].get("Krate", {})
            yield Finding("cargo-deny", f.get("code") or "error", "medium" if source else "info", f["message"],
                          f"{where.get('name', '')} {where.get('version', '')}".strip())


def osv(t):
    extra = [(t.work / "scan-lock", "/lock", "ro")] if t.cargo_dir is not None else []
    if (packages := t.meta.get("python_packages", {}).get("installed")):
        d = t.work / "scan-python"
        d.mkdir(exist_ok=True)
        (d / "requirements.txt").write_text("\n".join(packages) + "\n")
        extra.append((d, "/python", "ro"))
    p = container(["osv-scanner", "scan", "source", "--format=json", "--offline-vulnerabilities", "--no-resolve", "-r", "/t/src", *(inside for _, inside, _ in extra)],
                  [*_mounts(t), *extra], check=False, env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db/osv"})
    if "Error running" in p.stderr:
        raise LabError(f"osv-scanner: {p.stderr.strip()[-300:]}")
    if p.returncode == 128:  # no lockfiles or manifests to scan
        return
    j = _json(p, (0, 1), "osv-scanner")
    used = shipped(t) if t.cargo_dir is not None else None
    for r in j.get("results") or []:
        for pkg in r["packages"]:
            for g in pkg.get("groups", []):
                score = float(g["max_severity"]) if g.get("max_severity") else None
                ids = sorted({*g["ids"], *g.get("aliases", [])}, key=lambda i: (not i.startswith(("RUSTSEC", "GHSA")), i))
                vuln = next((v for v in pkg["vulnerabilities"] if v["id"] in g["ids"]), {})
                n = pkg["package"]
                informational = any("informational" in (a.get("database_specific") or {}) and a["database_specific"]["informational"]
                                    for a in vuln.get("affected", []))
                yield advisory("osv-scanner", ids[0], "low" if informational else level_for(score), n["name"], n["version"],
                               vuln.get("summary") or ids[0], ", ".join(ids[1:4]), used if n["ecosystem"] == "crates.io" else None)


def places(where):
    return ", ".join(where[:3]) + (f" and {len(where) - 3} more places" if len(where) > 3 else "")


def gitleaks(t):
    p = container(["sh", "-c", "gitleaks dir /t/src --no-banner --redact --exit-code 0 -l error -f json -r /tmp/r && cat /tmp/r"], _mounts(t), check=False)
    groups = {}
    for x in _json(p, (0,), "gitleaks"):
        groups.setdefault((x["RuleID"], x["Description"]), []).append(f"{x['File'].removeprefix('/t/src/')}:{x['StartLine']}")
    for (rule, desc), where in groups.items():
        # Someone else's leaked key, or test data. No danger to a crate's users.
        yield Finding("gitleaks", rule, "info" if t.kind == "crate" else "low", f"Looks like a committed secret ({len(where)}): {desc}",
                      places(where))


def semgrep(t):
    p = container(["semgrep", "scan", "--config", "/rules/semgrep.yaml", "--json", "--metrics=off", "--disable-version-check",
                   "--no-git-ignore", "--quiet", "--jobs=2", "/t/src"], _mounts(t), check=False,
                  env={"SEMGREP_SETTINGS_FILE": "/tmp/s.yml", "SEMGREP_LOG_FILE": "/tmp/log"})
    j = _json(p, (0, 1), "semgrep")
    for e in j.get("errors", []):
        if e.get("level") == "error":
            raise LabError(f"semgrep: {e.get('message', '')[:300]}")
    seen = set()
    for r in j["results"]:
        key = (r["check_id"].split(".")[-1], r["path"].removeprefix("/t/src/"), r["start"]["line"])
        if key not in seen:
            seen.add(key)
            yield Finding("semgrep", key[0], "low", r["extra"]["message"], f"{key[1]}:{key[2]}")


def zizmor(t):
    p = container(["zizmor", "--offline", "--no-exit-codes", "--format=json-v1", "--no-config", "--collect=all", "/t/src"], _mounts(t), check=False)
    groups = {}
    for x in _json(p, (0,), "zizmor"):
        loc = next((l for l in x["locations"] if l["symbolic"].get("kind") == "Primary"), x["locations"][0])
        path = next(iter(loc["symbolic"]["key"].values()))
        path = (path.get("verbatim_path") or path.get("given_path") or "") if isinstance(path, dict) else str(path)
        # A repo's own CI cannot harm someone who only uses its code, so cap at medium.
        level = {"high": "medium", "medium": "medium", "low": "low"}.get(x["determinations"]["severity"].lower(), "info")
        groups.setdefault((x["ident"], level, x["desc"]), []).append(
            f"{path.removeprefix('/t/src/')}:{loc['concrete']['location']['start_point']['row'] + 1}")
    for (ident, level, desc), where in groups.items():
        yield Finding("zizmor", ident, level, f"GitHub workflow: {desc}", places(where))


def plan(t):
    scanners = [gitleaks, semgrep]
    if t.cargo_dir is not None:
        scanners += [cargo_audit, cargo_deny]
    if t.kind != "skill" or t.meta["python_packages"]["installed"] or any(t.src.rglob("*lock*")) or any(t.src.rglob("requirements*.txt")):
        scanners.append(osv)
    # A published crate's workflows never run for the people who depend on it.
    if t.kind != "crate" and (any(t.src.glob(".github/workflows/*.y*ml")) or any(t.src.rglob("action.y*ml"))):
        scanners.append(zizmor)
    return scanners


def scan(t):
    ecosystems = ["crates.io", "PyPI", "GitHub Actions"]
    if any(t.src.rglob("package-lock.json")) or any(t.src.rglob("yarn.lock")) or any(t.src.rglob("pnpm-lock.yaml")):
        ecosystems.append("npm")
    findings, errors, ran = [], [], []
    try:
        update_db(ecosystems)
    except OSError as e:
        errors.append(f"vulnerability data could not be updated: {e}")

    if t.cargo_dir is not None:
        try:
            scan_lock(t)
        except (LabError, OSError) as e:
            errors.append(f"advisory scan is incomplete: {e}")

    def one(s):
        try:
            return s.__name__, list(s(t)), None
        except (LabError, KeyError, TypeError, StopIteration, OSError, ValueError) as e:
            return s.__name__, [], f"scanner {s.__name__.replace('_', '-')} did not complete: {type(e).__name__}: {e}"

    with ThreadPoolExecutor(3) as ex:
        for name, found, err in ex.map(one, plan(t)):
            ran.append(name.replace("_", "-"))
            findings += found
            if err:
                errors.append(err)
    # osv-scanner and cargo-audit overlap on RustSec advisories.
    known = {f.rule for f in findings if f.detector == "cargo-audit"}
    findings = [f for f in findings if not (f.detector == "osv-scanner" and (f.rule in known or known & set(f.where.split(", "))))]
    return list(dict.fromkeys(findings)), errors, ran

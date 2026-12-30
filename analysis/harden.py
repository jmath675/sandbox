"""./audit harden: check the lab's own cluster and images for weaknesses."""
import json
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .cluster import pod_manifest
from .fetch import container
from .scanners import DB, level_for, update_db
from .util import CACHE, DL, IMG, KUBECONFIG, NODE, REPORTS, ROOT, LabError, lock, on_node, run, say

BENCHMARK = "cis-2.0"  # newest CIS benchmark that kube-bench ships


def kube_bench():
    """CIS Kubernetes Benchmark, run on the node itself."""
    with tempfile.TemporaryDirectory() as d:
        with tarfile.open(DL / "kube-bench.tgz") as t:
            t.extractall(d, filter="data")
        on_node("mkdir", "-p", "/opt/kube-bench")
        run(["docker", "cp", "-q", f"{d}/.", f"{NODE}:/opt/kube-bench"])
    p = on_node("/opt/kube-bench/kube-bench", "run", "--config-dir", "/opt/kube-bench/cfg", "--benchmark", BENCHMARK,
                "--targets", "master,etcd,controlplane,node,policies", "--json", check=False)
    try:
        controls = json.loads(p.stdout)["Controls"]
    except (ValueError, KeyError):
        raise LabError(f"kube-bench failed: {(p.stderr or p.stdout)[-300:]}")
    for c in controls:
        for g in c["tests"]:
            for r in g["results"]:
                if r["status"] == "FAIL":
                    yield r["test_number"], r["test_desc"]


def kubescape():
    """NSA hardening guide, against exactly what we deploy."""
    policy = DL / "nsa.json"
    with tempfile.TemporaryDirectory() as d:
        with tarfile.open(DL / "kubescape.tgz") as t:
            (Path(d) / "kubescape").write_bytes(t.extractfile("kubescape").read())
        (Path(d) / "kubescape").chmod(0o755)
        m = Path(d) / "manifests"
        m.mkdir()
        (m / "lab.yaml").write_text((ROOT / "cluster/lab.yaml").read_text())
        (m / "sinkhole.json").write_text(pod_manifest("sinkhole", "audit-sink", "sinkhole", IMG["sinkhole"], ["/labnet", "sinkhole"]))
        (m / "sandbox.json").write_text(pod_manifest("sandbox", "audit-detonate", "sandbox", IMG["runner"], ["sleep", "infinity"],
                                                     gvisor=True, dns="10.0.0.1", memory="4Gi", cpu="4"))
        out = Path(d) / "out.json"
        p = run([Path(d) / "kubescape", "scan", "framework", "nsa", str(m), "--use-from", policy, "--keep-local", "--format", "json",
                 "--output", out], check=False, env={"HOME": d, "PATH": "/usr/bin:/bin", "KS_SKIP_UPDATE_CHECK": "true"})
        if not out.exists():
            raise LabError(f"kubescape failed: {(p.stderr or p.stdout)[-400:]}")
        j = json.loads(out.read_text())
    controls = j["summaryDetails"]["controls"]
    if not controls:
        raise LabError("kubescape evaluated no controls")
    for cid, c in sorted(controls.items()):
        if c["statusInfo"]["status"] == "failed":
            yield cid, c["name"]


def image(name):
    """Known vulnerabilities in one of our images, high and critical only."""
    def scan():
        with tempfile.TemporaryDirectory(dir=CACHE) as d:
            tar, scratch = Path(d) / "i.tar", Path(d) / "scratch"  # unpacked images are too big for a tmpfs
            run(["docker", "save", "-o", tar, IMG[name]], timeout=600)
            tar.chmod(0o644)
            scratch.mkdir()
            Path(d).chmod(0o755)
            scratch.chmod(0o777)
            p = container(["osv-scanner", "scan", "image", "--format=json", "--offline", "--offline-vulnerabilities", "--archive", "/i.tar"],
                          [(tar, "/i.tar", "ro"), (scratch, "/scratch", "rw"), (DB, "/db", "ro")], check=False, timeout=600,
                          env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/db/osv", "TMPDIR": "/scratch"})
        if p.returncode not in (0, 1) or not p.stdout.startswith("{"):
            raise LabError(f"osv-scanner failed on {name}: {p.stderr.strip()[-300:]}")
        for r in json.loads(p.stdout).get("results") or []:
            for pkg in r["packages"]:
                for g in pkg.get("groups", []):
                    if g.get("max_severity") and level_for(float(g["max_severity"])) in ("high", "critical"):
                        n = pkg["package"]
                        yield g["ids"][0], f"{n['name']} {n['version']} (CVSS {g['max_severity']})"
    scan.__name__ = f"image-{name}"
    return scan


def main():
    if not KUBECONFIG.exists():
        raise LabError("the lab is not running. Start it with ./audit up")
    update_db(["Debian", "Go", "PyPI", "crates.io", "Alpine"])
    accepted = json.loads((ROOT / "cluster/accepted.json").read_text())
    failed, report = 0, {}

    def one(check):
        try:
            return check.__name__.replace("_", "-"), list(dict.fromkeys(check())), None
        except (LabError, KeyError, OSError, ValueError) as e:
            return check.__name__.replace("_", "-"), [], f"{type(e).__name__}: {e}"

    # The sinkhole is all our own code, so it must be clean. The others are
    # upstream images holding compilers and Kubernetes itself. Their CVEs are
    # counted, not waived one by one: the fix is a newer base in tools.lock.
    tracked = {f"image-{n}" for n in IMG if n != "sinkhole"}
    checks = [kube_bench, kubescape, *(image(n) for n in IMG)]
    with ThreadPoolExecutor(3) as ex:
        for name, found, err in ex.map(one, checks):
            ok = accepted.get(name, {})
            new = [f for f in found if f[0] not in ok]
            report[name] = {"error": err, "new": new, "accepted": {i: ok[i] for i, _ in found if i in ok}}
            if name in tracked and not err:
                report[name] = {"tracked": found}
                print(f"{name:<16} {len(found)} high or critical in upstream packages (tracked, see docs/threat-model.md)")
                continue
            state = "ERROR" if err else f"{len(new)} new, {len(found) - len(new)} accepted"
            print(f"{name:<16} {state}")
            for i, desc in new[:25]:
                print(f"    {i:<22} {desc[:110]}")
            if err:
                print(f"    {err[:300]}")
            stale = sorted(set(ok) - {i for i, _ in found})
            if stale and not err:
                print(f"    accepted but no longer present, so remove: {', '.join(stale)}")
            failed += bool(new or err)
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "harden.json").write_text(json.dumps(report, indent=1))
    return 1 if failed else 0

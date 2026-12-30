"""Break the lab on purpose and check that it notices. Needs `./audit up`.
Run: python3 tests/lab_failures.py"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analysis import cli, cluster, detonate  # noqa: E402
from analysis.util import LabError, kubectl, on_node  # noqa: E402

CLEAN = str(ROOT / "fixtures/skills/clean")
failures = []


def check(name, ok, detail=""):
    print(f"{'ok' if ok else 'FAILED':<7} {name}  {str(detail)[:140]}", flush=True)
    failures.extend([] if ok else [name])


def refuses(name, text, second_layer=False):
    try:
        with cluster.session("breakage") as s, s.sandbox("x"):
            pass
        check(name, second_layer, "NetworkPolicy, the second layer, held" if second_layer else "sandbox was accepted")
    except LabError as e:
        check(name, text in str(e), e)


def during_run(name, sabotage):
    """Sabotage happens while the target's script runs. It must not pass."""
    original = detonate.phases_for
    fired = []

    def phases(target, ci):
        if not fired and ci:
            fired.append(1)
            sabotage()
        return original(target, ci)
    detonate.phases_for = phases
    try:
        _, data = cli.audit("skill", CLEAN)
        check(name, data["verdict"] == "REVIEW" and data["errors"], data["errors"])
    finally:
        detonate.phases_for = original


fence = cluster.FENCE
cluster.FENCE = "table inet audit_lab\ndelete table inet audit_lab\n"
refuses("no firewall: refuses to run anything", "ISOLATION: the sandbox can reach", second_layer=True)
cluster.FENCE = fence

start = cluster.Session.start
cluster.Session.start = lambda s: (start(s), on_node("pkill", "-f", "labnet capture"), time.sleep(0.3))
refuses("capture not running: refuses to run anything", "")
cluster.Session.start = start

manifest = cluster.pod_manifest
cluster.pod_manifest = lambda *a, **k: manifest(*a, **k).replace('"runtimeClassName": "gvisor", ', "")
refuses("pod without gVisor: refused by the cluster", "must use the gvisor RuntimeClass")
cluster.pod_manifest = manifest

during_run("capture dies during a run: not a pass", lambda: on_node("pkill", "-f", "labnet capture"))
during_run("sinkhole dies during a run: not a pass",
           lambda: kubectl("-n", "audit-sink", "delete", "pod", "sinkhole", "--force", "--grace-period=0"))
print(f"\n{len(failures)} failed" if failures else "\nthe lab noticed every breakage")
sys.exit(bool(failures))

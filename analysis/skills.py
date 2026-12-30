"""skills.lock: remember exactly which skill contents were audited, and
notice when an installed skill no longer matches."""
import json
from pathlib import Path

from .inner.treehash import tree_hash
from .util import LabError


def _load(lock):
    return json.loads(lock.read_text()) if lock.exists() else {}


def add(lock, report):
    r = json.loads(report.read_text())
    if r["kind"] != "skill":
        raise LabError("that report is not for a skill")
    if r["verdict"] == "FAIL":
        raise LabError("refusing to record a skill that failed its audit")
    m = r["meta"]
    name = Path(m.get("subpath") or m["name"]).name
    data = _load(lock)
    data[name] = {"source": m["name"], "subpath": m.get("subpath", ""), "commit": m.get("commit", "local"),
                  "sha256": m["tree_sha256"], "verdict": r["verdict"]}
    lock.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(f"recorded {name} ({r['verdict']})")
    return 0


def verify(lock, directory):
    if not directory.is_dir():
        raise LabError(f"{directory} is not a directory")
    data, bad = _load(lock), 0
    installed = {p.name: p for p in sorted(directory.iterdir()) if p.is_dir()}
    for name, p in installed.items():
        want = data.get(name)
        status = "NOT AUDITED" if not want else "ok" if tree_hash(p) == want["sha256"] else "CHANGED SINCE AUDIT"
        bad += status != "ok"
        print(f"{status:<20} {name}")
    for name in sorted(set(data) - set(installed)):
        print(f"{'not installed':<20} {name}")
    return 1 if bad else 0

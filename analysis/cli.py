"""./audit: vet a crate, agent skill or GitHub repo before adopting it."""
import argparse
import fcntl
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import cluster, fetch, report
from .checks import run_checks
from .detonate import detonate
from .scanners import scan, update_db, ECOSYSTEMS
from .util import CACHE, IMG, KUBECONFIG, ROOT, LabError, say

EXIT = {"NO FINDINGS": 0, "REVIEW": 1, "FAIL": 2}  # 3 means the lab itself failed


def audit(kind, spec, subpath="", command=None):
    if not KUBECONFIG.exists():
        raise LabError("the lab is not running. Start it with ./audit up")
    say(f"auditing {kind} {spec} {subpath}".rstrip())
    t = fetch.fetch(kind, spec, subpath, command)
    # Independent of each other: scanners read one copy, the sandbox runs another.
    with ThreadPoolExecutor(1) as ex:
        scanning = ex.submit(scan, t)
        say("  scanning")
        det, errors, dynamic = observe(t)
        findings, scan_errors, ran = scanning.result()
    findings += run_checks(t) + dynamic
    return t, report.write(t, findings, scan_errors + errors, det, ran)


def observe(t):
    try:
        det = detonate(t, t.out)
        return det, det.pop("errors", []), report.runtime_findings(det, t.out)
    except LabError as e:
        return {"skipped": f"error: {e}", "variants": []}, [f"detonation did not complete: {e}"], []


def show(t, data):
    print(f"\n{data['verdict']}  {t.kind} {t.meta['name']} {t.meta['version']}")
    for e in data["errors"]:
        print(f"  incomplete  {e[:200]}")
    shown = [f for f in data["findings"] if f["level"] != "info"]
    for f in shown[:15]:
        print(f"  {f['level']:<10}  {f['title'][:150]}  [{f['where'][:80]}]")
    if len(shown) > 15:
        print(f"  ... and {len(shown) - 15} more")
    print(f"  report: {t.out.relative_to(ROOT)}/report.md")


def selftest(names):
    """Audit every fixture and compare with what each should trigger."""
    failed = []
    fixtures = sorted(p.parent for p in (ROOT / "fixtures").glob("*/*/expected.json"))
    for d in fixtures:
        if names and d.name not in names:
            continue
        want = json.loads((d / "expected.json").read_text())
        kind = {"crates": "crate", "skills": "skill", "repos": "repo"}[d.parent.name]
        _, got = audit(kind, str(d))
        problems = []
        if got["verdict"] != want["verdict"]:
            problems.append(f"verdict {got['verdict']}, expected {want['verdict']}")
        if got["errors"] and not want.get("errors"):
            problems.append(f"errors: {got['errors']}")
        for w in want.get("findings", []):
            if not any(all(str(v) in str(f[k]) for k, v in w.items()) for f in got["findings"]):
                problems.append(f"missed {w}")
        for w in want.get("absent", []):
            if any(all(str(v) in str(f[k]) for k, v in w.items()) for f in got["findings"]):
                problems.append(f"unexpected {w}")
        print(f"{'FAILED' if problems else 'ok':<7} {d.parent.name}/{d.name}: {got['verdict']}" + "".join(f"\n          {p}" for p in problems), flush=True)
        if problems:
            failed.append(d.name)
    print(f"\n{len(failed)} fixtures failed" if failed else "\nall fixtures behaved as expected")
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="audit", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("up", help="build images, create the cluster and prove it is isolated")
    sub.add_parser("down", help="delete the cluster and images")
    sub.add_parser("update", help="refresh vulnerability data now (otherwise daily)")
    for kind, example in (("crate", "smallvec@1.6.0 or ./path"), ("skill", "owner/repo@ref or ./path"), ("repo", "owner/repo@ref or ./path")):
        p = sub.add_parser(kind, help=f"audit a {kind}")
        p.add_argument("spec", help=example)
        if kind == "skill":
            p.add_argument("subpath", nargs="?", default="", help="the skill's directory inside the repo")
        p.add_argument("--cmd", dest="command", help="run this instead of the default phases")
    p = sub.add_parser("selftest", help="audit the fixtures and check the results")
    p.add_argument("names", nargs="*")
    p = sub.add_parser("harden", help="scan the cluster and images for weaknesses")
    p = sub.add_parser("verify-skills", help="check installed skills against skills.lock")
    p.add_argument("directory", nargs="?", default=str(Path.home() / ".claude/skills"))
    p.add_argument("--lock", default="skills.lock")
    p.add_argument("--add", metavar="REPORT", help="record an audited skill from its report.json")
    a = ap.parse_args(argv)

    CACHE.mkdir(exist_ok=True)
    try:
        if a.cmd == "verify-skills":
            from . import skills
            return skills.add(Path(a.lock), Path(a.add)) if a.add else skills.verify(Path(a.lock), Path(a.directory))
        with open(CACHE / "lock", "w") as lk:
            try:
                fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise LabError("another audit is running")
            if a.cmd == "up":
                cluster.up()
            elif a.cmd == "down":
                cluster.down()
            elif a.cmd == "update":
                update_db(ECOSYSTEMS, force=True)
            elif a.cmd == "selftest":
                return selftest(a.names)
            elif a.cmd == "harden":
                from . import harden
                return harden.main()
            else:
                t, data = audit(a.cmd, a.spec, getattr(a, "subpath", ""), a.command)
                show(t, data)
                return EXIT[data["verdict"]]
    except LabError as e:
        say(f"error: {e}")
        return 3
    return 0

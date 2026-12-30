"""Turn everything collected into findings, a verdict and a readable report."""
import json
import re

from .findings import LEVELS, Finding, verdict


def site(a):
    """Who a request was for, short enough to group a site's many names."""
    if a["blocked"]:
        return a["dst"]
    m = re.match(r"(?:DNS \S+|HTTPS? \S+|TLS to) ([\w.-]+)", a["detail"])
    return ".".join(m[1].rstrip(".").lower().split(".")[-2:]) if m else "an unnamed host"


def network_findings(variants):
    """One finding per site and phase. Every request is in sinkhole.jsonl."""
    groups = {}
    for v in variants:
        for a in v["attempts"]:
            what = a["detail"] or f"{a['proto'].upper()} port {a['port']}"
            if a["blocked"]:
                what = f"{a['proto'].upper()} {a['dst']}:{a['port']} ({a['detail']})"
            groups.setdefault((a["phase"], a["build"], site(a)), []).append(what)
    for (phase, build, to), seen in groups.items():
        # Requests with content say more than lookups, so show those first.
        examples = sorted(dict.fromkeys(seen), key=lambda w: w.startswith("DNS"))
        more = f"; and {len(examples) - 3} other kinds" if len(examples) > 3 else ""
        yield Finding("network", "build-request" if build else "request", "high" if build else "medium",
                      f"Unexpected network requests to {to} ({len(seen)}): {'; '.join(examples[:3])}{more}", phase, fail=build)


def runtime_findings(det, outdir):
    out, seen = [], set()

    def add(f):
        if (f.detector, f.rule, f.title, f.where) not in seen:
            seen.add((f.detector, f.rule, f.title, f.where))
            out.append(f)

    for f in network_findings(det["variants"]):
        add(f)
    for v in det["variants"]:
        for l in v["leaks"]:
            add(Finding("canary", "secret-sent", "critical", f"Sent a planted secret ({l['canary']}, {l['encoding']})",
                        f"{l['phase']}: {re.sub(r'\\s+', ' ', l['where'])}", fail=True))
        for p in v["phases"]:
            log = (outdir / p["log"]).read_text(errors="replace")
            if p["name"] == "miri":
                if (m := re.search(r"error: Undefined Behavior: (.*)", log)):
                    at = re.search(r"(?:-->|at) ((?!/)\S+\.rs:\d+)", log[m.start():])  # skip the standard library
                    add(Finding("miri", "undefined-behaviour", "medium", f"Undefined behaviour: {m[1][:200]}", at[1] if at else ""))
                elif p["exit"]:
                    add(Finding("miri", "incomplete", "info", "Miri could not finish (slow tests, or an unsupported system call)", p["log"]))
            elif p["name"] == "clippy":
                for line in log.splitlines():
                    if line.startswith("{") and '"level":"error"' in line:
                        try:
                            m = json.loads(line)["message"]
                        except (ValueError, KeyError):
                            continue
                        if (m.get("code") or {}).get("code", "").startswith("clippy::"):
                            sp = m["spans"][0] if m["spans"] else {}
                            add(Finding("clippy", m["code"]["code"], "low", m["message"][:200], f"{sp.get('file_name', '')}:{sp.get('line_start', '')}"))
            elif p["exit"] and not p["build"]:
                add(Finding("run", "non-zero-exit", "info", f"'{p['name']}' exited with {p['exit']} (common without arguments or a network)", p["log"]))
    return out


def write(target, findings, errors, det, ran):
    order = {l: i for i, l in enumerate(LEVELS)}
    findings.sort(key=lambda f: (not f.fail, -order[f.level], f.detector, f.rule))
    v = verdict(findings, errors)
    data = {"verdict": v, "kind": target.kind, "spec": target.spec, "meta": target.meta, "input_sha256": target.digest,
            "errors": errors, "findings": [f.dict() for f in findings], "scanners": ran, "detonation": det}
    (target.out / "report.json").write_text(json.dumps(data, indent=1))

    esc = lambda s: re.sub(r"\s+", " ", str(s)).replace("|", "\\|").replace("<", "&lt;").replace("`", "'")
    n = lambda x: f"{x} finding" + ("" if x == 1 else "s")
    main = [f for f in findings if f.level != "info"]
    info = [f for f in findings if f.level == "info"]
    attempts = sum(len(r["attempts"]) for r in det["variants"])
    L = [f"# {v}: {esc(target.kind)} {esc(target.meta['name'])} {esc(target.meta['version'])}", ""]
    L += [{"FAIL": "Do not adopt this without understanding every item marked high or critical.",
           "REVIEW": "Nothing conclusive, but a person should read the items below before adopting this.",
           "NO FINDINGS": "Nothing was found. That is not proof of safety: code can wait for a date, a real user or a real "
                          "network, or notice that it is in a sandbox."}[v], ""]
    if errors:
        L += ["## The audit was incomplete", "", *(f"- {esc(e)}" for e in errors), ""]
    if main:
        L += [f"## {n(len(main))}", "", "| Level | Detector | What | Where |", "|---|---|---|---|"]
        L += [f"| {f.level} | {f.detector} | {esc(f.title)} | {esc(f.where)} |" for f in main[:200]] + [""]
    L += ["## What ran", ""]
    if det["variants"]:
        for r in det["variants"]:
            L += [f"- **{r['variant']} environment:** " + ", ".join(
                f"{esc(p['name'])} ({'ok' if p['exit'] == 0 else 'exit ' + str(p['exit'])})" for p in r["phases"])]
        L += [f"- **Network attempts seen:** {attempts}"]
    else:
        L += [f"- **Not executed:** {esc(det.get('skipped', 'unknown'))}"]
    L += [f"- **Scanners:** {', '.join(ran)}", f"- **Input SHA-256:** {target.digest}", ""]
    if info:
        L += ["## For context", "", *(f"- {esc(f.title)}" + (f" ({esc(f.where)})" if f.where else "") for f in info[:60]), ""]
    (target.out / "report.md").write_text("\n".join(L))
    return data

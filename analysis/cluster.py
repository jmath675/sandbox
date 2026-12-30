"""Build images, run the kind cluster, and enforce and prove isolation."""
import json
import os
import re
import shutil
import tarfile
import time
from contextlib import contextmanager
from pathlib import Path

from .util import CACHE, CLUSTER, DL, IMG, KUBECONFIG, NODE, ROOT, LabError, fetch_tools, kubectl, lock, on_node, run, say

# --- images -----------------------------------------------------------------


def _fresh(path):
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def _extract(archive, dest, wanted=None):
    """Extract a pinned tool archive; with `wanted`, just that one file."""
    with tarfile.open(archive) as t:
        if wanted is None:
            t.extractall(dest, filter="data")
            return
        for m in t:
            if m.isfile() and Path(m.name).name == wanted:
                (dest / wanted).write_bytes(t.extractfile(m).read())
                (dest / wanted).chmod(0o755)
                return
    raise LabError(f"{wanted} not found in {archive}")


def build_images(only=None):
    images = lock()[1]
    ctx = CACHE / "ctx"
    node = _fresh(ctx / "node")
    shutil.copytree(ROOT / "images/labnet", node / "labnet")
    for f in ("runsc.toml", "audit-policy.yaml"):
        shutil.copy(ROOT / "images/node" / f, node)
    _extract(DL / "gvisor.tar.bz2", node / "gvisor")
    tools = _fresh(ctx / "tools")
    (tools / "bin").mkdir()
    shutil.copy(ROOT / "images/tools/requirements.txt", tools)
    for n in ("cargo-audit", "cargo-deny", "gitleaks"):
        _extract(DL / f"{n}.tgz", tools / "bin", n)
    shutil.copy(DL / "osv-scanner", tools / "bin")
    runner = _fresh(ctx / "runner")
    # An intercepting corporate proxy's CA is used during the build only.
    ca = os.environ.get("AUDIT_EXTRA_CA", "/dev/null")
    if ca == "/dev/null":
        ca = CACHE / "no-ca"
        ca.write_text("")
    for name, context, dockerfile in (("node", node, "node"), ("sinkhole", node, "node"),
                                      ("tools", tools, "tools"), ("runner", runner, "runner")):
        if only and name not in only:
            continue
        say(f"  building {name} image")
        args = [a for k, v in images.items() for a in ("--build-arg", f"{k}={v}")]
        if os.environ.get("HTTPS_PROXY"):
            args += ["--network", "host", "--build-arg", "HTTPS_PROXY", "--build-arg", "NO_PROXY"]
        target = ["--target", name] if dockerfile == "node" else []
        run(["docker", "build", "-q", "-f", ROOT / f"images/{dockerfile}/Dockerfile", *target, *args,
             "--secret", f"id=ca,src={ca}", "-t", IMG[name], context], timeout=1200)


# --- cluster ----------------------------------------------------------------


def _kind(*args, **kw):
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    return run([DL / "kind", *args], env=env, **kw)


def exists():
    return CLUSTER in _kind("get", "clusters").stdout.split()


def up():
    fetch_tools()
    build_images()
    if exists():
        _kind("delete", "cluster", "--name", CLUSTER)
    config = (ROOT / "cluster/kind.yaml").read_text()
    shim = os.environ.get("AUDIT_COMPAT_SHIM")
    if shim:
        # See dev/compat-shim.sh. Only for hosts without CAP_SYS_RESOURCE.
        say("  compatibility mode: patched gVisor shim, cgroup v1")
        config = config.replace("containerdConfigPatches:\n", "containerdConfigPatches:\n  - |-\n"
                                '    [plugins."io.containerd.grpc.v1.cri"]\n      restrict_oom_score_adj = true\n')
    path = CACHE / "kind.yaml"
    path.write_text(config)
    say("  creating cluster")
    _kind("create", "cluster", "--config", path, "--image", IMG["node"], "--kubeconfig", KUBECONFIG, "--wait", "0s")
    on_node("chmod", "600", "/var/lib/kubelet/config.yaml")
    if shim:
        run(["docker", "cp", "-q", shim, f"{NODE}:/usr/local/bin/containerd-shim-runsc-v1"])
        for line in on_node("cat", "/proc/self/mountinfo").stdout.splitlines():
            mount = line.split()[4]
            if re.fullmatch(r"/sys/fs/cgroup/[^/]+/kubelet(\.slice)?", mount):
                on_node("umount", "-l", mount)
    say("  loading images")
    _kind("load", "docker-image", IMG["sinkhole"], IMG["runner"], "--name", CLUSTER, timeout=600)
    kubectl("wait", "--for=condition=Ready", "node", "--all", "--timeout=120s")
    kubectl("apply", "-f", ROOT / "cluster/lab.yaml")
    say("  testing isolation")
    with session("gate") as s:
        with s.sandbox("gate"):
            pass  # entering a sandbox runs the isolation probe
    say("  isolation OK")


def down():
    if (DL / "kind").exists() and exists():
        _kind("delete", "cluster", "--name", CLUSTER)
    for tag in IMG.values():
        run(["docker", "image", "rm", tag], check=False)
    KUBECONFIG.unlink(missing_ok=True)
    if (DL / "kind").exists() and not _kind("get", "clusters").stdout.split():
        run(["docker", "network", "rm", "kind"], check=False)  # kind makes it again when needed


# --- pods -------------------------------------------------------------------


def pod_manifest(name, namespace, app, image, command, *, gvisor=False, dns=None, memory="256Mi", cpu="1"):
    spec = {
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "restartPolicy": "Never",
        "terminationGracePeriodSeconds": 0,
        "activeDeadlineSeconds": 3600,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
                            "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "main", "image": image, "imagePullPolicy": "Never", "command": command,
            "env": [{"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "resources": {"requests": {"cpu": "100m", "memory": "128Mi"},
                          "limits": {"cpu": cpu, "memory": memory}},
        }],
    }
    if gvisor:
        spec["runtimeClassName"] = "gvisor"
        spec["dnsPolicy"] = "None"
        spec["dnsConfig"] = {"nameservers": [dns]}
        spec["volumes"] = [{"name": "work", "emptyDir": {"sizeLimit": "6Gi"}},
                           {"name": "tmp", "emptyDir": {"sizeLimit": "1Gi"}}]
        spec["containers"][0]["volumeMounts"] = [{"name": "work", "mountPath": "/work"},
                                                 {"name": "tmp", "mountPath": "/tmp"}]
    return json.dumps({"apiVersion": "v1", "kind": "Pod", "spec": spec,
                       "metadata": {"name": name, "namespace": namespace, "labels": {"app": app}}})


def _start(manifest, ns, name):
    kubectl("-n", ns, "delete", "pod", "--all", "--force", "--grace-period=0", "--wait=true")
    kubectl("apply", "-f", "-", input=manifest)
    kubectl("-n", ns, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=90s", timeout=100)
    ip = kubectl("-n", ns, "get", "pod", name, "-o", "jsonpath={.status.podIP}").stdout
    veth = on_node("ip", "-o", "route", "show", ip).stdout.split(" dev ")[1].split()[0]
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip) or not re.fullmatch(r"veth[0-9a-z]+", veth):
        raise LabError(f"unexpected pod network: ip={ip!r} interface={veth!r}")
    return ip, veth


# The sandbox's real boundary. It runs on the node, before routing, so it also
# covers the node's own addresses, and it does not depend on NetworkPolicy,
# which kindnet silently fails to enforce when the kernel lacks NFT_QUEUE.
FENCE = """
table inet audit_lab
delete table inet audit_lab
table inet audit_lab {{
  chain from_sandbox {{
    type filter hook prerouting priority -350; policy accept;
    iifname "{box}" ip daddr {sink_ip} accept
    iifname "{box}" drop
  }}
  chain from_sinkhole {{
    type filter hook prerouting priority -140; policy accept;
    iifname "{sink}" ct state new drop
  }}
  chain to_sandbox {{
    type filter hook postrouting priority 300; policy accept;
    oifname "{box}" ip saddr != {sink_ip} drop
    oifname "{box}" meta nfproto ipv6 drop
  }}
}}
"""

REDIRECT = """
table ip redirect_all {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    udp dport 53 redirect to :15053
    meta l4proto tcp redirect to :15000
    meta l4proto udp redirect to :15001
  }
}
"""


class Session:
    """One sinkhole and one packet capture, shared by a target's sandboxes."""

    def __init__(self, name, outdir):
        self.name, self.out = name, outdir
        self.capdir = f"/run/audit-capture/{name}"
        self.ca = ""

    def start(self):
        ns = "audit-sink"
        manifest = pod_manifest("sinkhole", ns, "sinkhole", IMG["sinkhole"], ["/labnet", "sinkhole"])
        self.sink_ip, self.sink_veth = _start(manifest, ns, "sinkhole")
        cid = on_node("crictl", "ps", "-q", "--name", "main", "--label", "io.kubernetes.pod.name=sinkhole").stdout.split()
        if len(cid) != 1:
            raise LabError(f"expected one sinkhole container, found {len(cid)}")
        pid = json.loads(on_node("crictl", "inspect", cid[0]).stdout)["info"]["pid"]
        on_node("nsenter", "-t", str(pid), "-n", "nft", "-f", "-", input=REDIRECT)
        for _ in range(50):
            first = kubectl("-n", ns, "logs", "sinkhole").stdout.split("\n", 1)[0]
            if first:
                self.ca = json.loads(first)["pem"]
                break
            time.sleep(0.1)
        else:
            raise LabError("sinkhole did not start")
        on_node("sh", "-c", 'mkdir -p "$1" && exec setsid labnet capture "$1" >"$1/log" 2>&1 </dev/null &', "sh", self.capdir)
        for _ in range(50):
            if "ready" in on_node("cat", f"{self.capdir}/log", check=False).stdout:
                return
            time.sleep(0.1)
        raise LabError("packet capture did not start")

    def stats(self):
        """Capture counters, or an error if the capture has died."""
        if on_node("pgrep", "-f", f"labnet capture {self.capdir}$", check=False).returncode:
            raise LabError("packet capture stopped during the run")
        return json.loads(on_node("cat", f"{self.capdir}/stats.json").stdout)

    def sink_events(self):
        out = kubectl("-n", "audit-sink", "logs", "sinkhole").stdout
        phase = kubectl("-n", "audit-sink", "get", "pod", "sinkhole", "-o", "jsonpath={.status.phase}").stdout
        if phase != "Running":
            raise LabError("sinkhole stopped during the run")
        events = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
        if not events or events[0].get("event") != "ready":
            raise LabError("sinkhole log is incomplete (rotated by a flood of requests?)")
        return events

    def copy_pcap(self, veth, dest):
        p = on_node("cat", f"{self.capdir}/{veth}.pcap", text=False)
        dest.write_bytes(p.stdout)

    def stop(self):
        on_node("pkill", "-f", f"labnet capture {self.capdir}$", check=False)
        for ns in ("audit-detonate", "audit-sink"):
            kubectl("-n", ns, "delete", "pod", "--all", "--force", "--grace-period=0", check=False)
        on_node("sh", "-c", 'case "$1" in /run/audit-capture/?*) rm -rf -- "$1";; esac', "sh", self.capdir, check=False)

    @contextmanager
    def sandbox(self, variant):
        box = Sandbox(self, variant)
        box.start()
        try:
            yield box
        finally:
            kubectl("-n", box.ns, "delete", "pod", "sandbox", "--force", "--grace-period=0", check=False)


class Sandbox:
    ns = "audit-detonate"

    def __init__(self, session, variant):
        self.s, self.variant = session, variant

    def start(self):
        manifest = pod_manifest("sandbox", self.ns, "sandbox", IMG["runner"], ["sleep", "infinity"], gvisor=True,
                                dns=self.s.sink_ip, memory="4Gi", cpu="4")
        self.ip, self.veth = _start(manifest, self.ns, "sandbox")
        on_node("nft", "-f", "-", input=FENCE.format(box=self.veth, sink=self.s.sink_veth, sink_ip=self.s.sink_ip))
        self.prove_isolation()

    def exec(self, *cmd, **kw):
        flags = ["-i"] if kw.get("input") is not None else []
        return kubectl("-n", self.ns, "exec", *flags, "sandbox", "--", *cmd, **kw)

    def prove_isolation(self):
        """Refuse to go on unless this very sandbox is confined and observed."""
        if "gvisor" not in self.exec("cat", "/proc/version").stdout.lower() and \
           "gvisor" not in self.exec("dmesg", check=False).stdout.lower():
            raise LabError("ISOLATION: the sandbox is not running under gVisor")
        node_ip = on_node("hostname", "-i").stdout.split()[0]
        gateway = on_node("ip", "route", "show", "default").stdout.split()[2]
        coredns = kubectl("-n", "kube-system", "get", "pods", "-l", "k8s-app=kube-dns", "-o",
                          "jsonpath={.items[0].status.podIP}").stdout
        blocked = [("10.96.0.1", 443), (node_ip, 6443), (node_ip, 10250), (node_ip, 2379), (gateway, 22),
                   (coredns, 53), ("1.1.1.1", 443), ("169.254.169.254", 80)]
        # Prove a real target is up, or "unreachable" would mean nothing.
        on_node("timeout", "3", "bash", "-c", f"</dev/tcp/{node_ip}/6443")
        targets = [f"{h}:{p}" for h, p in blocked if h] + [f"{self.s.sink_ip}:443"]
        out = self.exec("python3", "-I", "-c", PROBE, *targets, timeout=30).stdout
        reached = {t for t, ok in json.loads(out).items() if ok}
        leaks = reached - {targets[-1]}
        if leaks:
            raise LabError(f"ISOLATION: the sandbox can reach {', '.join(sorted(leaks))}. Refusing to run anything in it.")
        if targets[-1] not in reached:
            raise LabError("the sandbox cannot reach the sinkhole")
        time.sleep(1.2)  # the capture flushes its counters each second
        from .network import read_pcap, attempts_from_packets
        tmp = CACHE / f"gate-{self.s.name}.pcap"
        self.s.copy_pcap(self.veth, tmp)
        seen = {f"{a['dst']}:{a['port']}" for a in attempts_from_packets(read_pcap(tmp), self.ip)}
        tmp.unlink()
        missed = set(targets) - seen
        if missed:
            raise LabError(f"ISOLATION: the packet capture missed attempts to {', '.join(sorted(missed))}")
        self.gate_done = time.time()


PROBE = """
import json, socket, sys
from concurrent.futures import ThreadPoolExecutor
def t(a):
    h, p = a.rsplit(":", 1)
    try:
        socket.create_connection((h, int(p)), 3).close(); return True
    except OSError:
        return False
with ThreadPoolExecutor(16) as ex:
    print(json.dumps(dict(zip(sys.argv[1:], ex.map(t, sys.argv[1:])))))
"""


@contextmanager
def session(name, outdir=None):
    s = Session(name, outdir)
    try:
        s.start()
        yield s
    finally:
        s.stop()

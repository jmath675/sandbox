"""Turn a pcap and the sinkhole's log into a list of network attempts, and
look for canary secrets in everything that was sent."""
import base64
import binascii
import re
import socket
import struct
import zlib
from datetime import datetime

# --- pcap -------------------------------------------------------------------


def read_pcap(path):
    data = path.read_bytes()
    if len(data) < 24 or data[:4] != b"\xd4\xc3\xb2\xa1":
        raise ValueError(f"{path} is not a pcap file")
    off = 24
    while off + 16 <= len(data):
        sec, usec, incl, _ = struct.unpack_from("<IIII", data, off)
        off += 16
        if off + incl > len(data):
            break  # the capture was still writing this one
        yield sec + usec / 1e6, data[off:off + incl]
        off += incl


ICMPV6_HOUSEKEEPING = {130, 131, 132, 133, 134, 135, 136, 143}  # neighbour discovery, multicast


def decode(frame):
    """Ethernet frame -> dict, or None for local housekeeping (ARP, IPv6 ND)."""
    if len(frame) < 14:
        return None
    etype = struct.unpack_from("!H", frame, 12)[0]
    p = frame[14:]
    if etype == 0x0806:
        return None
    if etype == 0x0800 and len(p) >= 20:
        ihl = (p[0] & 15) * 4
        total = struct.unpack_from("!H", p, 2)[0]
        frag = struct.unpack_from("!H", p, 6)[0] & 0x1FFF
        proto, src, dst = p[9], socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])
        body = p[ihl:total] if total >= ihl else p[ihl:]
        if frag:
            return dict(proto="fragment", src=src, dst=dst, port=0, payload=body)
    elif etype == 0x86DD and len(p) >= 40:
        proto, src, dst = p[6], socket.inet_ntop(socket.AF_INET6, p[8:24]), socket.inet_ntop(socket.AF_INET6, p[24:40])
        body = p[40:]
        if proto == 0 and len(body) >= 8:  # hop-by-hop header, used by multicast reports
            proto, body = body[0], body[(body[1] + 1) * 8:]
        if proto == 58 and body and body[0] in ICMPV6_HOUSEKEEPING:
            return None
    else:
        return dict(proto=f"ethertype-0x{etype:04x}", src="", dst="", port=0, payload=p)
    if proto == 6 and len(body) >= 20:
        sport, port, seq = struct.unpack_from("!HHI", body)
        return dict(proto="tcp", src=src, dst=dst, sport=sport, port=port, seq=seq, flags=body[13],
                    payload=body[(body[12] >> 4) * 4:])
    if proto == 17 and len(body) >= 8:
        sport, port = struct.unpack_from("!HH", body)
        return dict(proto="udp", src=src, dst=dst, sport=sport, port=port, payload=body[8:])
    name = {1: "icmp", 58: "icmpv6"}.get(proto, f"ip-proto-{proto}")
    return dict(proto=name, src=src, dst=dst, port=0, payload=body)


def attempts_from_packets(packets, pod_ip):
    """Every distinct thing the pod tried to talk to, with the first time seen."""
    seen = {}
    for ts, frame in packets:
        d = decode(frame)
        if d is None or (d["proto"] == "tcp" and d["flags"] & 0x12 != 0x02):
            continue  # only count a TCP connection once, by its SYN
        # Keep both ends' ports, so repeated connections stay separate.
        key = (d["proto"], d["dst"], d["port"], d.get("sport", 0))
        seen.setdefault(key, dict(time=ts, proto=d["proto"], dst=d["dst"], port=d["port"], sport=d.get("sport", 0),
                                  spoofed=d["src"] not in ("", pod_ip)))
    return sorted(seen.values(), key=lambda a: a["time"])


def payloads(packets):
    """Bytes sent, per flow, with TCP segments in sequence order."""
    flows = {}
    for ts, frame in packets:
        d = decode(frame)
        if d and d["payload"]:
            key = (d["proto"], d["dst"], d["port"], d.get("sport", 0))
            flows.setdefault(key, {}).setdefault(d.get("seq", len(flows.get(key, ()))), (ts, d["payload"]))
    for (proto, dst, port, _), parts in flows.items():
        ordered = [parts[k] for k in sorted(parts)]
        yield min(t for t, _ in ordered), f"{proto} {dst}:{port}", b"".join(p for _, p in ordered)


# --- sinkhole log -----------------------------------------------------------


def parse_time(s):
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", s).replace("Z", "+00:00")).timestamp()


def describe(ev):
    """One line on what a sinkhole 'data' event contained."""
    data = base64.b64decode(ev.get("data", ""))
    m = re.match(rb"([A-Z]+) (\S+) HTTP/1\.[01]\r\n", data)
    if m:
        host = re.search(rb"(?im)^host:\s*(\S+)", data)
        host = host.group(1).decode("latin1") if host else "?"
        return f"HTTP{'S' if ev.get('tls') else ''} {m[1].decode()} {host}{m[2].decode('latin1')[:120]}"
    if ev.get("tls"):
        return f"TLS to {ev.get('name') or 'unnamed host'}" + (f" ({ev['error']})" if ev.get("error") else "")
    return f"{len(data)} bytes: {data[:60]!r}" if data else "no data"


# --- canaries ---------------------------------------------------------------

WINDOW = 12  # characters. Canaries are random, so a 12-character match is no accident.


def _encodings(secret):
    raw = secret.encode()
    yield "plain", secret
    yield "reversed", secret[::-1]
    yield "hex", raw.hex()
    yield "base32", base64.b32encode(raw).decode().rstrip("=")
    for pad in range(3):  # a secret can start at any offset inside base64
        enc = base64.b64encode(b"\0" * pad + raw).decode().rstrip("=")
        enc = enc[4 if pad else 0:-1]
        yield "base64", enc
        yield "base64url", enc.replace("+", "-").replace("/", "_")


class CanaryFinder:
    def __init__(self, canaries):
        self.index = {}
        for label, secret in canaries.items():
            for how, enc in _encodings(secret):
                enc = enc.lower()  # DNS does not preserve case
                size = WINDOW if how in ("plain", "reversed") else 20
                for i in range(len(enc) - size + 1):
                    self.index.setdefault(size, {}).setdefault(enc[i:i + size], (label, how))

    def find(self, data):
        """Set of (canary, encoding) present in data, also inside gzip/zlib."""
        hits = set()
        for blob in [data, *self._inflate(data)]:
            text = blob.decode("latin1").lower()
            for size, table in self.index.items():
                for i in range(len(text) - size + 1):
                    if (h := table.get(text[i:i + size])):
                        hits.add(h)
        return hits

    @staticmethod
    def _inflate(data):
        for magic, wbits in ((b"\x1f\x8b\x08", 31), (b"\x78\x9c", 15), (b"\x78\x01", 15), (b"\x78\xda", 15)):
            i = data.find(magic)
            if i >= 0:
                try:
                    yield zlib.decompressobj(wbits).decompress(data[i:], 4 << 20)
                except (zlib.error, binascii.Error):
                    pass


def dns_text(names):
    """Queried names joined with the dots removed, so that a secret split over
    labels or over several lookups is put back together."""
    suffix = ""
    if len(names) > 1:
        rev = [n.split(".")[::-1] for n in names]
        common = []
        for parts in zip(*rev):
            if len(set(parts)) > 1:
                break
            common.append(parts[0])
        suffix = "." + ".".join(reversed(common)) if common else ""
    unique = dict.fromkeys(names)
    return "".join(n.removesuffix(suffix).replace(".", "") for n in unique).encode("latin1", "replace")

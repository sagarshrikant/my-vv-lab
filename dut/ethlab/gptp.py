"""gPTP (IEEE 802.1AS) message builder, parser and trace analyzer.

SIMPLIFIED on purpose: headers follow the PTPv2 layout (34 bytes, transportSpecific = 1),
message bodies are reduced (no Follow_Up information TLV). The analyzer works on any pcap,
so it can also be pointed at a real capture from a device (open it in Wireshark with the
filter `ptp`). The generator creates synthetic traces with injectable faults, which is how
the analyzer itself is tested.

Usage:  python -m ethlab.gptp capture.pcap
"""
from __future__ import annotations

import struct
import sys
from dataclasses import dataclass

from .frames import make_frame, mac_bytes, parse_frame

GPTP_MAC = "01:80:c2:00:00:0e"      # link-local multicast used by 802.1AS
PTP_DEFAULT_MAC = "01:1b:19:00:00:00"  # default PTP-over-Ethernet multicast: wrong for gPTP
ETH_PTP = 0x88F7
SYNC, PDELAY_REQ, PDELAY_RESP, FOLLOW_UP, PDELAY_RESP_FU = 0x0, 0x2, 0x3, 0x8, 0xA
NAMES = {SYNC: "Sync", PDELAY_REQ: "Pdelay_Req", PDELAY_RESP: "Pdelay_Resp",
         FOLLOW_UP: "Follow_Up", PDELAY_RESP_FU: "Pdelay_Resp_Follow_Up"}
PORT_ID = bytes.fromhex("020000fffe000001") + struct.pack("!H", 1)
_HDR = "!BBHBBH8sI10sHBb"           # 34-byte PTPv2 common header


def _header(msg_type: int, length: int, seq: int, log_interval: int, control: int,
            flags: int = 0x0208, port_id: bytes = PORT_ID) -> bytes:
    return struct.pack(_HDR, (1 << 4) | msg_type, 2, length, 0, 0, flags, bytes(8), 0,
                       port_id, seq & 0xFFFF, control, log_interval)


def _timestamp(t: float) -> bytes:
    sec = int(t)
    return sec.to_bytes(6, "big") + int((t - sec) * 1e9).to_bytes(4, "big")


def build(msg_type: int, seq: int, t: float = 0.0, dst: str = GPTP_MAC,
          src: str = "02:00:00:00:00:01") -> bytes:
    if msg_type == SYNC:
        body = _header(SYNC, 44, seq, -3, 0) + bytes(10)
    elif msg_type == FOLLOW_UP:
        body = _header(FOLLOW_UP, 44, seq, -3, 2) + _timestamp(t)
    elif msg_type == PDELAY_REQ:
        body = _header(PDELAY_REQ, 54, seq, 0, 5, flags=0x0008) + bytes(20)
    elif msg_type in (PDELAY_RESP, PDELAY_RESP_FU):
        body = _header(msg_type, 54, seq, 0, 5, flags=0x0008) + _timestamp(t) + PORT_ID
    else:
        raise ValueError(f"unsupported message type {msg_type}")
    return make_frame(dst, src, body, etype=ETH_PTP)


@dataclass(frozen=True)
class PtpMsg:
    msg_type: int
    seq: int
    port_id: bytes
    transport_specific: int
    dst: bytes

    @property
    def name(self) -> str:
        return NAMES.get(self.msg_type, f"type{self.msg_type}")


def parse(data: bytes) -> PtpMsg | None:
    pf = parse_frame(data)
    if pf is None or pf.etype != ETH_PTP or len(pf.payload) < 34:
        return None
    b0, _ver, _len, _dom, _res, _flags, _corr, _res2, port_id, seq, _ctl, _li = struct.unpack(
        _HDR, pf.payload[:34])
    return PtpMsg(b0 & 0x0F, seq, port_id, b0 >> 4, pf.dst)


# ---- synthetic traces with injectable faults ------------------------------
def generate_trace(n_sync: int = 20, interval_s: float = 0.125, pdelay_every: int = 8,
                   drop_followup=(), late_followup=None, skip_seq=(), duplicate_seq=(),
                   jitter=None, drop_pdelay_resp=(), wrong_dest: bool = False):
    """Return [(timestamp, frame)]. Each keyword injects one kind of fault."""
    late_followup, jitter = late_followup or {}, jitter or {}
    dst = PTP_DEFAULT_MAC if wrong_dest else GPTP_MAC
    trace, seq, pd_seq = [], 0, 0
    for i in range(n_sync):
        if i in skip_seq:
            seq += 1
        this_seq = seq - 1 if i in duplicate_seq else seq
        t = i * interval_s + jitter.get(i, 0.0)
        trace.append((t, build(SYNC, this_seq, dst=dst)))
        if i not in drop_followup:
            trace.append((t + late_followup.get(i, 0.001), build(FOLLOW_UP, this_seq, t, dst=dst)))
        seq = this_seq + 1
        if i % pdelay_every == 0:
            trace.append((t + 0.050, build(PDELAY_REQ, pd_seq, dst=dst)))
            if pd_seq not in drop_pdelay_resp:
                trace.append((t + 0.051, build(PDELAY_RESP, pd_seq, t, dst=dst)))
                trace.append((t + 0.052, build(PDELAY_RESP_FU, pd_seq, t, dst=dst)))
            pd_seq += 1
    return sorted(trace, key=lambda item: item[0])


# ---- analysis ----------------------------------------------------------------
@dataclass(frozen=True)
class Finding:
    rule: str
    detail: str


def analyze(trace, sync_interval_s: float = 0.125, followup_max_s: float = 0.010,
            interval_tol: float = 0.30, pdelay_max_s: float = 0.010) -> list[Finding]:
    msgs = [(t, m) for t, d in trace if (m := parse(d)) is not None]
    out: list[Finding] = []
    for _, m in msgs:
        if m.dst != mac_bytes(GPTP_MAC):
            out.append(Finding("wrong_dest_mac", f"{m.name} seq {m.seq} sent to {m.dst.hex(':')}"))
        if m.transport_specific != 1:
            out.append(Finding("wrong_transport_specific", f"{m.name} seq {m.seq}"))

    syncs = [(t, m) for t, m in msgs if m.msg_type == SYNC]
    follow = [(t, m) for t, m in msgs if m.msg_type == FOLLOW_UP]
    for t, s in syncs:
        later = [tf for tf, f in follow if f.seq == s.seq and f.port_id == s.port_id and tf >= t]
        if not later:
            out.append(Finding("missing_followup", f"Sync seq {s.seq} has no Follow_Up"))
        elif later[0] - t > followup_max_s:
            out.append(Finding("late_followup", f"Sync seq {s.seq}: Follow_Up after {(later[0]-t)*1000:.1f} ms"))
    known = {(s.port_id, s.seq) for _, s in syncs}
    for _, f in follow:
        if (f.port_id, f.seq) not in known:
            out.append(Finding("orphan_followup", f"Follow_Up seq {f.seq} without Sync"))

    for (t0, a), (t1, b) in zip(syncs, syncs[1:]):
        if b.seq == a.seq:
            out.append(Finding("duplicate_sequence", f"Sync seq {b.seq} repeated"))
        elif b.seq != (a.seq + 1) & 0xFFFF:
            out.append(Finding("sequence_gap", f"Sync seq {a.seq} followed by {b.seq}"))
        if abs((t1 - t0) - sync_interval_s) > interval_tol * sync_interval_s:
            out.append(Finding("interval_out_of_tolerance",
                               f"Sync interval {(t1-t0)*1000:.1f} ms (nominal {sync_interval_s*1000:.0f} ms)"))

    reqs = [(t, m) for t, m in msgs if m.msg_type == PDELAY_REQ]
    for kind, rule in ((PDELAY_RESP, "missing_pdelay_resp"), (PDELAY_RESP_FU, "missing_pdelay_resp_followup")):
        answers = [(t, m) for t, m in msgs if m.msg_type == kind]
        for t, r in reqs:
            hit = [ta for ta, a in answers if a.seq == r.seq and ta >= t]
            if not hit or hit[0] - t > pdelay_max_s + 0.002:
                out.append(Finding(rule, f"Pdelay_Req seq {r.seq} not answered in time"))
    return out


def trace_from_pcap(path: str):
    from scapy.utils import rdpcap
    return [(float(p.time), bytes(p)) for p in rdpcap(path)]


def write_trace_pcap(trace, path: str) -> None:
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap
    packets = []
    for t, data in trace:
        pkt = Ether(data)
        pkt.time = t
        packets.append(pkt)
    wrpcap(path, packets)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m ethlab.gptp capture.pcap")
        return 2
    findings = analyze(trace_from_pcap(argv[1]))
    for f in findings:
        print(f"{f.rule}: {f.detail}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

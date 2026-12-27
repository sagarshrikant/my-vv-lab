"""Raw AF_PACKET sockets that see frames exactly as they were on the wire.

Linux moves a received 802.1Q tag out of the frame bytes into packet metadata (VLAN
offload). Tools such as tcpdump put it back using PACKET_AUXDATA; this module does the same,
otherwise a tagged frame would look untagged.
"""
from __future__ import annotations

import socket
import struct

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_AUXDATA = 8
PACKET_OUTGOING = 4
TP_STATUS_VLAN_VALID = 1 << 4
TP_STATUS_VLAN_TPID_VALID = 1 << 6


def open_raw(ifname: str) -> socket.socket:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    s.bind((ifname, 0))
    s.setblocking(False)
    return s


def recv_frame(sock: socket.socket) -> tuple[bytes, int]:
    """Return (frame, packet type). Raises BlockingIOError when nothing is waiting."""
    data, ancillary, _flags, addr = sock.recvmsg(65535, 64)
    for level, kind, payload in ancillary:
        if level == SOL_PACKET and kind == PACKET_AUXDATA and len(payload) >= 20:
            status, _len, _snap, _mac, _net, tci, tpid = struct.unpack("IIIHHHH", payload[:20])
            if status & TP_STATUS_VLAN_VALID and len(data) >= 12:
                tpid = tpid if status & TP_STATUS_VLAN_TPID_VALID else 0x8100
                data = data[:12] + struct.pack("!HH", tpid, tci) + data[12:]
    return data, addr[2]

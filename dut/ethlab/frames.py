"""Minimal Ethernet and 802.1Q helpers: frames are built with scapy and parsed by hand."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Raw

ETH_TEST = 0x88B5  # IEEE 802 local experimental EtherType, used for all test traffic
ETH_VLAN = 0x8100
BROADCAST = "ff:ff:ff:ff:ff:ff"


def mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def make_frame(dst: str, src: str, payload: bytes = b"", vlan: int | None = None,
               etype: int = ETH_TEST, pcp: int = 0) -> bytes:
    """Build an Ethernet frame, with an 802.1Q tag when `vlan` is given."""
    if vlan is None:
        pkt = Ether(dst=dst, src=src, type=etype) / Raw(payload)
    else:
        pkt = (Ether(dst=dst, src=src, type=ETH_VLAN)
               / Dot1Q(vlan=vlan, prio=pcp, type=etype) / Raw(payload))
    return bytes(pkt)


@dataclass(frozen=True)
class ParsedFrame:
    dst: bytes
    src: bytes
    vlan: int | None
    etype: int
    payload: bytes


def parse_frame(data: bytes) -> ParsedFrame | None:
    """Parse a frame; return None when it is too short to be an Ethernet frame."""
    if len(data) < 14:
        return None
    dst, src = data[0:6], data[6:12]
    etype = struct.unpack("!H", data[12:14])[0]
    if etype == ETH_VLAN:
        if len(data) < 18:
            return None
        tci, inner = struct.unpack("!HH", data[14:18])
        return ParsedFrame(dst, src, tci & 0x0FFF, inner, data[18:])
    return ParsedFrame(dst, src, None, etype, data[14:])


def untag(data: bytes) -> bytes:
    """Remove the 802.1Q tag from a tagged frame."""
    return data[:12] + data[16:]


def tag(data: bytes, vlan: int, pcp: int = 0) -> bytes:
    """Insert an 802.1Q tag into an untagged frame."""
    return data[:12] + struct.pack("!HH", ETH_VLAN, (pcp << 13) | vlan) + data[12:]

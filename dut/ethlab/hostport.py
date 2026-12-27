"""The link partner side of a port: sends frames and records everything it receives."""
from __future__ import annotations

import select
import time

from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from .rawsock import PACKET_OUTGOING, open_raw, recv_frame


class HostPort:
    def __init__(self, name: str, ifname: str):
        self.name = name
        self.ifname = ifname
        self.sock = open_raw(ifname)
        self.log: list[tuple[float, bytes]] = []          # (perf_counter timestamp, frame)
        self._wall_offset = time.time() - time.perf_counter()

    def close(self) -> None:
        self.sock.close()

    def clear(self) -> None:
        self.pump(0)
        self.log.clear()

    def send(self, data: bytes) -> None:
        self.sock.send(data)

    def pump(self, timeout: float = 0.0) -> None:
        """Read whatever has arrived, waiting up to `timeout` for the first frame."""
        ready, _, _ = select.select([self.sock], [], [], timeout)
        while ready:
            try:
                data, pkttype = recv_frame(self.sock)
            except (BlockingIOError, OSError):   # OSError: ENETDOWN while the link is down
                break
            if pkttype != PACKET_OUTGOING:
                self.log.append((time.perf_counter(), data))
            ready, _, _ = select.select([self.sock], [], [], 0)

    def wait_for(self, tag: bytes, timeout: float = 0.5) -> tuple[float, bytes] | None:
        """Wait until a frame containing `tag` has arrived; return (timestamp, frame) or None."""
        deadline = time.perf_counter() + timeout
        while True:
            self.pump(0)
            for ts, data in self.log:
                if tag in data:
                    return ts, data
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return None
            self.pump(min(0.005, remaining))

    def stays_silent(self, tag: bytes, quiet: float = 0.25) -> bool:
        """True when no frame containing `tag` arrives during the quiet period."""
        return self.wait_for(tag, quiet) is None

    def write_pcap(self, path: str) -> None:
        """Save the received frames as a pcap file that Wireshark can open."""
        packets = []
        for ts, data in self.log:
            pkt = Ether(data)
            pkt.time = ts + self._wall_offset
            packets.append(pkt)
        if packets:
            wrpcap(path, packets)

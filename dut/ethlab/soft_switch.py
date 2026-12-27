"""Runs a SwitchModel on real (virtual) interfaces using raw AF_PACKET sockets.

One thread forwards frames, one thread watches netlink for link-state changes, so the
model reacts to carrier loss exactly like firmware reacting to a PHY link-down event.
"""
from __future__ import annotations

import select
import threading

from pyroute2 import IPRoute

from .rawsock import PACKET_OUTGOING, open_raw, recv_frame
from .switch_model import SwitchModel

IFF_UP = 0x1
IFF_LOWER_UP = 0x10000


class SoftSwitch:
    def __init__(self, model: SwitchModel, ifnames: dict[str, str]):
        self.model = model
        self.ifnames = ifnames
        self.send_errors = 0
        self._socks: dict = {}
        self._lock = threading.Lock()
        self._running = False
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        for port, ifname in self.ifnames.items():
            self._socks[port] = open_raw(ifname)
        self._sync_initial_link_state()
        self._running = True
        for target in (self._rx_loop, self._link_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._running = False
        for t in self._threads:
            t.join(timeout=1.0)
        for s in self._socks.values():
            s.close()
        self._socks.clear()

    def alive(self) -> bool:
        return self._running and all(t.is_alive() for t in self._threads)

    # ---- threads -------------------------------------------------------
    def _rx_loop(self) -> None:
        by_sock = {s: port for port, s in self._socks.items()}
        while self._running:
            ready, _, _ = select.select(list(by_sock), [], [], 0.05)
            for s in ready:
                try:
                    data, pkttype = recv_frame(s)
                except (BlockingIOError, OSError):
                    continue
                if pkttype == PACKET_OUTGOING:      # our own transmissions
                    continue
                with self._lock:
                    out = self.model.forward(by_sock[s], data)
                for port, frame in out:
                    try:
                        self._socks[port].send(frame)
                    except OSError:
                        self.send_errors += 1

    def _link_loop(self) -> None:
        by_index = {}
        with IPRoute() as lookup:                   # separate socket: lookups must not mix with events
            for port, ifname in self.ifnames.items():
                found = lookup.link_lookup(ifname=ifname)
                if found:
                    by_index[found[0]] = port
        # Netlink events are the fast path. Some kernels/sandboxes do not emit RTM_NEWLINK for a
        # veth peer's carrier change, so the carrier flags are also polled every few ms.
        with IPRoute() as mon, IPRoute() as poll:
            mon.bind()
            while self._running:
                ready, _, _ = select.select([mon], [], [], 0.002)
                if ready:
                    for msg in mon.get():
                        if msg.get("event") == "RTM_NEWLINK" and msg["index"] in by_index:
                            self._apply(by_index[msg["index"]], msg["flags"])
                for index, port in by_index.items():
                    try:
                        self._apply(port, poll.get_links(index)[0]["flags"])
                    except Exception:
                        pass

    def _apply(self, port: str, flags: int) -> None:
        up = bool(flags & IFF_UP) and bool(flags & IFF_LOWER_UP)
        with self._lock:
            if self.model.up[port] != up:
                self.model.link_event(port, up)

    def _sync_initial_link_state(self) -> None:
        with IPRoute() as ipr:
            for port, ifname in self.ifnames.items():
                found = ipr.link_lookup(ifname=ifname)
                if not found:
                    continue
                flags = ipr.get_links(found[0])[0]["flags"]
                up = bool(flags & IFF_UP) and bool(flags & IFF_LOWER_UP)
                self.model.link_event(port, up)

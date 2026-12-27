"""A small Layer 2 switch model: the device under test (DUT).

It stands in for switch firmware. It implements MAC learning with aging, VLAN
access and trunk ports, flushing on link-down, link-local frame filtering and a
protected-destination failover. The logic is pure (bytes in, bytes out) so it can
be verified at unit level and also attached to real interfaces (see soft_switch.py).

The small `_hook` methods exist so that `mutants.py` can inject known defects and
prove that the test suite catches them.
"""
from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass
from typing import Callable

from .frames import ParsedFrame, parse_frame, tag, untag

RESERVED_PREFIX = bytes.fromhex("0180c20000")  # 01-80-C2-00-00-00 .. 0F: link-local, never bridged


def is_multicast(mac: bytes) -> bool:
    return bool(mac[0] & 1)


@dataclass(frozen=True)
class PortConfig:
    mode: str = "access"                 # "access" or "trunk"
    vlan: int = 1                        # access VLAN, or native (untagged) VLAN of a trunk
    allowed: frozenset = frozenset()     # VLANs carried tagged on a trunk


class SwitchModel:
    def __init__(self, ports: dict[str, PortConfig], aging_s: float = 300.0,
                 clock: Callable[[], float] = time.monotonic):
        self.ports = ports
        self.aging_s = aging_s
        self.clock = clock
        self.up = {name: True for name in ports}
        self.fdb: dict[tuple[int, bytes], tuple[str, float]] = {}
        self.protected: dict[tuple[int, bytes], list[str]] = {}
        self.counters: Counter = Counter()

    # ---- configuration -------------------------------------------------
    def protect(self, vlan: int, dst: bytes, ports_in_priority_order: list[str]) -> None:
        """Static entry: forward to the first port that is up (primary, then backup)."""
        self.protected[(vlan, dst)] = list(ports_in_priority_order)

    def is_member(self, port: str, vlan: int) -> bool:
        cfg = self.ports[port]
        return vlan == cfg.vlan or (cfg.mode == "trunk" and vlan in cfg.allowed)

    # ---- events --------------------------------------------------------
    def link_event(self, port: str, up: bool) -> None:
        self.up[port] = up
        if not up:
            self.fdb = {k: v for k, v in self.fdb.items() if v[0] != port}

    # ---- forwarding ----------------------------------------------------
    def forward(self, ingress: str, data: bytes, now: float | None = None) -> list[tuple[str, bytes]]:
        now = self.clock() if now is None else now
        c = self.counters
        c["rx"] += 1
        if not self.up[ingress]:
            c["drop_link_down"] += 1
            return []
        pf = parse_frame(data)
        if pf is None:
            c["drop_runt"] += 1
            return []
        vlan = self._classify(ingress, pf)
        if vlan is None:
            c["drop_vlan"] += 1
            return []
        if self._is_reserved(pf.dst):
            c["drop_reserved"] += 1
            return []
        self._learn(vlan, pf.src, ingress, now)
        out = self._egress_ports(vlan, pf.dst, ingress, now)
        frames = [(p, self._egress_frame(p, vlan, pf, data)) for p in out]
        c["tx"] += len(frames)
        return frames

    def _classify(self, port: str, pf: ParsedFrame) -> int | None:
        cfg = self.ports[port]
        if cfg.mode == "access":
            return cfg.vlan if pf.vlan is None else None   # tagged frames on access ports are dropped
        if pf.vlan is None:
            return cfg.vlan                                # native VLAN
        return pf.vlan if pf.vlan in cfg.allowed else None

    def _is_reserved(self, dst: bytes) -> bool:
        return dst[:5] == RESERVED_PREFIX and dst[5] <= 0x0F

    def _learn(self, vlan: int, src: bytes, port: str, now: float) -> None:
        if is_multicast(src) or (vlan, src) in self.protected:
            return
        self.fdb[(vlan, src)] = (port, now)

    def _expired(self, seen: float, now: float) -> bool:
        return now - seen > self.aging_s

    def _flood_targets(self, vlan: int, ingress: str) -> list[str]:
        return [p for p in self.ports
                if p != ingress and self.up[p] and self.is_member(p, vlan)]

    def _egress_ports(self, vlan: int, dst: bytes, ingress: str, now: float) -> list[str]:
        key = (vlan, dst)
        if key in self.protected:
            for p in self._protected_order(self.protected[key]):
                if self.up[p] and p != ingress and self.is_member(p, vlan):
                    return [p]
            self.counters["drop_no_path"] += 1
            return []
        if not is_multicast(dst):
            entry = self.fdb.get(key)
            if entry:
                port, seen = entry
                if self._expired(seen, now):
                    del self.fdb[key]
                elif port == ingress:
                    self.counters["filtered"] += 1
                    return []
                elif self.up[port]:
                    return [port]
        self.counters["flood"] += 1
        return self._flood_targets(vlan, ingress)

    def _protected_order(self, ports: list[str]) -> list[str]:
        return ports

    def _egress_frame(self, port: str, vlan: int, pf: ParsedFrame, data: bytes) -> bytes:
        cfg = self.ports[port]
        untagged_out = cfg.mode == "access" or vlan == cfg.vlan
        if untagged_out:
            return untag(data) if pf.vlan is not None else data
        return data if pf.vlan is not None else tag(data, vlan)

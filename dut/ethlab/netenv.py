"""Virtual Ethernet ports: veth pairs created through netlink (pyroute2). Needs root.

Each switch port i is a veth pair: the switch listens on `<prefix>s<i>` and the test
(the "host" or link partner) sends and receives on `<prefix>h<i>`.
"""
from __future__ import annotations

import os
import time

from pyroute2 import IPRoute


class VethLab:
    _available: bool | None = None

    def __init__(self, count: int, prefix: str = "ethlab"):
        self.count = count
        self.prefix = prefix
        self._ipr: IPRoute | None = None

    # ---- naming --------------------------------------------------------
    def host_if(self, i: int) -> str:
        return f"{self.prefix}h{i}"

    def switch_if(self, i: int) -> str:
        return f"{self.prefix}s{i}"

    # ---- availability --------------------------------------------------
    @classmethod
    def available(cls) -> bool:
        if cls._available is None:
            cls._available = cls._probe()
        return cls._available

    @staticmethod
    def _probe() -> bool:
        if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
            return False
        try:
            with IPRoute() as ipr:
                ipr.link("add", ifname="ethprobe0", kind="veth", peer={"ifname": "ethprobe1"})
                ipr.link("del", index=ipr.link_lookup(ifname="ethprobe0")[0])
            return True
        except Exception:
            return False

    # ---- lifecycle -----------------------------------------------------
    def create(self) -> None:
        self._ipr = IPRoute()
        for i in range(1, self.count + 1):
            self._delete_if_present(self.host_if(i))
            self._ipr.link("add", ifname=self.host_if(i), kind="veth",
                           peer={"ifname": self.switch_if(i)})
            for name in (self.host_if(i), self.switch_if(i)):
                self._quiet_ipv6(name)
                self._ipr.link("set", index=self._index(name), state="up")
        deadline = time.time() + 2.0
        while time.time() < deadline and not all(self.carrier(i) for i in range(1, self.count + 1)):
            time.sleep(0.01)

    def destroy(self) -> None:
        if self._ipr is None:
            return
        for i in range(1, self.count + 1):
            self._delete_if_present(self.host_if(i))
        self._ipr.close()
        self._ipr = None

    # ---- link control --------------------------------------------------
    def set_host_link(self, i: int, up: bool) -> None:
        """Bring the link partner's end up or down; the switch side then sees carrier change."""
        self._ipr.link("set", index=self._index(self.host_if(i)), state="up" if up else "down")

    def carrier(self, i: int) -> bool:
        try:
            with open(f"/sys/class/net/{self.switch_if(i)}/carrier") as f:
                return f.read().strip() == "1"
        except OSError:
            return False

    # ---- internals -----------------------------------------------------
    def _index(self, name: str) -> int:
        return self._ipr.link_lookup(ifname=name)[0]

    def _delete_if_present(self, name: str) -> None:
        found = self._ipr.link_lookup(ifname=name)
        if found:
            self._ipr.link("del", index=found[0])

    @staticmethod
    def _quiet_ipv6(name: str) -> None:
        """Stop the kernel from emitting IPv6 chatter that would pollute captures."""
        try:
            with open(f"/proc/sys/net/ipv6/conf/{name}/disable_ipv6", "w") as f:
                f.write("1")
        except OSError:
            pass

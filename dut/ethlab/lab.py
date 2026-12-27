"""A complete lab: veth ports + software switch + link partners, as one object."""
from __future__ import annotations

import os
import re
import time

from .hostport import HostPort
from .netenv import VethLab
from .mutants import get_model_class
from .soft_switch import SoftSwitch
from .switch_model import PortConfig


class Lab:
    def __init__(self, ports: dict[str, PortConfig], aging_s: float = 300.0, prefix: str = "ethlab"):
        self.names = list(ports)
        self.index = {name: i for i, name in enumerate(self.names, start=1)}
        self.veth = VethLab(len(self.names), prefix)
        model_cls = get_model_class(os.environ.get("ETHLAB_MUTANT", "none"))
        self.model = model_cls(ports, aging_s=aging_s)
        self.switch: SoftSwitch | None = None
        self.hosts: dict[str, HostPort] = {}

    def start(self) -> "Lab":
        self.veth.create()
        self.hosts = {n: HostPort(n, self.veth.host_if(self.index[n])) for n in self.names}
        self.switch = SoftSwitch(self.model, {n: self.veth.switch_if(self.index[n]) for n in self.names})
        self.switch.start()
        return self

    def stop(self) -> None:
        if self.switch:
            self.switch.stop()
        for h in self.hosts.values():
            h.close()
        self.veth.destroy()

    # ---- traffic -------------------------------------------------------
    def send(self, port: str, frame: bytes) -> None:
        self.hosts[port].send(frame)

    def arrives(self, port: str, tag: bytes, timeout: float = 0.5) -> bool:
        return self.hosts[port].wait_for(tag, timeout) is not None

    def silent(self, port: str, tag: bytes, quiet: float = 0.25) -> bool:
        return self.hosts[port].stays_silent(tag, quiet)

    # ---- link control --------------------------------------------------
    def link(self, port: str, up: bool) -> None:
        self.veth.set_host_link(self.index[port], up)

    def wait_link(self, port: str, up: bool, timeout: float = 1.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.model.up[port] == up:
                return True
            time.sleep(0.001)
        return self.model.up[port] == up

    # ---- evidence ------------------------------------------------------
    def write_pcaps(self, directory: str, stem: str) -> None:
        os.makedirs(directory, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", stem)
        for name, host in self.hosts.items():
            host.write_pcap(os.path.join(directory, f"{safe}__{name}.pcap"))

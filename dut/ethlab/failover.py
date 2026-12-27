"""Failover timing measurement, shared by the pytest and Robot Framework suites."""
from __future__ import annotations

import threading
import time

from .frames import mac_bytes, make_frame
from .lab import Lab
from .stats import summarize
from .switch_model import PortConfig

PROTECTED_DST = "02:00:00:00:00:0d"
SOURCE = "02:00:00:00:00:0a"


def build_failover_lab() -> Lab:
    """p1 sends to a protected destination; p2 is the primary path, p3 the backup."""
    ports = {name: PortConfig("access", 10) for name in ("p1", "p2", "p3")}
    lab = Lab(ports).start()
    lab.model.protect(10, mac_bytes(PROTECTED_DST), ["p2", "p3"])
    return lab


def measure_once(lab: Lab, run_id: int, stream_interval_s: float = 0.001) -> float:
    """Milliseconds from primary link-down until the first frame is delivered on the backup."""
    tag = f"FO{run_id}:".encode()
    stop = threading.Event()

    def stream() -> None:
        seq = 0
        while not stop.is_set():
            lab.send("p1", make_frame(PROTECTED_DST, SOURCE, tag + str(seq).encode()))
            seq += 1
            time.sleep(stream_interval_s)

    for host in lab.hosts.values():
        host.clear()
    sender = threading.Thread(target=stream, daemon=True)
    sender.start()
    try:
        if lab.hosts["p2"].wait_for(tag, 1.0) is None:
            raise RuntimeError("primary path is not carrying traffic before the fault")
        lab.hosts["p3"].clear()
        t0 = time.perf_counter()
        lab.link("p2", False)
        hit = lab.hosts["p3"].wait_for(tag, 1.0)
        if hit is None:
            raise RuntimeError("no traffic on the backup path after link-down")
        return (hit[0] - t0) * 1000.0
    finally:
        stop.set()
        sender.join(timeout=1.0)
        lab.link("p2", True)
        lab.wait_link("p2", True)


def measure_many(lab: Lab, runs: int) -> list[float]:
    return [measure_once(lab, i) for i in range(runs)]


def report(times_ms: list[float], budget_ms: float) -> dict:
    s = summarize(times_ms)
    s["budget_ms"] = budget_ms
    s["over_budget"] = sum(1 for t in times_ms if t > budget_ms)
    return s

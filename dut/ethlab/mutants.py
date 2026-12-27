"""Deliberately broken switch models ("mutants") used to test the tests.

A test suite that cannot fail proves nothing. `tests/qa/test_mutation_selfcheck.py`
runs the unit tests against each mutant and requires every one to be caught.
"""
from __future__ import annotations

from .frames import ParsedFrame
from .switch_model import SwitchModel


class NoFlushOnLinkDown(SwitchModel):
    """Keeps stale MAC entries when a link goes down."""
    def link_event(self, port, up):
        self.up[port] = up


class IgnoreVlanOnFlood(SwitchModel):
    """Floods into every port, ignoring VLAN membership (isolation leak)."""
    def _flood_targets(self, vlan, ingress):
        return [p for p in self.ports if p != ingress and self.up[p]]


class NoLearning(SwitchModel):
    """Never learns source addresses, so every frame is flooded."""
    def _learn(self, vlan, src, port, now):
        return None


class ForwardsReserved(SwitchModel):
    """Forwards link-local frames such as gPTP and LLDP."""
    def _is_reserved(self, dst):
        return False


class NoAging(SwitchModel):
    """Entries never expire."""
    def _expired(self, seen, now):
        return False


class FloodsToIngress(SwitchModel):
    """Floods a frame back out of the port it came in on."""
    def _flood_targets(self, vlan, ingress):
        return [p for p in self.ports if self.up[p] and self.is_member(p, vlan)]


class TagLeakOnAccess(SwitchModel):
    """Leaves the 802.1Q tag on frames sent out of access ports."""
    def _egress_frame(self, port, vlan, pf: ParsedFrame, data):
        if self.ports[port].mode == "access" and pf.vlan is None:
            return data
        if self.ports[port].mode == "access":
            return data
        return super()._egress_frame(port, vlan, pf, data)


class StickyBackup(SwitchModel):
    """Prefers the last port in the protection list, so traffic never returns to the primary."""
    def _protected_order(self, ports):
        return list(reversed(ports))


MUTANTS = {cls.__name__: cls for cls in (
    NoFlushOnLinkDown, IgnoreVlanOnFlood, NoLearning, ForwardsReserved,
    NoAging, FloodsToIngress, TagLeakOnAccess, StickyBackup)}


def get_model_class(name: str = "none"):
    return SwitchModel if name in ("", "none") else MUTANTS[name]

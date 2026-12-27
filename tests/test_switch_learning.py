import pytest

from ethlab.frames import make_frame
from ethlab.switch_model import PortConfig, SwitchModel
from ethlab.frames import BROADCAST, make_frame

A = "02:00:00:00:00:0a"
B = "02:00:00:00:00:0b"


@pytest.fixture
def switch():
    # build a fresh switch with three ports, p1 p2 p3, all in VLAN 10
    ports = {name: PortConfig("access", 10) for name in ("p1", "p2", "p3")}
    return SwitchModel(ports)


def ports_reached(egress):
    return sorted(port for port, _frame in egress)


@pytest.mark.req("REQ-L2-002")   # above the flooding test
def test_unknown_destination_is_flooded_to_all_other_ports(switch):
    egress = switch.forward("p1", make_frame(B, A, b"hello"))
    assert ports_reached(egress) == ["p2", "p3"]


@pytest.mark.req("REQ-L2-001")   # above the known-destination test
def test_known_destination_goes_to_one_port_only(switch):
    # STEP 1: B speaks first. The frame comes FROM B (src) TO A (dst),
    # and arrives on port p2. The switch notes: "B is behind p2".
    # We ignore what it sends out here; this step only teaches the switch.
    switch.forward("p2", make_frame(A, B, b"i am B"))

    # STEP 2: A sends a frame TO B (dst=B) and it arrives on p1.
    # The switch learns "A is behind p1", then looks up B: known, it is on p2.
    egress = switch.forward("p1", make_frame(B, A, b"hello B"))

    # CHECK: only p2 should have received it, not p3.
    assert ports_reached(egress) == ["p2"]


@pytest.mark.req("REQ-L2-003")   # above the same-port test
def test_frame_for_a_device_behind_the_same_port_goes_nowhere(switch):
    # B is learned on p2
    switch.forward("p2", make_frame(A, B, b"i am B"))
    # A frame for B arrives on p2, the port B is already behind.
    # B is already on that side, so the switch must not send it anywhere.
    egress = switch.forward("p2", make_frame(B, A, b"A is also behind p2"))
    assert ports_reached(egress) == []   # empty list: dropped, nothing leaves


@pytest.mark.req("REQ-L2-004")
@pytest.mark.parametrize("t, expected", [
    (9.9, ["p2"]),          # just below the limit: still remembered
    (10.0, ["p2"]),         # exactly at the limit: still remembered
    (10.1, ["p2", "p3"]),   # just above: forgotten, so flooded
])
def test_aging_boundary(t, expected):
    ports = {n: PortConfig("access", 10) for n in ("p1", "p2", "p3")}
    switch = SwitchModel(ports, aging_s=10)
    switch.forward("p2", make_frame(A, B, b"i am B"), now=0)   # B learned at t=0
    egress = switch.forward("p1", make_frame(B, A, b"hello"), now=t)
    assert ports_reached(egress) == expected


@pytest.fixture
def two_vlans():
    # p1 and p2 belong to VLAN 10, p3 belongs to VLAN 20
    return SwitchModel({
        "p1": PortConfig("access", 10),
        "p2": PortConfig("access", 10),
        "p3": PortConfig("access", 20),
    })

@pytest.mark.req("REQ-VLAN-001")
def test_flood_stays_inside_its_vlan(two_vlans):
    # B is unknown, so the switch floods. Flooding must stop at the VLAN border.
    egress = two_vlans.forward("p1", make_frame(B, A, b"hello"))
    assert ports_reached(egress) == ["p2"]       # only the VLAN 10 neighbour
    assert "p3" not in ports_reached(egress)     # the leak check, stated explicitly


@pytest.mark.req("REQ-VLAN-001")
def test_broadcast_stays_inside_its_vlan(two_vlans):
    # a broadcast goes to everyone in the VLAN, and nobody outside it
    egress = two_vlans.forward("p1", make_frame(BROADCAST, A, b"who is there"))
    assert ports_reached(egress) == ["p2"]


@pytest.mark.req("REQ-VLAN-002")
def test_untagged_frame_stays_in_its_native_vlan():
    sw = SwitchModel({
        "h10": PortConfig("access", 10),                 # host in VLAN 10
        "h20": PortConfig("access", 20),                 # host in VLAN 20
        "trunk": PortConfig("trunk", 10, allowed={10, 20}),  # uplink, native VLAN 10
    })
    # an untagged broadcast from the VLAN 10 host
    egress = sw.forward("h10", make_frame(BROADCAST, A, b"hi"))
    reached = ports_reached(egress)
    assert "h20" not in reached        # must not leak into VLAN 20
    assert reached == ["trunk"]        # only the uplink, which carries VLAN 10

@pytest.mark.req("REQ-VLAN-002")
def test_untagged_frame_arriving_on_trunk_belongs_to_native_vlan():
    sw = SwitchModel({
        "h10": PortConfig("access", 10),
        "h20": PortConfig("access", 20),
        "trunk": PortConfig("trunk", 10, allowed={10, 20}),  # native VLAN 10
    })
    # an untagged frame comes IN from the uplink; it must be treated as VLAN 10
    egress = sw.forward("trunk", make_frame(BROADCAST, A, b"from uplink"))
    reached = ports_reached(egress)
    assert reached == ["h10"]          # only the VLAN 10 host receives it
    assert "h20" not in reached        # and nothing leaks into VLAN 20
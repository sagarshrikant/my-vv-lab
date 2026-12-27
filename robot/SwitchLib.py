"""Python keywords for Robot: a thin wrapper around the switch model."""
from ethlab.frames import make_frame
from ethlab.switch_model import PortConfig, SwitchModel

MAC = {"A": "02:00:00:00:00:0a", "B": "02:00:00:00:00:0b"}


class SwitchLib:
    # Robot turns  "Create Switch With Ports In Vlan"  into this method name
    def create_switch_with_ports_in_vlan(self, vlan, *port_names):
        ports = {name: PortConfig("access", int(vlan)) for name in port_names}
        self.switch = SwitchModel(ports)

    def send_frame(self, ingress_port, dst, src):
        frame = make_frame(MAC[dst], MAC[src], b"robot test")
        self.egress = self.switch.forward(ingress_port, frame)

    def frame_should_leave_through(self, *expected_ports):
        reached = sorted(port for port, _ in self.egress)
        if reached != sorted(expected_ports):
            # raising an error is how a Robot keyword says FAIL
            raise AssertionError(f"expected {sorted(expected_ports)}, got {reached}")
from pathlib import Path
import sys
import unittest

# The modules under test live in common/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))

from isolation import check_domain, check_network


def domain(*devices):
    return f"<domain><devices>{''.join(devices)}<serial type='pty'/></devices></domain>"


NIC = "<interface type='network'><source network='pki-lab'/></interface>"


class DomainTests(unittest.TestCase):
    def test_offline_domain_must_have_no_interface(self):
        check_domain(domain())
        with self.assertRaisesRegex(ValueError, "network interface present"):
            check_domain(domain(NIC))

    def test_networked_domain_needs_one_interface_on_the_named_network(self):
        check_domain(domain(NIC), "pki-lab")
        for devices, message in (
            ((), "found 0"),
            ((NIC, NIC), "found 2"),
            (("<interface type='bridge'><source bridge='br0'/></interface>",), "not attached"),
            ((NIC.replace("pki-lab", "default"),), "not attached"),
        ):
            with self.subTest(devices=devices), self.assertRaisesRegex(ValueError, message):
                check_domain(domain(*devices), "pki-lab")

    def test_forbidden_devices_are_rejected_for_every_role(self):
        for network in ("", "pki-lab"):
            with self.subTest(network=network), self.assertRaisesRegex(ValueError, "channel, graphics"):
                check_domain(domain(NIC if network else "", "<graphics type='vnc'/>",
                                    "<channel type='unix'/>"), network)


class NetworkTests(unittest.TestCase):
    ISOLATED = ("<network><name>pki-lab</name>"
                "<ip address='192.168.150.1' netmask='255.255.255.0'>"
                "<dhcp><range start='192.168.150.100' end='192.168.150.200'/></dhcp></ip></network>")

    def test_isolated_network_accepts_static_address(self):
        check_network(self.ISOLATED, "192.168.150.10/24")

    def test_unsafe_or_mismatched_addresses_are_rejected(self):
        for xml, address, message in (
            (self.ISOLATED.replace("<name>", "<forward mode='nat'/><name>"), "192.168.150.10/24", "isolated"),
            (self.ISOLATED, "192.168.150.1/24", "bridge address"),
            (self.ISOLATED, "192.168.150.150/24", "DHCP range"),
            (self.ISOLATED, "192.168.151.10/24", "not in an IPv4 subnet"),
            (self.ISOLATED, "192.168.150.10/25", "not in an IPv4 subnet"),
        ):
            with self.subTest(address=address, message=message), self.assertRaisesRegex(ValueError, message):
                check_network(xml, address)


if __name__ == "__main__":
    unittest.main()

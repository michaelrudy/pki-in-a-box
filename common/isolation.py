"""Check libvirt XML for the isolation each CA role expects.

Usage:
  isolation.py domain [NETWORK] < domain.xml
  isolation.py network ADDRESS < network.xml

With no NETWORK, the domain must have no interface at all. With NETWORK, it
must have exactly one interface, attached to that libvirt network.
"""

import ipaddress
import sys
import xml.etree.ElementTree as ET


FORBIDDEN_DEVICES = ("channel", "filesystem", "graphics", "redirdev", "hostdev", "smartcard")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_domain(xml_text, network=""):
    devices = ET.fromstring(xml_text).find("devices")
    require(devices is not None, "domain XML has no <devices> element")
    forbidden = sorted({device.tag for device in devices} & set(FORBIDDEN_DEVICES))
    require(not forbidden, f"forbidden device(s) present: {', '.join(forbidden)}")

    interfaces = devices.findall("interface")
    if not network:
        require(not interfaces, "network interface present")
        return
    require(len(interfaces) == 1, f"expected exactly one interface, found {len(interfaces)}")
    source = interfaces[0].find("source")
    require(interfaces[0].get("type") == "network" and source is not None
            and source.get("network") == network,
            f"interface is not attached to libvirt network {network}")


def check_network(xml_text, address):
    network = ET.fromstring(xml_text)
    require(network.find("forward") is None,
            "libvirt network must be isolated: remove its <forward> element")
    guest = ipaddress.IPv4Interface(address)
    for ip in network.findall("ip"):
        if ip.get("family", "ipv4") != "ipv4":
            continue
        host = ipaddress.IPv4Interface(f'{ip.get("address")}/{ip.get("prefix") or ip.get("netmask")}')
        if host.network != guest.network:
            continue
        require(host.ip != guest.ip, f"{guest.ip} is the host's bridge address")
        for dhcp in ip.iter("range"):
            start, end = ipaddress.IPv4Address(dhcp.get("start")), ipaddress.IPv4Address(dhcp.get("end"))
            require(not start <= guest.ip <= end, f"{guest.ip} is inside the network's DHCP range")
        return
    raise ValueError(f"{address} is not in an IPv4 subnet of the libvirt network")


def main():
    command, args = sys.argv[1:2], sys.argv[2:]
    try:
        if command == ["domain"] and len(args) <= 1:
            check_domain(sys.stdin.read(), *args)
        elif command == ["network"] and len(args) == 1:
            check_network(sys.stdin.read(), args[0])
        else:
            sys.exit("usage: isolation.py domain [NETWORK] | network ADDRESS  (XML on stdin)")
    except (ValueError, ET.ParseError) as error:
        sys.exit(f"ISOLATION CHECK FAILED: {error}")


if __name__ == "__main__":
    main()

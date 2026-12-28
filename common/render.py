"""Validate PKI-in-a-box VM settings and render a password-free Kickstart.

Usage: render.py ROLE OUTPUT [config.toml]

Writes the Kickstart file to OUTPUT and prints the settings deploy.sh needs,
one per line, in OUTPUT_KEYS order.
"""

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import re
import sys
from typing import Callable

if sys.version_info < (3, 11):
    sys.exit("deploy: Python 3.11 or newer is required")

import tomllib


COMMON = Path(__file__).resolve().parent
REPO = COMMON.parent
GUEST_SHARE = "/usr/local/share/pki-in-a-box"
CURVES = {
    "P-256": ("nistp256", "SHA256withEC"),
    "P-384": ("nistp384", "SHA384withEC"),
    "P-521": ("nistp521", "SHA512withEC"),
}
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
FQDN = rf"{DNS_LABEL}(?:\.{DNS_LABEL})+"
PROFILE_ID = r"[A-Za-z][A-Za-z0-9]*"
PATH_SETTINGS = {"ISO", "CA_SIGNING_PROFILE", "CA_PROFILES"}
OUTPUT_KEYS = ("ISO", "ISO_SHA256", "VM_NAME", "ADMIN_USER", "MEMORY_MB", "VCPUS",
               "DISK_GB", "OSINFO", "NETWORK_NAME", "NETWORK_ADDRESS", "INIT_COMMAND")


# Each setting maps a TOML key to its environment override and default.
def vm_settings(vm_name, admin_user="caoperator"):
    return {
        "media": {
            "iso": ("ISO", str(REPO / "rhel-10.3-x86_64-dvd.iso")),
            "sha256": ("ISO_SHA256", ""),
        },
        "vm": {
            "name": ("VM_NAME", vm_name),
            "fqdn": ("FQDN", ""),
            "admin_user": ("ADMIN_USER", admin_user),
            "memory_mb": ("MEMORY_MB", 4096),
            "vcpus": ("VCPUS", 2),
            "disk_gb": ("DISK_GB", 20),
            "osinfo": ("OSINFO", "rhel10.0"),
        },
    }


def ca_settings(vm_name, subject_dn):
    settings = vm_settings(vm_name)
    settings["ca"] = {
        "subject_dn": ("CA_SUBJECT_DN", subject_dn),
        "security_domain": ("CA_SECURITY_DOMAIN", "PKI-in-a-box"),
        "signing_curve": ("CA_SIGNING_CURVE", "P-384"),
    }
    return settings


def lab_network(address):
    return {
        "name": ("NETWORK_NAME", "pki-lab"),
        "address": ("NETWORK_ADDRESS", address),
    }


CA_PACKAGES = ("@core", "idm-pki-ca", "idm-pki-tools", "389-ds-base")


@dataclass(frozen=True)
class Role:
    settings: dict
    # Guest commands as (source script, name in /usr/local/sbin); the first
    # one is the step the operator runs after the first boot.
    commands: tuple
    packages: tuple
    # Inbound firewall ports; only used when the role has a network.
    ports: tuple
    # Role-specific checks of the resolved values.
    validators: tuple
    # Returns the role's extra %post content (configs, profiles, hosts).
    guest_files: Callable

    @property
    def init_command(self):
        return self.commands[0][1]


def offline_root():
    settings = ca_settings("offline-root", "CN=PKI-in-a-box Offline Root CA,O=PKI-in-a-box")
    settings["ca"]["signing_profile"] = ("CA_SIGNING_PROFILE", "")
    guest = REPO / "offline-root/guest"
    return Role(settings,
                ((guest / "init-root-ca.sh", "init-root-ca"), (guest / "sign-sub-ca.sh", "sign-sub-ca")),
                CA_PACKAGES, (), (validate_ca,), render_ca_files)


def subordinate_ca():
    settings = ca_settings("subordinate-ca", "CN=PKI-in-a-box Issuing CA,O=PKI-in-a-box")
    settings["ca"]["profiles"] = ("CA_PROFILES", [str(REPO / "subordinate-ca/profiles/tlsServerCert.cfg")])
    settings["network"] = lab_network("192.168.150.10/24")
    guest = REPO / "subordinate-ca/guest"
    # Dogtag serves CRLs and OCSP on 8080 and enrollment on 8443.
    return Role(settings,
                ((guest / "init-sub-ca.sh", "init-sub-ca"), (guest / "install-sub-ca.sh", "install-sub-ca"),
                 (guest / "approve-cert.sh", "approve-cert")),
                CA_PACKAGES, ("8080/tcp", "8443/tcp"), (validate_ca, validate_profiles), render_ca_files)


def lab_client():
    settings = vm_settings("lab-client", admin_user="labadmin")
    settings["vm"]["memory_mb"] = ("MEMORY_MB", 2048)
    settings["network"] = lab_network("192.168.150.20/24")
    settings["enroll"] = {
        "ca_host": ("ENROLL_CA_HOST", "subordinate-ca.pki.internal"),
        "ca_address": ("ENROLL_CA_ADDRESS", "192.168.150.10"),
        "profile": ("ENROLL_PROFILE", "tlsServerCert"),
        "root_sha256": ("ENROLL_ROOT_SHA256", ""),
    }
    guest = REPO / "lab-client/guest"
    return Role(settings,
                ((guest / "request-tls-cert.sh", "request-tls-cert"),
                 (guest / "install-tls-cert.sh", "install-tls-cert")),
                ("@core", "idm-pki-tools", "cockpit-ws", "cockpit-system"), ("9090/tcp",),
                (validate_enroll,), render_client_files)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def single_line(value):
    return value == value.strip() and not re.search(r"[\x00-\x1f\x7f-\x9f]", value)


# Load: read TOML, reject unknown keys, then merge config, environment and defaults.
def read_config(config):
    if config is None:
        return {}
    require(config.is_file(), "config must be a regular TOML file")
    with config.open("rb") as stream:
        return tomllib.load(stream)


def validate_config_keys(data, settings):
    for section, table in data.items():
        require(section in settings, f"unknown section: {section}")
        require(isinstance(table, dict), f"{section} must be a TOML table")
        for key in table:
            require(key in settings[section], f"unknown setting: {section}.{key}")


def config_path(value, label, directory):
    if directory is None or not value:
        return value
    require(single_line(value), f"{label} must be a single-line path")
    return str(directory / value)


def config_value(value, label, default, directory):
    expected = {int: "an integer", str: "a string", list: "a list of strings"}[type(default)]
    require(type(value) is type(default), f"{label} must be {expected}")
    if isinstance(value, list):
        require(all(type(item) is str for item in value), f"{label} must be {expected}")
        return [config_path(item, label, directory) for item in value]
    return config_path(value, label, directory) if isinstance(value, str) else value


def environment_value(environ, key, default):
    value = environ.get(key)
    if not value:
        return default
    if type(default) is int:
        require(re.fullmatch(r"[1-9][0-9]*", value), f"{key} must be a positive integer")
        return int(value)
    if type(default) is list:
        return value.split(os.pathsep)
    return value


def validate_scalar(label, value):
    if isinstance(value, list):
        for item in value:
            validate_scalar(label, item)
    elif isinstance(value, str):
        require(single_line(value),
                f"{label} must be a single-line value without surrounding whitespace or control characters")
    else:
        require(value > 0, f"{label} must be a positive integer")


def resolve_settings(data, environ, config_dir, settings):
    values = {}
    for section, fields in settings.items():
        table = data.get(section, {})
        for key, (env_key, default) in fields.items():
            label = f"{section}.{key}"
            if key in table:
                path_dir = config_dir if env_key in PATH_SETTINGS else None
                value = config_value(table[key], label, default, path_dir)
            else:
                value = environment_value(environ, env_key, default)
            validate_scalar(label, value)
            values[env_key] = value
    values["FQDN"] = values["FQDN"] or f'{values["VM_NAME"]}.pki.internal'
    return values


# Validate: check each resolved value against what libvirt, Anaconda and Dogtag accept.
def validate_vm(values):
    require(re.fullmatch(DNS_LABEL, values["VM_NAME"]),
            "vm.name must be a lowercase DNS label (up to 63 characters)")
    fqdn = values["FQDN"]
    require(len(fqdn) <= 253 and re.fullmatch(FQDN, fqdn),
            "vm.fqdn must be a lowercase dotted hostname (up to 253 characters)")
    admin = values["ADMIN_USER"]
    require(admin != "root" and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", admin),
            "vm.admin_user must be a valid local account name other than root")
    require(re.fullmatch(r"[a-zA-Z0-9._-]+", values["OSINFO"]), "invalid vm.osinfo")


def validate_media(values):
    require(values["ISO"], "media.iso must not be empty")
    sha256 = values["ISO_SHA256"]
    require(not sha256 or re.fullmatch(r"[0-9a-fA-F]{64}", sha256),
            "media.sha256 must be a 64-digit hexadecimal checksum")


def validate_ca(values):
    require(values["CA_SUBJECT_DN"], "ca.subject_dn must not be empty")
    require(values["CA_SECURITY_DOMAIN"], "ca.security_domain must not be empty")
    require(values["CA_SIGNING_CURVE"] in CURVES, "ca.signing_curve must be P-256, P-384, or P-521")


def read_profile_id(path):
    ids = re.findall(r"^profileId=(.*)$", read_text(path), re.MULTILINE)
    return ids[0] if len(ids) == 1 else None


def validate_profiles(values):
    seen = set()
    for name in values["CA_PROFILES"]:
        path = Path(name)
        require(path.is_file(), f"ca.profiles: not a regular file: {path}")
        require(re.fullmatch(PROFILE_ID, path.stem) and path.suffix == ".cfg",
                f"ca.profiles: file name must be <profileId>.cfg with a letters-and-digits ID: {path.name}")
        require(read_profile_id(path) == path.stem,
                f"ca.profiles: {path.name} must contain exactly one line profileId={path.stem}")
        require(path.stem not in seen, f"ca.profiles: duplicate profile {path.stem}")
        seen.add(path.stem)


def validate_enroll(values):
    require(len(values["ENROLL_CA_HOST"]) <= 253 and re.fullmatch(FQDN, values["ENROLL_CA_HOST"]),
            "enroll.ca_host must be the subordinate CA's lowercase dotted hostname")
    try:
        address = ipaddress.IPv4Address(values["ENROLL_CA_ADDRESS"])
    except ValueError:
        raise ValueError("enroll.ca_address must be an IPv4 address") from None
    require(address in ipaddress.IPv4Interface(values["NETWORK_ADDRESS"]).network,
            "enroll.ca_address must be in network.address's subnet")
    require(re.fullmatch(PROFILE_ID, values["ENROLL_PROFILE"]), "enroll.profile must be a Dogtag profile ID")
    pin = values["ENROLL_ROOT_SHA256"].replace(":", "").lower()
    require(re.fullmatch(r"[0-9a-f]{64}", pin),
            "enroll.root_sha256 must be the root CA certificate's SHA-256 fingerprint (from sign-sub-ca)")
    values["ENROLL_ROOT_SHA256"] = pin


def validate_network(values):
    if "NETWORK_NAME" not in values:
        return
    require(re.fullmatch(r"[A-Za-z0-9._-]+", values["NETWORK_NAME"]), "invalid network.name")
    try:
        interface = ipaddress.IPv4Interface(values["NETWORK_ADDRESS"])
    except ValueError:
        raise ValueError("network.address must be an IPv4 address with a prefix, such as 192.168.150.10/24") from None
    subnet = interface.network
    require(subnet.prefixlen <= 30 and interface.ip not in (subnet.network_address, subnet.broadcast_address),
            "network.address must be a host address in a /30 or larger subnet")
    require(interface.ip.is_private, "network.address must be a private address")


def load_settings(config, environ, role):
    data = read_config(config)
    validate_config_keys(data, role.settings)
    config_dir = config.absolute().parent if config is not None else None
    values = resolve_settings(data, environ, config_dir, role.settings)
    for validate in (validate_vm, validate_media, validate_network, *role.validators):
        validate(values)
    return values


# Render: build the Dogtag config, embed guest files and fill the Kickstart template.
def read_text(path):
    return path.read_text(encoding="utf-8")


def embed_file(contents, destination, mode, source):
    delimiter = "PKI_IN_A_BOX_EOF"
    require(not any(line.lstrip(" \t").startswith("%") or line == delimiter
                    for line in contents.split("\n")),
            f"{source} contains a reserved Kickstart or heredoc line")
    if not contents.endswith("\n"):
        contents += "\n"
    return (
        f"install -d -m 0755 {Path(destination).parent}\n"
        f"cat > {destination} <<'{delimiter}'\n"
        f"{contents}{delimiter}\n"
        f"chmod {mode} {destination}\n"
    )


def render_dogtag_config(base_cfg, values):
    curve, algorithm = CURVES[values["CA_SIGNING_CURVE"]]
    subject = values["CA_SUBJECT_DN"].replace("%", "%%")
    domain = values["CA_SECURITY_DOMAIN"].replace("%", "%%")
    return (
        read_text(base_cfg).rstrip("\n") + "\n"
        f"pki_ca_signing_subject_dn={subject}\n"
        f"pki_security_domain_name={domain}\n"
        f"pki_ca_signing_key_size={curve}\n"
        f"pki_ca_signing_key_algorithm={algorithm}\n"
        f"pki_ca_signing_signing_algorithm={algorithm}\n"
    )


def render_ca_files(values):
    base_cfg = COMMON / "guest/ca.cfg"
    files = embed_file(render_dogtag_config(base_cfg, values), f"{GUEST_SHARE}/ca.cfg", "0644", base_cfg)
    if values.get("CA_SIGNING_PROFILE"):
        profile = Path(values["CA_SIGNING_PROFILE"])
        require(profile.is_file(), f"ca.signing_profile must be a regular file: {profile}")
        contents = read_text(profile)
        require(contents, f"ca.signing_profile must not be empty: {profile}")
        files += embed_file(contents, f"{GUEST_SHARE}/caCert.profile", "0644", profile)
    # install-sub-ca adds and enables these end-entity profiles.
    for name in values.get("CA_PROFILES", []):
        profile = Path(name)
        files += embed_file(read_text(profile), f"{GUEST_SHARE}/profiles/{profile.name}", "0644", profile)
    return files


def render_client_files(values):
    interface = ipaddress.IPv4Interface(values["NETWORK_ADDRESS"])
    # Values are validated above, so plain KEY=value lines are safe to parse with sed.
    enroll = (f"CA_HOST={values['ENROLL_CA_HOST']}\n"
              f"PROFILE={values['ENROLL_PROFILE']}\n"
              f"ROOT_SHA256={values['ENROLL_ROOT_SHA256']}\n"
              f"CLIENT_ADDRESS={interface.ip}\n")
    files = embed_file(enroll, f"{GUEST_SHARE}/enroll.conf", "0644", "enroll settings")
    ca_host = values["ENROLL_CA_HOST"]
    return files + f"echo '{values['ENROLL_CA_ADDRESS']}   {ca_host} {ca_host.split('.', 1)[0]}' >> /etc/hosts\n"


def render_guest_files(values, role):
    guest_lib = COMMON / "guest/ca-lib.sh"

    # Anaconda runs these heredocs in the installed system's %post.
    guest_files = "%post --erroronfail\nset -euo pipefail\n"
    guest_files += embed_file(read_text(guest_lib), "/usr/local/lib/pki-in-a-box/ca-lib.sh", "0644", guest_lib)
    for script, command in role.commands:
        guest_files += embed_file(read_text(script), f"/usr/local/sbin/{command}", "0700", script)
    return guest_files + role.guest_files(values) + "%end"


def render_network(values, role):
    fqdn = values["FQDN"]
    if "NETWORK_ADDRESS" not in values:
        return f"network --hostname={fqdn}", "firewall --enabled", "127.0.0.1"
    interface = ipaddress.IPv4Interface(values["NETWORK_ADDRESS"])
    network = (f"network --device=link --bootproto=static --ip={interface.ip} "
               f"--netmask={interface.netmask} --noipv6 --activate --hostname={fqdn}")
    ports = ",".join(port.replace("/", ":") for port in role.ports)
    firewall = f"firewall --enabled --port={ports}" if ports else "firewall --enabled"
    return network, firewall, str(interface.ip)


def render_kickstart(values, role):
    fqdn = values["FQDN"]
    network, firewall, host_address = render_network(values, role)
    replacements = {
        "@FQDN@": fqdn,
        "@SHORTNAME@": fqdn.split(".", 1)[0],
        "@ADMIN_USER@": values["ADMIN_USER"],
        "@NETWORK@": network,
        "@FIREWALL@": firewall,
        "@PACKAGES@": "\n".join(role.packages),
        "@HOST_ADDRESS@": host_address,
        "@GUEST_FILES@": render_guest_files(values, role),
    }
    pattern = "|".join(map(re.escape, replacements))
    return re.sub(pattern, lambda match: replacements[match[0]],
                  read_text(COMMON / "kickstart/vm.ks.in"))


ROLES = {"offline-root": offline_root(), "subordinate-ca": subordinate_ca(), "lab-client": lab_client()}


def main():
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ROLES:
        sys.exit(f"usage: render.py {{{','.join(ROLES)}}} OUTPUT [config.toml]")
    role = ROLES[sys.argv[1]]
    output = Path(sys.argv[2])
    config = Path(sys.argv[3]) if len(sys.argv) == 4 else None
    try:
        values = load_settings(config, os.environ, role)
        output.write_text(render_kickstart(values, role), encoding="utf-8")
    except (OSError, ValueError) as error:
        location = f"{config}: " if config is not None else ""
        sys.exit(f"deploy: {location}{error}")

    values["INIT_COMMAND"] = role.init_command
    for key in OUTPUT_KEYS:
        print(values.get(key, ""))


if __name__ == "__main__":
    main()

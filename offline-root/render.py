"""Validate offline-root settings and render a password-free Kickstart."""

import os
from pathlib import Path
import re
import sys

if sys.version_info < (3, 11):
    sys.exit("deploy: Python 3.11 or newer is required")

import tomllib


ROOT = Path(__file__).resolve().parent
SETTINGS = {
    "media": {
        "iso": ("ISO", str(ROOT.parent / "rhel-10.3-x86_64-dvd.iso")),
        "sha256": ("ISO_SHA256", ""),
    },
    "vm": {
        "name": ("VM_NAME", "offline-root"),
        "fqdn": ("FQDN", ""),
        "admin_user": ("ADMIN_USER", "caoperator"),
        "memory_mb": ("MEMORY_MB", 4096),
        "vcpus": ("VCPUS", 2),
        "disk_gb": ("DISK_GB", 20),
        "osinfo": ("OSINFO", "rhel10.0"),
    },
    "ca": {
        "subject_dn": ("CA_SUBJECT_DN", "CN=PKI-in-a-box Offline Root CA,O=PKI-in-a-box"),
        "security_domain": ("CA_SECURITY_DOMAIN", "PKI-in-a-box"),
        "signing_curve": ("CA_SIGNING_CURVE", "P-384"),
        "signing_profile": ("CA_SIGNING_PROFILE", ""),
    },
}
CURVES = {
    "P-256": ("nistp256", "SHA256withEC"),
    "P-384": ("nistp384", "SHA384withEC"),
    "P-521": ("nistp521", "SHA512withEC"),
}
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def single_line(value):
    return value == value.strip() and not re.search(r"[\x00-\x1f\x7f-\x9f]", value)


def read_config(config):
    if config is None:
        return {}
    require(config.is_file(), "config must be a regular TOML file")
    with config.open("rb") as stream:
        return tomllib.load(stream)


def validate_config_keys(data):
    for section, table in data.items():
        require(section in SETTINGS, f"unknown section: {section}")
        require(isinstance(table, dict), f"{section} must be a TOML table")
        for key in table:
            require(key in SETTINGS[section], f"unknown setting: {section}.{key}")


def config_value(value, label, default, directory):
    expected = "an integer" if type(default) is int else "a string"
    require(type(value) is type(default), f"{label} must be {expected}")
    if directory is not None and value:
        require(single_line(value), f"{label} must be a single-line path")
        return str(directory / value)
    return value


def environment_value(environ, key, default):
    value = environ.get(key)
    if not value:
        return default
    if type(default) is int and isinstance(value, str):
        require(re.fullmatch(r"[1-9][0-9]*", value), f"{key} must be a positive integer")
        return int(value)
    return value


def validate_scalar(label, value):
    if isinstance(value, str):
        require(single_line(value),
                f"{label} must be a single-line value without surrounding whitespace or control characters")
    else:
        require(value > 0, f"{label} must be a positive integer")


def resolve_settings(data, environ, config_dir):
    values = {}
    for section, fields in SETTINGS.items():
        table = data.get(section, {})
        for key, (env_key, default) in fields.items():
            label = f"{section}.{key}"
            if key in table:
                path_dir = config_dir if env_key in {"ISO", "CA_SIGNING_PROFILE"} else None
                value = config_value(table[key], label, default, path_dir)
            else:
                value = environment_value(environ, env_key, default)
            validate_scalar(label, value)
            values[env_key] = value
    values["FQDN"] = values["FQDN"] or f'{values["VM_NAME"]}.pki.internal'
    return values


def validate_settings(values):
    name = values["VM_NAME"]
    require(re.fullmatch(DNS_LABEL, name), "vm.name must be a lowercase DNS label (up to 63 characters)")
    fqdn = values["FQDN"]
    require(len(fqdn) <= 253 and re.fullmatch(rf"{DNS_LABEL}(?:\.{DNS_LABEL})+", fqdn),
            "vm.fqdn must be a lowercase dotted hostname (up to 253 characters)")
    admin = values["ADMIN_USER"]
    require(admin != "root" and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", admin),
            "vm.admin_user must be a valid local account name other than root")
    require(re.fullmatch(r"[a-zA-Z0-9._-]+", values["OSINFO"]), "invalid vm.osinfo")
    require(values["ISO"], "media.iso must not be empty")
    sha256 = values["ISO_SHA256"]
    require(not sha256 or re.fullmatch(r"[0-9a-fA-F]{64}", sha256),
            "media.sha256 must be a 64-digit hexadecimal checksum")
    require(values["CA_SUBJECT_DN"], "ca.subject_dn must not be empty")
    require(values["CA_SECURITY_DOMAIN"], "ca.security_domain must not be empty")
    require(values["CA_SIGNING_CURVE"] in CURVES, "ca.signing_curve must be P-256, P-384, or P-521")


def load_settings(config, environ):
    data = read_config(config)
    validate_config_keys(data)
    config_dir = config.absolute().parent if config is not None else None
    values = resolve_settings(data, environ, config_dir)
    validate_settings(values)
    return values


def read_text(path):
    return path.read_text(encoding="utf-8")


def embed_file(contents, destination, mode, source):
    delimiter = "OFFLINE_ROOT_EOF"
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


def render_guest_files(values):
    base_cfg = ROOT / "guest/root-ca.cfg"
    init_script = ROOT / "guest/init-root-ca.sh"
    dogtag = render_dogtag_config(base_cfg, values)

    # Anaconda runs these heredocs in the installed system's %post.
    guest_files = "%post --erroronfail\nset -euo pipefail\n"
    guest_files += embed_file(read_text(init_script), "/usr/local/sbin/init-root-ca", "0700", init_script)
    guest_files += embed_file(dogtag, "/usr/local/share/offline-root/root-ca.cfg", "0644", base_cfg)
    if values["CA_SIGNING_PROFILE"]:
        profile = Path(values["CA_SIGNING_PROFILE"])
        require(profile.is_file(), f"ca.signing_profile must be a regular file: {profile}")
        contents = read_text(profile)
        require(contents, f"ca.signing_profile must not be empty: {profile}")
        guest_files += embed_file(contents, "/usr/local/share/offline-root/caCert.profile", "0644", profile)
    return guest_files + "%end"


def render_kickstart(values):
    fqdn = values["FQDN"]
    replacements = {
        "@FQDN@": fqdn,
        "@SHORTNAME@": fqdn.split(".", 1)[0],
        "@ADMIN_USER@": values["ADMIN_USER"],
        "@GUEST_FILES@": render_guest_files(values),
    }
    return re.sub(r"@(?:FQDN|SHORTNAME|ADMIN_USER|GUEST_FILES)@",
                  lambda match: replacements[match[0]],
                  read_text(ROOT / "kickstart/root-ca.ks.in"))


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: render.py OUTPUT [config.toml]")
    output = Path(sys.argv[1])
    config = Path(sys.argv[2]) if len(sys.argv) == 3 else None
    try:
        values = load_settings(config, os.environ)
        output.write_text(render_kickstart(values), encoding="utf-8")
    except (OSError, ValueError) as error:
        location = f"{config}: " if config is not None else ""
        sys.exit(f"deploy: {location}{error}")

    # The Bash caller reads this fixed-order record only on success.
    for key in ("ISO", "ISO_SHA256", "VM_NAME", "ADMIN_USER", "MEMORY_MB", "VCPUS", "DISK_GB", "OSINFO"):
        print(values[key])


if __name__ == "__main__":
    main()

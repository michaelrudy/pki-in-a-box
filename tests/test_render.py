import configparser
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

# The modules under test live in common/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))

from render import ROLES, load_settings, render_kickstart


ROOT, SUBORDINATE, CLIENT = ROLES["offline-root"], ROLES["subordinate-ca"], ROLES["lab-client"]
PIN = ":".join(["AB"] * 32)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def load(self, text, environ=None, role=ROOT):
        config = self.directory / "ca.toml"
        config.write_text(text, encoding="utf-8")
        return load_settings(config, environ or {}, role)

    def test_toml_takes_precedence_and_paths_are_config_relative(self):
        values = self.load(
            '[media]\niso = "images/install dvd.iso"\n'
            '[vm]\nname = "custom-root"\nmemory_mb = 6144\n'
            '[ca]\nsigning_profile = "profiles/root.profile"\n',
            {"VM_NAME": "env-root", "MEMORY_MB": "invalid", "VCPUS": "4"},
        )
        self.assertEqual(values["VM_NAME"], "custom-root")
        self.assertEqual(values["FQDN"], "custom-root.pki.internal")
        self.assertEqual(values["MEMORY_MB"], 6144)
        self.assertEqual(values["VCPUS"], 4)
        self.assertEqual(Path(values["ISO"]), self.directory / "images/install dvd.iso")
        self.assertEqual(Path(values["CA_SIGNING_PROFILE"]), self.directory / "profiles/root.profile")

    def test_invalid_toml_settings_are_rejected(self):
        for text, message in (
            ("[typo]\n", "unknown section: typo"),
            ("vm = []\n", "vm must be a TOML table"),
            ("[vm]\ncpus = 2\n", r"unknown setting: vm\.cpus"),
            ('[vm]\nvcpus = "2"\n', "must be an integer"),
            ("[vm]\nvcpus = true\n", "must be an integer"),
            ("[vm]\nvcpus = 0\n", "must be a positive integer"),
            ('[vm]\nname = "not-a-host-"\n', "must be a lowercase DNS label"),
            ('[ca]\nsubject_dn = "CN=Root\\npki_hostname=example.org"\n', "single-line value"),
            ('[network]\nname = "pki-lab"\n', "unknown section: network"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                self.load(text)

        with self.assertRaises(tomllib.TOMLDecodeError):
            self.load("[vm]\nvcpus = 1\nvcpus = 2\n")

    def test_subordinate_settings_are_role_specific(self):
        for text, message in (
            ('[ca]\nsigning_profile = "root.profile"\n', r"unknown setting: ca\.signing_profile"),
            ('[network]\naddress = "192.168.150.10"\n', "network.address must be a host address"),
            ('[network]\naddress = "192.168.150.0/24"\n', "network.address must be a host address"),
            ('[network]\naddress = "8.8.8.10/24"\n', "must be a private address"),
            ('[network]\naddress = "lab"\n', "IPv4 address with a prefix"),
            ('[network]\nname = "pki lab"\n', "invalid network.name"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                self.load(text, role=SUBORDINATE)

    def test_render_preserves_dogtag_values_and_embeds_profile(self):
        profile = self.directory / "root.profile"
        profile.write_text("# literal @FQDN@\npolicyset.example=enabled\n", encoding="utf-8")
        values = self.load(
            '[vm]\nname = "custom-root"\nfqdn = "signer.lab.internal"\nadmin_user = "operator"\n'
            '[ca]\nsubject_dn = "CN=100% Offline Root"\nsecurity_domain = "R&D #1"\n'
            'signing_curve = "P-256"\nsigning_profile = "root.profile"\n'
        )
        kickstart = render_kickstart(values, ROOT)
        self.assertIn("\nnetwork --hostname=signer.lab.internal\n", kickstart)
        self.assertIn("\nfirewall --enabled\n", kickstart)
        self.assertIn("127.0.0.1   signer.lab.internal signer", kickstart)
        self.assertIn("user --name=operator --groups=wheel --iscrypted --password=@ADMIN_HASH@\n", kickstart)
        for placeholder in ("@NETWORK@", "@FIREWALL@", "@HOST_ADDRESS@", "@GUEST_FILES@", "@SHORTNAME@"):
            self.assertNotIn(placeholder, kickstart)
        self.assertIn("/usr/local/lib/pki-in-a-box/ca-lib.sh <<'PKI_IN_A_BOX_EOF'\n", kickstart)
        self.assertIn("/usr/local/sbin/init-root-ca <<'PKI_IN_A_BOX_EOF'\n", kickstart)
        self.assertIn("/usr/local/sbin/sign-sub-ca <<'PKI_IN_A_BOX_EOF'\n", kickstart)
        self.assertIn(
            "/usr/local/share/pki-in-a-box/caCert.profile <<'PKI_IN_A_BOX_EOF'\n"
            "# literal @FQDN@\npolicyset.example=enabled\nPKI_IN_A_BOX_EOF\n",
            kickstart,
        )
        dogtag = kickstart.split("/ca.cfg <<'PKI_IN_A_BOX_EOF'\n", 1)[1]
        settings = configparser.ConfigParser()
        settings.read_string(dogtag.split("\nPKI_IN_A_BOX_EOF\n", 1)[0])
        self.assertEqual(settings["CA"]["pki_ca_signing_subject_dn"], "CN=100% Offline Root")
        self.assertEqual(settings["CA"]["pki_security_domain_name"], "R&D #1")
        self.assertEqual(settings["CA"]["pki_ca_signing_key_size"], "nistp256")
        self.assertEqual(settings["CA"]["pki_ca_signing_signing_algorithm"], "SHA256withEC")

    def test_subordinate_renders_static_network(self):
        values = self.load(
            '[vm]\nname = "issuing-g1"\n[network]\naddress = "10.20.30.40/28"\n',
            role=SUBORDINATE,
        )
        kickstart = render_kickstart(values, SUBORDINATE)
        self.assertIn(
            "\nnetwork --device=link --bootproto=static --ip=10.20.30.40 --netmask=255.255.255.240"
            " --noipv6 --activate --hostname=issuing-g1.pki.internal\n",
            kickstart,
        )
        self.assertIn("\nfirewall --enabled --port=8080:tcp,8443:tcp\n", kickstart)
        self.assertIn("10.20.30.40   issuing-g1.pki.internal issuing-g1", kickstart)
        self.assertIn("/usr/local/sbin/init-sub-ca <<'PKI_IN_A_BOX_EOF'\n", kickstart)
        self.assertIn("/usr/local/sbin/install-sub-ca <<'PKI_IN_A_BOX_EOF'\n", kickstart)
        self.assertIn("/usr/local/share/pki-in-a-box/profiles/tlsServerCert.cfg <<'PKI_IN_A_BOX_EOF'\n"
                      "profileId=tlsServerCert\n", kickstart)
        self.assertNotIn("/usr/local/sbin/init-root-ca <<", kickstart)
        self.assertNotIn("/usr/local/sbin/sign-sub-ca <<", kickstart)

    def test_subordinate_profiles_are_checked(self):
        profiles = self.directory / "profiles"
        profiles.mkdir()
        (profiles / "webServer.cfg").write_text("profileId=webServer\n", encoding="utf-8")
        (profiles / "other.cfg").write_text("profileId=webServer\n", encoding="utf-8")
        (profiles / "bad-name.cfg").write_text("profileId=bad-name\n", encoding="utf-8")
        values = self.load('[ca]\nprofiles = ["profiles/webServer.cfg"]\n', role=SUBORDINATE)
        self.assertEqual(values["CA_PROFILES"], [str(profiles / "webServer.cfg")])
        self.assertIn("/profiles/webServer.cfg <<", render_kickstart(values, SUBORDINATE))
        for profile_list, message in (
            ('["profiles/missing.cfg"]', "not a regular file"),
            ('["profiles/other.cfg"]', "exactly one line profileId=other"),
            ('["profiles/bad-name.cfg"]', "letters-and-digits ID"),
            ('["profiles/webServer.cfg", "profiles/webServer.cfg"]', "duplicate profile webServer"),
            ('"profiles/webServer.cfg"', "must be a list of strings"),
            ("[1]", "must be a list of strings"),
        ):
            with self.subTest(profile_list=profile_list), self.assertRaisesRegex(ValueError, message):
                self.load(f"[ca]\nprofiles = {profile_list}\n", role=SUBORDINATE)

    def test_client_renders_enrollment_settings(self):
        values = self.load(
            '[vm]\nname = "web-01"\n[network]\naddress = "192.168.150.30/24"\n'
            f'[enroll]\nca_host = "issuing-g1.pki.internal"\nca_address = "192.168.150.10"\nroot_sha256 = "{PIN}"\n',
            role=CLIENT,
        )
        kickstart = render_kickstart(values, CLIENT)
        self.assertIn("\nfirewall --enabled --port=9090:tcp\n", kickstart)
        self.assertIn("%packages\n@core\nidm-pki-tools\ncockpit-ws\ncockpit-system\n-openssh-server\n", kickstart)
        self.assertIn(
            "enroll.conf <<'PKI_IN_A_BOX_EOF'\nCA_HOST=issuing-g1.pki.internal\nPROFILE=tlsServerCert\n"
            f"ROOT_SHA256={'ab' * 32}\nCLIENT_ADDRESS=192.168.150.30\nPKI_IN_A_BOX_EOF\n",
            kickstart,
        )
        self.assertIn("192.168.150.10   issuing-g1.pki.internal issuing-g1", kickstart)
        self.assertIn("/usr/local/sbin/request-tls-cert <<", kickstart)
        self.assertNotIn("/ca.cfg <<", kickstart)

    def test_client_enrollment_settings_are_validated(self):
        for text, message in (
            ("", "enroll.root_sha256 must be"),
            ('[enroll]\nroot_sha256 = "abc"\n', "enroll.root_sha256 must be"),
            (f'[enroll]\nroot_sha256 = "{PIN}"\nca_address = "10.0.0.1"\n', "in network.address's subnet"),
            (f'[enroll]\nroot_sha256 = "{PIN}"\nca_host = "ca"\n', "enroll.ca_host must be"),
            (f'[enroll]\nroot_sha256 = "{PIN}"\nprofile = "tls server"\n', "enroll.profile must be"),
            ('[ca]\nsubject_dn = "CN=x"\n', "unknown section: ca"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                self.load(text, role=CLIENT)

    def test_profile_cannot_end_the_kickstart_section_or_heredoc(self):
        profile = self.directory / "root.profile"
        values = self.load('[ca]\nsigning_profile = "root.profile"\n')
        for line in ("  %end\r\n", "PKI_IN_A_BOX_EOF\n"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "reserved Kickstart or heredoc line"):
                profile.write_text(line, encoding="utf-8")
                render_kickstart(values, ROOT)


if __name__ == "__main__":
    unittest.main()

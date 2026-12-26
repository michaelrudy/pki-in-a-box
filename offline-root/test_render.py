import configparser
from pathlib import Path
import tempfile
import tomllib
import unittest

from render import load_settings, render_kickstart


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def load(self, text, environ=None):
        config = self.directory / "root.toml"
        config.write_text(text, encoding="utf-8")
        return load_settings(config, environ or {})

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
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                self.load(text)

        with self.assertRaises(tomllib.TOMLDecodeError):
            self.load("[vm]\nvcpus = 1\nvcpus = 2\n")

    def test_render_preserves_dogtag_values_and_embeds_profile(self):
        profile = self.directory / "root.profile"
        profile.write_text("# literal @FQDN@\npolicyset.example=enabled\n", encoding="utf-8")
        values = self.load(
            '[vm]\nname = "custom-root"\nfqdn = "signer.lab.internal"\nadmin_user = "operator"\n'
            '[ca]\nsubject_dn = "CN=100% Offline Root"\nsecurity_domain = "R&D #1"\n'
            'signing_curve = "P-256"\nsigning_profile = "root.profile"\n'
        )
        kickstart = render_kickstart(values)
        self.assertIn("network --hostname=signer.lab.internal\n", kickstart)
        self.assertIn("127.0.0.1   signer.lab.internal signer", kickstart)
        self.assertIn("user --name=operator --groups=wheel --iscrypted --password=@ADMIN_HASH@\n", kickstart)
        self.assertNotIn("@GUEST_FILES@", kickstart)
        self.assertIn("/usr/local/sbin/init-root-ca <<'OFFLINE_ROOT_EOF'\n", kickstart)
        self.assertIn(
            "/usr/local/share/offline-root/caCert.profile <<'OFFLINE_ROOT_EOF'\n"
            "# literal @FQDN@\npolicyset.example=enabled\nOFFLINE_ROOT_EOF\n",
            kickstart,
        )
        dogtag = kickstart.split("/root-ca.cfg <<'OFFLINE_ROOT_EOF'\n", 1)[1]
        settings = configparser.ConfigParser()
        settings.read_string(dogtag.split("\nOFFLINE_ROOT_EOF\n", 1)[0])
        self.assertEqual(settings["CA"]["pki_ca_signing_subject_dn"], "CN=100% Offline Root")
        self.assertEqual(settings["CA"]["pki_security_domain_name"], "R&D #1")
        self.assertEqual(settings["CA"]["pki_ca_signing_key_size"], "nistp256")
        self.assertEqual(settings["CA"]["pki_ca_signing_signing_algorithm"], "SHA256withEC")

    def test_profile_cannot_end_the_kickstart_section_or_heredoc(self):
        profile = self.directory / "root.profile"
        values = self.load('[ca]\nsigning_profile = "root.profile"\n')
        for line in ("  %end\r\n", "OFFLINE_ROOT_EOF\n"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "reserved Kickstart or heredoc line"):
                profile.write_text(line, encoding="utf-8")
                render_kickstart(values)


if __name__ == "__main__":
    unittest.main()

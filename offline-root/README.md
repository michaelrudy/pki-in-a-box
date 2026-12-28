# Offline root CA

Builds an air-gapped RHEL 10 VM on local KVM/libvirt and initializes it as a
Dogtag root CA. Dogtag is the upstream of Red Hat Certificate System (RHCS);
RHEL 10 ships it in AppStream as `idm-pki-*`.

Everything installs from the RHEL DVD ISO. The VM never has a network
interface, so it needs no internet access and no subscription registration.

## Layout

| Path | Purpose |
|---|---|
| `deploy.sh` | Runs [`common/deploy.sh`](../common/deploy.sh) with the `offline-root` role and no NIC |
| `guest/init-root-ca.sh` | Installed as `/usr/local/sbin/init-root-ca`; creates the 389 DS instance and runs `pkispawn` |
| `guest/sign-sub-ca.sh` | Installed as `/usr/local/sbin/sign-sub-ca`; signs a subordinate CSR from the transfer disk |
| `root.example.toml` | Copyable template for each VM and root certificate |

The `guest/` directory holds files installed inside the VM; the VM's libvirt
name is set separately by `vm.name`. The renderer, Kickstart template, base
`pkispawn` config and guest helper library are shared with the subordinate CA
in [`common/`](../common).

## Isolation model

The VM is created with:

- `--network none`: no virtual NIC. It is not on a private or isolated libvirt
  network; those still connect to a host bridge.
- `--channel none`: no QEMU guest agent channel.
- `--graphics none` and `--controller usb,model=none`: serial console only, so
  no clipboard sharing or USB redirection.
- No shared folders, and autostart disabled.

`deploy.sh` checks the saved domain XML with `common/isolation.py` and fails if
any `<interface>`, `<channel>`, `<filesystem>`, `<graphics>`, `<redirdev>`,
`<hostdev>` or `<smartcard>` device is present. `init-root-ca` refuses to run if the guest
sees any network interface other than `lo`.

The disk is LUKS-encrypted. Remember that a KVM host administrator can still
access a running guest's memory, so the host is part of what you trust.

Files move in and out only on disk images that you attach and detach with
`virsh attach-disk` and `virsh detach-disk`.

## Prerequisites

- KVM host with libvirt, `virt-install`, and your user in the `libvirt` group.
- Python 3.11 or newer on the host. No third-party Python packages are needed.
- The RHEL 10.3 **DVD** ISO (not the Boot ISO), in the repository root
  by default. `*.iso` is ignored by Git.
- The ISO must be readable by libvirt's QEMU user.

## Deploy

```bash
cp offline-root/root.example.toml offline-root/example-root-g1.toml
# Edit the copy, including media.sha256 from the Red Hat download page.
./offline-root/deploy.sh offline-root/example-root-g1.toml
```

Keep one config per root. Give each VM a unique `vm.name` and choose a distinct
`ca.subject_dn`; a generation suffix like `G1` makes future root replacements
easier to distinguish. The VM name and certificate subject are independent.
The subject is a full Dogtag DN (for example,
`CN=Example Offline Root CA G1,O=Example Corp,C=US`), so you can add or omit
subject attributes as needed. Dogtag validates the DN at initialization.

The file uses TOML: quote strings and leave integers unquoted. `#` starts
a comment outside strings; shell expansions are not evaluated. Unknown and
duplicate settings are rejected. Relative `media.iso` and `ca.signing_profile`
paths resolve from the config directory. Legacy flat `.env` files are no
longer accepted; copy your settings into the TOML template.

TOML entries override their corresponding environment variables, then the
built-in defaults apply. The environment overrides remain:

| TOML keys | Environment variables (in the same order) |
|---|---|
| `media.iso`, `media.sha256` | `ISO`, `ISO_SHA256` |
| `vm.name`, `vm.fqdn`, `vm.admin_user`, `vm.memory_mb`, `vm.vcpus`, `vm.disk_gb`, `vm.osinfo` | `VM_NAME`, `FQDN`, `ADMIN_USER`, `MEMORY_MB`, `VCPUS`, `DISK_GB`, `OSINFO` |
| `ca.subject_dn`, `ca.security_domain`, `ca.signing_curve`, `ca.signing_profile` | `CA_SUBJECT_DN`, `CA_SECURITY_DOMAIN`, `CA_SIGNING_CURVE`, `CA_SIGNING_PROFILE` |

Relative paths from environment overrides resolve from the working directory.
The config argument is optional.

`ca.signing_curve` supports `P-256`, `P-384` (default), and `P-521`, with
SHA-256, SHA-384, and SHA-512 respectively. For advanced fields such as
validity or the basic constraints path length, copy
`/usr/share/pki/ca/conf/caCert.profile` from the same Dogtag version and set
`ca.signing_profile` to the edited UTF-8 copy. This is a complete native profile,
not an overlay. Review and test it on a disposable CA first: the resulting
certificate must be a self-signed CA certificate with certificate and CRL
signing usages. The profile applies only when the root is created.

VPN and Cockpit server certificate fields (SANs, EKUs, and so on) belong in
profiles on a subordinate issuing CA, not in the offline root config.

`deploy.sh` will:

1. Validate the settings, print the ISO's SHA-256, and abort if it doesn't match
   the configured checksum.
2. Ask for the operator account's console password, or generate one if you
   leave it empty. Only its SHA-512 crypt hash goes into the Kickstart file,
   which is temporary and deleted when the script exits.
3. Attach you to the installer's serial console. Anaconda asks for the LUKS
   passphrase there, so it is never written to a file.
4. Power off the VM when the install completes, then verify isolation.

## Initialize the root CA

```bash
virsh start example-root-g1 && virsh console example-root-g1   # Ctrl+] to detach
```

Enter the LUKS passphrase, log in as the operator account, then run:

```bash
sudo /usr/local/sbin/init-root-ca
```

The script shows the configured certificate subject, security domain and
signing settings for confirmation before generating keys. It then asks for:

- **NSS database password**: protects the CA private keys. Use mixed-case
  letters, digits and symbols; NSS in FIPS mode can reject a password that
  meets the script's length check.
- **caadmin password**: for the CA admin account and its PKCS#12 file at
  `/root/.dogtag/pki-tomcat/ca_admin_cert.p12`.

The 389 DS Directory Manager password is random. Dogtag stores it in its own
configuration, and you can administer DS as root with `dsconf pki`.

The script then:

1. Creates the 389 DS instance `pki`, listening on `127.0.0.1` only.
2. Runs `pkispawn`, which generates the configured root signing key and
   self-signed certificate (20 years with the packaged profile).
3. Exports the public certificate to `/var/lib/pki-in-a-box/export/root-ca.crt`
   and prints its SHA-256 fingerprint. Record the fingerprint in your key
   ceremony log.

The secrets exist only in a temporary `pkispawn` file under `/dev/shm`, which
is RAM-backed and removed on exit. `pkispawn` masks them in its logs.

## Sign a subordinate CA

The root signs subordinate CSRs that arrive on a transfer disk, a 1 MiB raw
image that the host plugs into one VM at a time. It holds a plain tar archive
and no filesystem, so the root never mounts it, and the root keeps no NIC.
The full round trip is in the
[subordinate README](../subordinate-ca/README.md#4-sign-through-the-transfer-disk).
On the root, with the disk attached, run:

```bash
sudo /usr/local/sbin/sign-sub-ca
```

The script:

1. Reads only `sub-ca.csr` from the disk and checks its signature.
2. Shows the CSR and its SHA-256 checksum. Compare the checksum with the one
   `init-sub-ca` printed on the subordinate's console before confirming.
3. Asks for the `caadmin` password, loads the admin certificate into a
   temporary NSS database under `/dev/shm`, and issues the certificate with
   Dogtag's `caCACert` profile (CA:TRUE, certificate and CRL signing, no path
   length limit).
4. Checks the result chains to the root and matches the CSR's key, then
   replaces the disk's contents with `sub-ca.crt` and `root-ca.crt`.
5. Prints the serial number and fingerprints for your key ceremony log.

Dogtag records every issued certificate in its own database.

## Test the renderer

From the repository root, run `python3 -B -m unittest discover -s tests`.
These tests do not need libvirt or the RHEL DVD.

## Known limitations and next steps

- Dogtag keeps the NSS database password in
  `/var/lib/pki/pki-tomcat/conf/password.conf` so the server can start
  unattended. The file is readable only by root and the `pkiuser` service
  account, and the disk is encrypted.
- Dogtag's Tomcat listens on all addresses (ports 8080 and 8443). Only
  loopback exists in the VM, and firewalld is enabled.
- The packaged `caCACert` profile sets no path length limit. To stop
  subordinates from creating further CAs, set `pathLen` 0 in the root
  instance's `caCACert` profile before signing.
- Not yet scripted:
  - CRL publication schedule, and exporting the root's CRL on the transfer
    disk.
  - Encrypted backup of the NSS database and CA data, and a restore test.
  - Offline patching from a newer DVD.

# Subordinate CA

Deploys a RHEL 10.3 KVM guest with Dogtag that becomes a subordinate
(issuing) CA under the [offline root](../offline-root/README.md). Unlike the
root, it has one NIC on an isolated libvirt network so lab clients can reach it. It generates the subordinate CA key and a certificate signing request
(CSR), carries the CSR to the offline root on a transfer disk, and installs the
signed certificate. The private keys never leave their VMs; only the CSR and
public certificates cross on the disk.

## Layout

| Path | Purpose |
|---|---|
| `deploy.sh` | Runs [`common/deploy.sh`](../common/deploy.sh) with the `subordinate-ca` role |
| `guest/init-sub-ca.sh` | Installed as `/usr/local/sbin/init-sub-ca`; runs Dogtag external-CA step one and writes the CSR to the transfer disk |
| `guest/install-sub-ca.sh` | Installed as `/usr/local/sbin/install-sub-ca`; checks the signed certificate from the transfer disk, runs step two and adds the end-entity profiles |
| `guest/approve-cert.sh` | Installed as `/usr/local/sbin/approve-cert`; lists pending certificate requests and approves or rejects one |
| `profiles/tlsServerCert.cfg` | End-entity profile for TLS server certificates (for example, Cockpit) |
| `network/pki-lab.xml` | Isolated libvirt network: no forwarding and no DHCP |
| `subordinate.example.toml` | Copyable template for each subordinate VM and CA |

## Security model

- **Isolated network:** `pki-lab` has no `<forward>` element, so guests can
  reach each other and the host's bridge address (`192.168.150.1`) but nothing
  beyond the host. Before installing, `deploy.sh` refuses to continue unless
  the network is active, has no forwarding, and contains the configured
  address outside any DHCP range and different from the bridge address.
- **One NIC:** after installing, `deploy.sh` checks that the domain has exactly
  one interface, attached to the configured network, and no channels, shared
  folders, graphics, USB redirection, passthrough or smartcards.
- **Static address:** Anaconda configures the address, hostname and an
  `/etc/hosts` entry. There is no gateway or DNS.
- **Firewall:** only Dogtag's ports, 8080 and 8443, are open. SSH is not
  installed; use `virsh console`.
- **Same base as the root:** LUKS, SELinux enforcing, FIPS mode and a locked
  root account.

## 1. Create the isolated network (once per host)

```bash
sudo virsh net-define subordinate-ca/network/pki-lab.xml
sudo virsh net-start pki-lab
sudo virsh net-autostart pki-lab
```

If `192.168.150.0/24` is already used on your host, edit the XML and the
`network.address` setting in your config. To remove the network later, run
`sudo virsh net-destroy pki-lab` and `sudo virsh net-undefine pki-lab`.

## 2. Configure the subordinate

```bash
cp subordinate-ca/subordinate.example.toml subordinate-ca/example-issuing-g1.toml
```

Edit `vm.name`, `network.address` and the `[ca]` subject. Choose a subject DN
that differs from the root's. Settings work as in the
[root README](../offline-root/README.md#deploy), with two
differences:

| Setting | Default | Environment variable |
|---|---|---|
| `network.name` | `pki-lab` | `NETWORK_NAME` |
| `network.address` | `192.168.150.10/24` | `NETWORK_ADDRESS` |

- `network.address` is an IPv4 address with a prefix length, and it must be
  private.
- `ca.signing_profile` is not accepted, because the root's profile signs the
  subordinate certificate.
- `ca.profiles` (environment variable `CA_PROFILES`, separated by `:`) lists
  the end-entity profiles that `install-sub-ca` adds and enables. The default
  is `[profiles/tlsServerCert.cfg]`. Each file must be named `<profileId>.cfg`
  and contain a matching `profileId=` line; paths are relative to the config
  file.

## 3. Deploy

```bash
./subordinate-ca/deploy.sh subordinate-ca/example-issuing-g1.toml
```

The prompts are the same as for the root: the console password, a
confirmation, and the LUKS passphrase in the Anaconda console. When the
installer powers off, start the VM and attach to its console:

```bash
sudo virsh start example-issuing-g1
sudo virsh console example-issuing-g1
```

## 4. Sign through the transfer disk

The CSR and certificates move on a transfer disk instead of the network, so
the offline root never needs a NIC. The disk is a 1 MiB raw image holding a
plain tar archive, with no filesystem, so neither VM mounts it.
[`common/transfer-disk.sh`](../common/transfer-disk.sh) hot-plugs it into one
running VM at a time and refuses to attach it to a second one. Attachments are
live only and never change a VM's saved definition.

Keep the image in a directory that libvirt's QEMU user can reach, such as the
repository (`*.img` is ignored by Git). Run the host commands from the
repository root:

```bash
common/transfer-disk.sh create transfer-issuing-g1.img
common/transfer-disk.sh attach example-issuing-g1 transfer-issuing-g1.img
```

**Subordinate console: generate the key and CSR.**

```bash
sudo /usr/local/sbin/init-sub-ca
```

The script refuses to start without the transfer disk. It prompts for the NSS
database and `caadmin` passwords, creates a loopback-only 389 DS instance and
runs `pkispawn` step one. In FIPS mode, the NSS password needs mixed-case
letters, digits and symbols. It verifies the CSR's signature, keeps a copy at
`/var/lib/pki-in-a-box/export/sub-ca.csr`, writes it to the disk and prints
its SHA-256 checksum. Record the checksum.

**Host: move the disk to the root.** You can inspect it on the way.

```bash
common/transfer-disk.sh detach example-issuing-g1 transfer-issuing-g1.img
common/transfer-disk.sh list transfer-issuing-g1.img
common/transfer-disk.sh attach example-root-g1 transfer-issuing-g1.img
```

**Root console: sign.**

```bash
sudo /usr/local/sbin/sign-sub-ca
```

Compare the displayed checksum with the one you recorded, then confirm and
enter the root's `caadmin` password. The root issues the certificate with
Dogtag's `caCACert` profile and replaces the disk's contents with `sub-ca.crt`
and `root-ca.crt`. See the [root README](../offline-root/README.md#sign-a-subordinate-ca).

**Host: move the disk back.**

```bash
common/transfer-disk.sh detach example-root-g1 transfer-issuing-g1.img
common/transfer-disk.sh attach example-issuing-g1 transfer-issuing-g1.img
```

**Subordinate console: install the signed certificate.**

```bash
sudo /usr/local/sbin/install-sub-ca
```

The script reads only `sub-ca.crt` and `root-ca.crt` and checks that:

- The root certificate is self-signed.
- The subordinate certificate is a CA certificate signed by that root.
- The subordinate certificate matches the key from step one.

It shows the root's SHA-256 fingerprint; confirm it matches your key ceremony
log. It then asks for the `caadmin` password, which creates the subordinate's
admin account and `/root/.dogtag/pki-tomcat/ca_admin_cert.p12`; use the one
you entered for `init-sub-ca`. `pkispawn` step two reuses the NSS and DS
passwords that step one stored. The script then:

- Checks that Dogtag is using the signed certificate.
- Saves `sub-ca.crt`, `root-ca.crt` and `ca-chain.crt` to
  `/var/lib/pki-in-a-box/export/`.
- Adds and enables each profile from `ca.profiles`.

Detach the disk when you're done. Keep the image or delete it; it contains
only public certificates.

```bash
common/transfer-disk.sh detach example-issuing-g1 transfer-issuing-g1.img
```

Clients on `pki-lab` need an `/etc/hosts` entry for the subordinate's FQDN,
because the lab has no DNS. Give them `ca-chain.crt` to trust the subordinate
and the root.

## 5. Approve certificate requests

Clients such as the [lab client](../lab-client/README.md) submit CSRs over
the network to an end-entity profile. Every request waits for an agent:

```bash
sudo /usr/local/sbin/approve-cert              # list pending requests
sudo /usr/local/sbin/approve-cert 0x1a2b...    # review one
```

Both forms ask for the subordinate's `caadmin` password, which unlocks the
agent certificate in a throwaway NSS database. Reviewing a request shows its
profile, subject, SANs, key type and the SHA-256 of its public key. Approve
only if that hash matches the one the requester printed; you can also reject
the request or leave it pending.

`tlsServerCert` issues certificates valid for 397 days with:

- the CSR's subject, which must contain a CN;
- the CSR's subject alternative names, copied as-is;
- critical key usage `digitalSignature` and extended key usage `serverAuth`.

Keys can be ECDSA P-256/384/521 or RSA 2048–4096.

## Not yet scripted

- More end-entity profiles (for example, VPN clients) and automated
  enrollment (certmonger or ACME).
- CRL publication from the root and the subordinate. The `pki` CLI runs with
  `--skip-revocation-check`, because the root's OCSP responder is offline.
- Backups of the subordinate's NSS database and CA data.

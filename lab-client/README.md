# Lab client

Deploys a small RHEL 10.3 KVM guest on the isolated `pki-lab` network that
gets a TLS server certificate from the [subordinate CA](../subordinate-ca/README.md)
and uses it for the Cockpit web console. It shows the routine end-entity
flow:

1. The client generates its own key and a CSR. The key never leaves the VM.
2. It submits the CSR to the subordinate over HTTPS.
3. An agent approves the request on the subordinate's console.
4. The client downloads the certificate and installs it.

Unlike the CA ceremony, no transfer disk is involved: the client and the
subordinate are both on the lab network, and the CSR and certificate are public.

## Layout

| Path | Purpose |
|---|---|
| `deploy.sh` | Runs [`common/deploy.sh`](../common/deploy.sh) with the `lab-client` role |
| `guest/request-tls-cert.sh` | Installed as `/usr/local/sbin/request-tls-cert`; checks the CA chain against the pinned root, creates the key and CSR, and submits the request |
| `guest/install-tls-cert.sh` | Installed as `/usr/local/sbin/install-tls-cert`; downloads the approved certificate, checks it and installs it for Cockpit |
| `client.example.toml` | Copyable template for each client |

## Trust bootstrap

The client fetches the CA chain over plain HTTP (port 8080). It trusts the
chain only if:

- the root certificate's SHA-256 fingerprint matches `enroll.root_sha256`;
- the subordinate certificate is signed by that root.

Pin the fingerprint that `sign-sub-ca` printed and you recorded in your key
ceremony log. From then on, the `pki` CLI talks HTTPS (port 8443) and verifies
the subordinate's server certificate against the pinned root.

## Configure

```bash
cp lab-client/client.example.toml lab-client/web-01.toml
```

Settings work as in the [root README](../offline-root/README.md#deploy), with
these additions:

| Setting | Default | Environment variable |
|---|---|---|
| `network.name` | `pki-lab` | `NETWORK_NAME` |
| `network.address` | `192.168.150.20/24` | `NETWORK_ADDRESS` |
| `enroll.ca_host` | `subordinate-ca.pki.internal` | `ENROLL_CA_HOST` |
| `enroll.ca_address` | `192.168.150.10` | `ENROLL_CA_ADDRESS` |
| `enroll.profile` | `tlsServerCert` | `ENROLL_PROFILE` |
| `enroll.root_sha256` | none (required) | `ENROLL_ROOT_SHA256` |

- `vm.admin_user` defaults to `labadmin` and `vm.memory_mb` to 2048.
- `enroll.ca_address` must be in `network.address`'s subnet. Anaconda adds it
  to `/etc/hosts` with `enroll.ca_host`, because the lab has no DNS.
- `enroll.root_sha256` accepts the `openssl` form with colons or plain hex.
- The VM's FQDN (`vm.fqdn`, default `<vm.name>.pki.internal`) becomes the
  certificate's CN. The SAN holds the FQDN and the VM's lab address.

## Deploy

```bash
./lab-client/deploy.sh lab-client/web-01.toml
sudo virsh start web-01
sudo virsh console web-01
```

The prompts are the same as for the CAs. The client uses the same hardened
base: LUKS, SELinux enforcing, FIPS mode, a locked root account and no SSH.
The firewall opens only Cockpit's port, 9090.

## Request and install a certificate

**Client console:**

```bash
sudo /usr/local/sbin/request-tls-cert
```

The script prints the request ID and the SHA-256 of the new public key. The
key and CSR are kept in `/var/lib/pki-in-a-box/tls/`, readable only by root.

**Subordinate console:** review the request and compare the public key
SHA-256 before approving (see
[approve certificate requests](../subordinate-ca/README.md#5-approve-certificate-requests)).

```bash
sudo /usr/local/sbin/approve-cert 0x1a2b...
```

**Client console:**

```bash
sudo /usr/local/sbin/install-tls-cert
```

The script checks that the certificate:

- chains to the pinned root through the subordinate;
- is valid for TLS server use and for this host's FQDN;
- matches the key from `request-tls-cert`.

It then writes `/etc/cockpit/ws-certs.d/50-pki-in-a-box.cert` (the certificate
followed by the subordinate) and the matching `.key`, and restarts Cockpit.
If the request is still pending, the script says so; run it again after
approval. If the request was rejected, remove `/var/lib/pki-in-a-box/tls` and
start over.

## Check from the host

The host reaches `pki-lab` through the bridge address. Trust only the root.
The transfer disk image from the subordinate ceremony is a plain tar archive
that still holds `root-ca.crt`:

```bash
tar -xf transfer-issuing-g1.img root-ca.crt
openssl x509 -in root-ca.crt -noout -fingerprint -sha256   # compare with your ceremony log
curl --cacert root-ca.crt --resolve web-01.pki.internal:9090:192.168.150.20 \
    https://web-01.pki.internal:9090/
```

## Not yet scripted

- Renewal. Request a new certificate before the 397 days run out.
- Automated enrollment with certmonger or ACME.

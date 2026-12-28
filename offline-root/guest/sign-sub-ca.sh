#!/usr/bin/env bash
# Sign a subordinate CA's CSR from the transfer disk. Run as root at the
# offline root's console after the host attaches the disk.
#
# Reads sub-ca.csr from the disk, shows it for review, issues a CA certificate
# with Dogtag's caCACert profile and replaces the disk's contents with the
# signed certificate and the root certificate. The root's private key and the
# caadmin credentials never touch the disk.
set -euo pipefail
umask 077
# shellcheck source=SCRIPTDIR/../../common/guest/ca-lib.sh
source /usr/local/lib/pki-in-a-box/ca-lib.sh

ROOT_CERT=$EXPORT_DIR/root-ca.crt

# Check the root is initialized and the transfer disk is attached.
[[ $EUID -eq 0 ]] || die "must run as root (sudo -i)"
[[ -r $ROOT_CERT && -r $ADMIN_P12 ]] || die "root CA not initialized; run init-root-ca first"
require_transfer_disk
make_workdir
fqdn=$(hostname -f)

# Read the request and show exactly what will be signed.
transfer_read "$work" sub-ca.csr
openssl req -in "$work/sub-ca.csr" -noout -verify || die "the CSR's signature is invalid"
subject=$(openssl req -in "$work/sub-ca.csr" -noout -subject)
[[ $subject != "$(openssl x509 -in "$ROOT_CERT" -noout -subject)" ]] ||
    die "the CSR has the root's own subject"
echo
openssl req -in "$work/sub-ca.csr" -noout -text -reqopt no_sigdump
echo "CSR SHA-256: $(sha256_of "$work/sub-ca.csr")"
read -rp "Does this checksum match the one init-sub-ca printed, and should the root sign it? [y/N] " ans
[[ $ans == [yY] ]] || die "nothing signed"

# Use the caadmin agent certificate from a throwaway client NSS database.
make_client_nssdb "$ROOT_CERT"
read_secret_file "caadmin password (from init-root-ca)" "$work/p12.pw"
import_admin_cert "$work/p12.pw"
# Dogtag serves only on this VM; wait until the CA answers on loopback.
start_local_ca "$ROOT_CERT"

echo "==> Issuing the subordinate CA certificate (profile caCACert)"
pki_client "https://$fqdn:8443" -n caadmin \
    ca-cert-issue --profile caCACert --csr-file "$work/sub-ca.csr" --output-file "$work/issued.crt"
openssl x509 -in "$work/issued.crt" -out "$work/sub-ca.crt"

# Check the result before handing it back.
openssl verify -CAfile "$ROOT_CERT" "$work/sub-ca.crt"
[[ $(openssl x509 -in "$work/sub-ca.crt" -noout -pubkey) == "$(openssl req -in "$work/sub-ca.csr" -noout -pubkey)" ]] ||
    die "issued certificate does not match the CSR's public key"
extensions=$(LC_ALL=C openssl x509 -in "$work/sub-ca.crt" -noout -ext basicConstraints,keyUsage)
[[ $extensions == *CA:TRUE* && $extensions == *'Certificate Sign'* && $extensions == *'CRL Sign'* ]] ||
    die "issued certificate is not a CA certificate with certificate and CRL signing"

cp "$ROOT_CERT" "$work/root-ca.crt"
transfer_write "$work" sub-ca.crt root-ca.crt

echo
echo "Subordinate CA certificate issued and written to the transfer disk with the root certificate."
openssl x509 -in "$work/sub-ca.crt" -noout -subject -issuer -serial -dates -fingerprint -sha256
echo "Root fingerprint: $(openssl x509 -in "$ROOT_CERT" -noout -fingerprint -sha256)"
echo "Record these in your key ceremony log, then move the transfer disk back to"
echo "the subordinate and run: sudo /usr/local/sbin/install-sub-ca"

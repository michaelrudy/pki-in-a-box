#!/usr/bin/env bash
# Generate the subordinate CA key and CSR. Run once, as root, at the VM console.
#
# This is step one of Dogtag's external CA install: pkispawn creates the
# instance and signing key, and writes a CSR instead of a self-signed
# certificate. The CSR goes to the transfer disk for the offline root's
# sign-sub-ca; install-sub-ca then completes step two with the signed result.
set -euo pipefail
umask 077
# shellcheck source=SCRIPTDIR/../../common/guest/ca-lib.sh
source /usr/local/lib/pki-in-a-box/ca-lib.sh

# Check the guest and confirm the subordinate identity before generating keys.
require_fresh_install
require_transfer_disk
require_fips
confirm_ca_settings "Generate the subordinate CA key and CSR with these settings?"

# Collect credentials and set up Dogtag's local directory server.
collect_secrets
fqdn=$(hostname -f)
create_directory_server "$fqdn"
write_pkispawn_cfg "$fqdn" \
    pki_external=True \
    pki_external_step_two=False \
    "pki_ca_signing_csr_path=$work/sub-ca.csr"

# Generate the signing key and CSR. Dogtag keeps the DS password for step two.
echo "==> Running pkispawn step one (generates the subordinate CA key and CSR)"
pkispawn -s CA -f "$work/ca.cfg"

# Check the CSR's self-signature, keep a copy for step two and write it to
# the transfer disk for the root to sign.
openssl req -in "$work/sub-ca.csr" -noout -verify
install -d -m 0755 "$EXPORT_DIR"
install -m 0644 "$work/sub-ca.csr" "$EXPORT_DIR/sub-ca.csr"
transfer_write "$EXPORT_DIR" sub-ca.csr

echo
echo "Subordinate CA key generated. CSR: $EXPORT_DIR/sub-ca.csr (also on the transfer disk)"
openssl req -in "$EXPORT_DIR/sub-ca.csr" -noout -subject
echo "CSR SHA-256: $(sha256_of "$EXPORT_DIR/sub-ca.csr")"
echo "Record this checksum, then move the transfer disk to the offline root and"
echo "run: sudo /usr/local/sbin/sign-sub-ca"

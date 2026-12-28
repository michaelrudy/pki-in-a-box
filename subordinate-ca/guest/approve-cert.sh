#!/usr/bin/env bash
# Review and approve (or reject) end-entity certificate requests. Run as root
# at the subordinate CA's console.
#
# Usage: approve-cert              list pending requests
#        approve-cert REQUEST_ID   show the CSR and approve or reject it
#
# Compare the public key SHA-256 shown here with the one the requester printed
# (request-tls-cert) before approving.
set -euo pipefail
umask 077
# shellcheck source=SCRIPTDIR/../../common/guest/ca-lib.sh
source /usr/local/lib/pki-in-a-box/ca-lib.sh

[[ $EUID -eq 0 ]] || die "must run as root (sudo -i)"
(( $# <= 1 )) || die "usage: approve-cert [REQUEST_ID]"
[[ $# -eq 0 || $1 =~ ^(0x[0-9a-fA-F]+|[0-9]+)$ ]] || die "invalid request ID: $1"
[[ -r $EXPORT_DIR/ca-chain.crt && -r $ADMIN_P12 ]] || die "the subordinate CA is not installed; run install-sub-ca"
make_workdir
make_client_nssdb "$EXPORT_DIR/root-ca.crt" "$EXPORT_DIR/sub-ca.crt"
read_secret_file "caadmin password (from install-sub-ca)" "$work/p12.pw"
import_admin_cert "$work/p12.pw"
start_local_ca "$EXPORT_DIR/ca-chain.crt"
url="https://$(hostname -f):8443"

if (( $# == 0 )); then
    # Filter here too: the server returns every request regardless of --status.
    pki_client "$url" -n caadmin ca-cert-request-find --status pending --size 1000 |
        awk -v RS= '/Request Status: pending/ { print; print ""; n++ } END { print (n + 0) " pending request(s)" }'
    echo "Review one with: approve-cert REQUEST_ID"
    exit
fi

# Show what would be signed: the profile and the CSR as submitted.
request_id=$1
pki_client "$url" -n caadmin ca-cert-request-review "$request_id" --output-file "$work/review" >/dev/null
python3 - "$work/review" "$work/request.csr" <<'PY' >"$work/profile" || die "could not read request $request_id"
import sys
import xml.etree.ElementTree as ET
review = ET.parse(sys.argv[1]).getroot()
csr = review.find(".//Attribute[@name='cert_request']/Value").text
body = "".join(line.strip() for line in csr.splitlines() if not line.startswith("-----"))
with open(sys.argv[2], "w") as out:
    out.write("-----BEGIN CERTIFICATE REQUEST-----\n" + body + "\n-----END CERTIFICATE REQUEST-----\n")
print(review.findtext("ProfileID"))
PY
openssl req -in "$work/request.csr" -noout -verify >/dev/null 2>&1 || die "the CSR's signature is invalid"
echo
echo "Request $request_id, profile $(<"$work/profile")"
openssl req -in "$work/request.csr" -noout -subject
LC_ALL=C openssl req -in "$work/request.csr" -noout -text -reqopt no_sigdump,no_pubkey,no_version,no_subject |
    sed -n '/Subject Alternative Name/{n;s/^ */SAN: /p;}'
openssl req -in "$work/request.csr" -noout -text | sed -n 's/^ *\(Public Key Algorithm\|ASN1 OID\|NIST CURVE\|Public-Key\): */\1: /p'
echo "Public key SHA-256: $(pubkey_sha256 req "$work/request.csr")"
read -rp "Does the public key SHA-256 match the requester's? [a]pprove, [r]eject, anything else to skip: " ans
case $ans in
    [aA]) pki_client "$url" -n caadmin ca-cert-request-approve "$request_id" --force ;;
    [rR]) pki_client "$url" -n caadmin ca-cert-request-reject "$request_id" --force ;;
    *) echo "Left request $request_id pending." ;;
esac

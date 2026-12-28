#!/usr/bin/env bash
# Request a TLS server certificate for this host from the subordinate CA.
# Run as root at the lab client's console.
#
# Downloads the CA chain and checks it against the pinned root fingerprint,
# generates a P-256 key that never leaves this VM, and submits a CSR over
# HTTPS. The request waits until an agent approves it on the subordinate
# (approve-cert); then run install-tls-cert.
set -euo pipefail
umask 077
# shellcheck source=SCRIPTDIR/../../common/guest/ca-lib.sh
source /usr/local/lib/pki-in-a-box/ca-lib.sh

ENROLL_CONF=/usr/local/share/pki-in-a-box/enroll.conf
TLS_DIR=/var/lib/pki-in-a-box/tls

conf() { sed -n "s/^$1=//p" "$ENROLL_CONF"; }

[[ $EUID -eq 0 ]] || die "must run as root (sudo -i)"
[[ -r $ENROLL_CONF ]] || die "missing $ENROLL_CONF"
[[ ! -e $TLS_DIR/request.id ]] ||
    die "a request is already open; run install-tls-cert, or remove $TLS_DIR to start over"
ca_host=$(conf CA_HOST)
profile=$(conf PROFILE)
pin=$(conf ROOT_SHA256)
address=$(conf CLIENT_ADDRESS)
fqdn=$(hostname -f)
make_workdir

# Fetch the CA chain over plain HTTP, then trust it only if its root matches
# the pinned fingerprint and the subordinate chains to that root.
echo "==> Fetching the CA chain from $ca_host"
curl -fsS "http://$ca_host:8080/ca/ee/ca/getCertChain" -o "$work/chain.json" ||
    die "could not reach the CA at http://$ca_host:8080"
sed -n 's/.*"ChainBase64" *: *"\([A-Za-z0-9+\/=]*\)".*/\1/p' "$work/chain.json" |
    base64 -d >"$work/chain.p7b" 2>/dev/null || die "unexpected response from the CA"
openssl pkcs7 -inform DER -in "$work/chain.p7b" -print_certs -out "$work/chain.pem" ||
    die "unexpected certificate chain from the CA"
awk -v dir="$work" '/-----BEGIN CERTIFICATE-----/ { file = dir "/cert-" ++n ".pem" }
    file { print > file } /-----END CERTIFICATE-----/ { close(file); file = "" }' "$work/chain.pem"
root='' sub=''
for cert in "$work"/cert-*.pem; do
    if [[ $(openssl x509 -in "$cert" -noout -subject) == "$(openssl x509 -in "$cert" -noout -issuer | sed 's/^issuer=/subject=/')" ]]; then
        root=$cert
    else
        sub=$cert
    fi
done
[[ -n $root && -n $sub ]] || die "the CA did not return a root and subordinate certificate"
[[ $(cert_sha256 "$root") == "$pin" ]] ||
    die "the root certificate does not match enroll.root_sha256; do not trust this CA"
openssl verify -CAfile "$root" "$sub" >/dev/null || die "the subordinate is not signed by the pinned root"
echo "    root matches the pinned fingerprint: $(openssl x509 -in "$root" -noout -subject)"

# Key and CSR: the SAN carries this host's name and lab address.
install -d -m 0700 "$TLS_DIR"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TLS_DIR/server.key"
openssl req -new -key "$TLS_DIR/server.key" -subj "/CN=$fqdn" \
    -addext "subjectAltName=DNS:$fqdn,IP:$address" -out "$TLS_DIR/server.csr"
cp "$root" "$TLS_DIR/root-ca.crt"
cp "$sub" "$TLS_DIR/sub-ca.crt"

echo "==> Submitting the request (profile $profile)"
make_client_nssdb "$TLS_DIR/root-ca.crt" "$TLS_DIR/sub-ca.crt"
pki_client "https://$ca_host:8443" ca-cert-request-submit --profile "$profile" \
    --csr-file "$TLS_DIR/server.csr" >"$work/submit.out" || { rm -rf "$TLS_DIR"; die "the CA rejected the request"; }
request_id=$(sed -n 's/^ *Request ID: *//p' "$work/submit.out")
status=$(sed -n 's/^ *Request Status: *//p' "$work/submit.out")
[[ -n $request_id && $status == pending ]] ||
    { cat "$work/submit.out" >&2; rm -rf "$TLS_DIR"; die "unexpected response to the request"; }
printf '%s\n' "$request_id" >"$TLS_DIR/request.id"

echo
echo "Request $request_id submitted for $fqdn and waiting for approval."
echo "Public key SHA-256: $(pubkey_sha256 req "$TLS_DIR/server.csr")"
echo "On the subordinate CA console, run: sudo /usr/local/sbin/approve-cert $request_id"
echo "and check that it shows the same public key SHA-256. Then run here:"
echo "  sudo /usr/local/sbin/install-tls-cert"

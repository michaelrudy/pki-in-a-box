#!/usr/bin/env bash
# Install the approved TLS server certificate for Cockpit. Run as root at the
# lab client's console after an agent approves the request on the subordinate.
#
# Downloads the issued certificate, checks it against this host's key, name
# and the pinned CA chain, and installs it in /etc/cockpit/ws-certs.d.
set -euo pipefail
umask 077
# shellcheck source=SCRIPTDIR/../../common/guest/ca-lib.sh
source /usr/local/lib/pki-in-a-box/ca-lib.sh

ENROLL_CONF=/usr/local/share/pki-in-a-box/enroll.conf
TLS_DIR=/var/lib/pki-in-a-box/tls
COCKPIT_CERT=/etc/cockpit/ws-certs.d/50-pki-in-a-box.cert
COCKPIT_KEY=/etc/cockpit/ws-certs.d/50-pki-in-a-box.key

[[ $EUID -eq 0 ]] || die "must run as root (sudo -i)"
[[ -r $TLS_DIR/request.id ]] || die "no open request; run request-tls-cert first"
ca_host=$(sed -n 's/^CA_HOST=//p' "$ENROLL_CONF")
request_id=$(<"$TLS_DIR/request.id")
fqdn=$(hostname -f)
make_workdir
make_client_nssdb "$TLS_DIR/root-ca.crt" "$TLS_DIR/sub-ca.crt"

# Look up the request; it needs an agent's approval first.
pki_client "https://$ca_host:8443" ca-cert-request-show "$request_id" >"$work/request.out"
status=$(sed -n 's/^ *Request Status: *//p' "$work/request.out")
case $status in
    complete) ;;
    pending) die "request $request_id is still pending; approve it on the subordinate with approve-cert" ;;
    *) die "request $request_id is $status; remove $TLS_DIR and run request-tls-cert again" ;;
esac
serial=$(sed -n 's/^ *Certificate ID: *//p' "$work/request.out")
[[ -n $serial ]] || die "request $request_id has no certificate"
pki_client "https://$ca_host:8443" ca-cert-export "$serial" --output-file "$work/issued.crt" >/dev/null
openssl x509 -in "$work/issued.crt" -out "$work/server.crt"

# Check the certificate before Cockpit presents it.
openssl verify -CAfile "$TLS_DIR/root-ca.crt" -untrusted "$TLS_DIR/sub-ca.crt" \
    -purpose sslserver -verify_hostname "$fqdn" "$work/server.crt" >/dev/null ||
    die "the certificate does not chain to the pinned root or is not valid for $fqdn"
[[ $(pubkey_sha256 x509 "$work/server.crt") == "$(pubkey_sha256 req "$TLS_DIR/server.csr")" ]] ||
    die "the certificate does not match this host's key"

# Cockpit uses the last certificate in ws-certs.d by name; the file includes
# the subordinate so clients only need the root.
install -m 0644 "$work/server.crt" "$TLS_DIR/server.crt"
cat "$TLS_DIR/server.crt" "$TLS_DIR/sub-ca.crt" >"$work/cockpit.crt"
install -m 0644 "$work/cockpit.crt" "$COCKPIT_CERT"
install -m 0600 "$TLS_DIR/server.key" "$COCKPIT_KEY"
restorecon "$COCKPIT_CERT" "$COCKPIT_KEY"
systemctl enable --now cockpit.socket >/dev/null 2>&1
systemctl try-restart cockpit.service
/usr/libexec/cockpit-certificate-ensure --check >/dev/null 2>&1 ||
    die "Cockpit rejected the certificate in $COCKPIT_CERT"
rm -f "$TLS_DIR/request.id"

echo
echo "Installed for Cockpit on https://$fqdn:9090"
openssl x509 -in "$TLS_DIR/server.crt" -noout -subject -issuer -serial -dates -ext subjectAltName

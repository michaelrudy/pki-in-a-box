#!/usr/bin/env bash
# Initialize the Dogtag offline root CA. Run once, as root, at the VM console.
#
# Creates a loopback-only 389 Directory Server instance, then runs pkispawn to
# generate the root CA signing key and self-signed certificate. Passwords are
# read from the console and written only to a RAM-backed temp directory.
set -euo pipefail
umask 077
# shellcheck source=SCRIPTDIR/../../common/guest/ca-lib.sh
source /usr/local/lib/pki-in-a-box/ca-lib.sh

# Check the guest and confirm the root identity before generating keys.
require_fresh_install
nics=$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -printf '%f ')
[[ -z $nics ]] || die "network interface(s) present: $nics- refusing to generate the root key"
require_fips
confirm_ca_settings "Generate the root CA with these settings?"

# Collect credentials and set up Dogtag's local directory server.
collect_secrets
fqdn=$(hostname -f)
create_directory_server "$fqdn"
write_pkispawn_cfg "$fqdn"

# Initialize Dogtag, replacing its default signing profile if configured.
echo "==> Running pkispawn (generates the root CA key and certificate)"
if [[ -f $SIGNING_PROFILE ]]; then
    pkispawn -s CA -f "$work/ca.cfg" --skip-configuration
    # Dogtag copies the packaged profile during instance layout.
    instance_profile=/var/lib/pki/$PKI_INSTANCE/conf/ca/caCert.profile
    [[ -f $instance_profile ]] || die "Dogtag did not create $instance_profile"
    cat "$SIGNING_PROFILE" > "$instance_profile"
    pkispawn -s CA -f "$work/ca.cfg" --skip-installation
else
    pkispawn -s CA -f "$work/ca.cfg"
fi

# Check the public certificate before publishing it for export.
pki-server cert-export ca_signing -i "$PKI_INSTANCE" --cert-file "$work/root-ca.crt"
openssl verify -check_ss_sig -CAfile "$work/root-ca.crt" "$work/root-ca.crt"
extensions=$(LC_ALL=C openssl x509 -in "$work/root-ca.crt" -noout -ext basicConstraints,keyUsage)
[[ $extensions == *CA:TRUE* && $extensions == *'Certificate Sign'* && $extensions == *'CRL Sign'* ]] ||
    die "root certificate must be a CA with certificate and CRL signing key usages"
install -d -m 0755 "$EXPORT_DIR"
install -m 0644 "$work/root-ca.crt" "$EXPORT_DIR/root-ca.crt"

echo
echo "Root CA initialized. Public certificate: $EXPORT_DIR/root-ca.crt"
openssl x509 -in "$EXPORT_DIR/root-ca.crt" -noout -subject -dates -fingerprint -sha256
echo "Record the SHA-256 fingerprint in your key ceremony log."

#!/usr/bin/env bash
# Initialize the Dogtag offline root CA. Run once, as root, at the VM console.
#
# Creates a loopback-only 389 Directory Server instance, then runs pkispawn to
# generate the root CA signing key and self-signed certificate. Passwords are
# read from the console and written only to a RAM-backed temp directory.
set -euo pipefail
umask 077

CFG_TEMPLATE=/usr/local/share/offline-root/root-ca.cfg
SIGNING_PROFILE=/usr/local/share/offline-root/caCert.profile
DS_INSTANCE=pki
PKI_INSTANCE=pki-tomcat
EXPORT_DIR=/var/lib/offline-root/export

die() { echo "init-root-ca: $*" >&2; exit 1; }

prompt_secret() {
    local label=$1 min=$2 a b
    while true; do
        read -rsp "$label: " a; echo >&2
        read -rsp "Confirm $label: " b; echo >&2
        if [[ "$a" != "$b" ]]; then
            echo "Entries do not match." >&2
        elif (( ${#a} < min )); then
            echo "Must be at least $min characters." >&2
        elif [[ $a =~ ^[[:space:]]|[[:space:]]$ ]]; then
            echo "Must not start or end with whitespace." >&2
        else
            printf '%s' "$a"
            return
        fi
    done
}

# pkispawn reads its config with Python configparser, which treats % specially.
cfg_escape() { printf '%s' "${1//%/%%}"; }

# Check the guest and confirm the root identity before generating keys.
[[ $EUID -eq 0 ]] || die "must run as root (sudo -i)"
[[ -r $CFG_TEMPLATE ]] || die "missing $CFG_TEMPLATE"
[[ ! -e /var/lib/pki/$PKI_INSTANCE ]] || die "Dogtag instance $PKI_INSTANCE already exists"
[[ ! -e /etc/dirsrv/slapd-$DS_INSTANCE ]] || die "389 DS instance $DS_INSTANCE already exists"

nics=$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -printf '%f ')
[[ -z $nics ]] || die "network interface(s) present: $nics- refusing to generate the root key"

if [[ $(cat /proc/sys/crypto/fips_enabled 2>/dev/null) != 1 ]]; then
    read -rp "WARNING: FIPS mode is not enabled. Continue anyway? [y/N] " ans
    [[ $ans == [yY] ]] || exit 1
fi

fqdn=$(hostname -f)
sed -n \
    -e '/^pki_ca_signing_subject_dn=/{s//Root CA subject DN: /;s/%%/%/g;p;}' \
    -e '/^pki_security_domain_name=/{s//Security domain name: /;s/%%/%/g;p;}' \
    -e 's/^pki_ca_signing_signing_algorithm=/Signing algorithm: /p' \
    -e 's/^pki_ca_signing_key_size=/Signing curve: /p' "$CFG_TEMPLATE"
if [[ -f $SIGNING_PROFILE ]]; then
    echo "Using custom Dogtag CA signing profile: $SIGNING_PROFILE"
fi
read -rp "Generate the root CA with these settings? [y/N] " ans
[[ $ans == [yY] ]] || die "no CA created"

# Collect credentials and prepare the temporary deployment files.
echo "The NSS database password protects the CA private keys."
token_pw=$(prompt_secret "NSS database password" 12)
echo "The caadmin password is for the CA admin account and its PKCS#12 file."
admin_pw=$(prompt_secret "caadmin password" 12)
# Only Dogtag uses the DS password; it stores it in its own password.conf.
ds_pw=$(openssl rand -hex 24)

work=$(mktemp -d /dev/shm/offline-root.XXXXXX)
trap 'rm -rf "$work"' EXIT

cat >"$work/ds.inf" <<EOF
[general]
full_machine_name = $fqdn
strict_host_checking = False
start = True

[slapd]
instance_name = $DS_INSTANCE
root_password = $ds_pw
port = 389
self_sign_cert = False
EOF

# Set up Dogtag's local directory server and restrict it to loopback.
echo "==> Creating 389 Directory Server instance '$DS_INSTANCE'"
dscreate from-file "$work/ds.inf"
dsconf "$DS_INSTANCE" config replace nsslapd-listenhost=127.0.0.1
dsctl "$DS_INSTANCE" restart

# Initialize Dogtag, replacing its default signing profile if configured.
{
    cat "$CFG_TEMPLATE"
    printf '\n'
    printf 'pki_hostname=%s\n' "$fqdn"
    printf 'pki_server_database_password=%s\n' "$(cfg_escape "$token_pw")"
    printf 'pki_admin_password=%s\n' "$(cfg_escape "$admin_pw")"
    printf 'pki_client_pkcs12_password=%s\n' "$(cfg_escape "$admin_pw")"
    printf 'pki_ds_password=%s\n' "$ds_pw"
} >"$work/ca.cfg"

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

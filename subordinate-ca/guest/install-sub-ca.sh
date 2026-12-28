#!/usr/bin/env bash
# Install the root-signed subordinate CA certificate. Run as root at the
# subordinate's console after the host attaches the transfer disk.
#
# This is step two of Dogtag's external CA install. It reads sub-ca.crt and
# root-ca.crt from the disk, checks them against the CSR from init-sub-ca and
# the operator's record of the root fingerprint, then completes pkispawn and
# adds the end-entity certificate profiles that clients enroll with.
set -euo pipefail
umask 077
# shellcheck source=SCRIPTDIR/../../common/guest/ca-lib.sh
source /usr/local/lib/pki-in-a-box/ca-lib.sh

password_conf=/var/lib/pki/$PKI_INSTANCE/conf/password.conf

# Check step one ran and the transfer disk is attached.
[[ $EUID -eq 0 ]] || die "must run as root (sudo -i)"
[[ -r $EXPORT_DIR/sub-ca.csr && -r $password_conf ]] || die "run init-sub-ca first"
[[ ! -e $EXPORT_DIR/sub-ca.crt ]] || die "the subordinate CA is already installed"
require_transfer_disk
make_workdir

# Check the certificates before trusting them.
transfer_read "$work" sub-ca.crt root-ca.crt
openssl verify -check_ss_sig -CAfile "$work/root-ca.crt" "$work/root-ca.crt" >/dev/null ||
    die "root-ca.crt is not a valid self-signed certificate"
openssl verify -CAfile "$work/root-ca.crt" "$work/sub-ca.crt" >/dev/null ||
    die "sub-ca.crt is not signed by root-ca.crt"
[[ $(openssl x509 -in "$work/sub-ca.crt" -noout -pubkey) == "$(openssl req -in "$EXPORT_DIR/sub-ca.csr" -noout -pubkey)" ]] ||
    die "sub-ca.crt does not match this CA's key"
extensions=$(LC_ALL=C openssl x509 -in "$work/sub-ca.crt" -noout -ext basicConstraints,keyUsage)
[[ $extensions == *CA:TRUE* && $extensions == *'Certificate Sign'* ]] ||
    die "sub-ca.crt is not a CA certificate"

echo
openssl x509 -in "$work/sub-ca.crt" -noout -subject -issuer -dates
echo "Root $(openssl x509 -in "$work/root-ca.crt" -noout -subject)"
echo "Root $(openssl x509 -in "$work/root-ca.crt" -noout -fingerprint -sha256)"
read -rp "Does the root fingerprint match your key ceremony log? Install? [y/N] " ans
[[ $ans == [yY] ]] || die "nothing installed"

# Step one stored the NSS and DS passwords; pkispawn reuses them. The admin
# account is created now.
token_pw=$(sed -n 's/^internal=//p' "$password_conf")
ds_pw=$(sed -n 's/^internaldb=//p' "$password_conf")
[[ -n $token_pw && -n $ds_pw ]] || die "missing passwords in $password_conf"
echo "The caadmin password is for the CA admin account and its PKCS#12 file."
admin_pw=$(prompt_secret "caadmin password" 12)
systemctl start "dirsrv@$DS_INSTANCE"
write_pkispawn_cfg "$(hostname -f)" \
    pki_external=True \
    pki_external_step_two=True \
    "pki_ca_signing_csr_path=$EXPORT_DIR/sub-ca.csr" \
    "pki_ca_signing_cert_path=$work/sub-ca.crt" \
    "pki_cert_chain_path=$work/root-ca.crt"

echo "==> Running pkispawn step two (installs the signed certificate)"
pkispawn -s CA -f "$work/ca.cfg"

# Confirm Dogtag is using the signed certificate, then publish the chain.
pki-server cert-export ca_signing -i "$PKI_INSTANCE" --cert-file "$work/installed.crt"
[[ $(openssl x509 -in "$work/installed.crt" -noout -fingerprint -sha256) == \
   "$(openssl x509 -in "$work/sub-ca.crt" -noout -fingerprint -sha256)" ]] ||
    die "Dogtag's CA signing certificate is not the one from the transfer disk"
install -m 0644 "$work/sub-ca.crt" "$EXPORT_DIR/sub-ca.crt"
install -m 0644 "$work/root-ca.crt" "$EXPORT_DIR/root-ca.crt"
cat "$EXPORT_DIR/sub-ca.crt" "$EXPORT_DIR/root-ca.crt" >"$EXPORT_DIR/ca-chain.crt"
chmod 0644 "$EXPORT_DIR/ca-chain.crt"

# Add and enable the end-entity profiles embedded from ca.profiles.
make_client_nssdb "$EXPORT_DIR/root-ca.crt" "$EXPORT_DIR/sub-ca.crt"
printf '%s' "$admin_pw" >"$work/p12.pw"
unset admin_pw
import_admin_cert "$work/p12.pw"
start_local_ca "$EXPORT_DIR/ca-chain.crt"
enabled=()
for profile in "$PROFILE_DIR"/*.cfg; do
    [[ -e $profile ]] || continue
    id=$(basename "$profile" .cfg)
    echo "==> Adding certificate profile $id"
    pki_client "https://$(hostname -f):8443" -n caadmin ca-profile-add --raw "$profile" >/dev/null
    pki_client "https://$(hostname -f):8443" -n caadmin ca-profile-enable "$id" >/dev/null
    enabled+=("$id")
done

echo
echo "Subordinate CA installed. Chain: $EXPORT_DIR/ca-chain.crt"
echo "Enabled profiles: ${enabled[*]:-none}"
echo "Detach the transfer disk on the host when you are done."

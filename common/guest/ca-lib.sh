# Shared functions for the in-guest scripts. Sourced, not executed.
#
# The initializers check the guest, confirm the identity rendered from the
# TOML config, collect secrets, create a loopback-only 389 DS instance and
# write a pkispawn file under RAM-backed /dev/shm. Each then runs pkispawn
# for its role. The signing scripts exchange CSRs and certificates through
# the transfer disk, and the lab client and approval scripts use the pki CLI
# from a throwaway NSS database.

# shellcheck disable=SC2034  # Used by the scripts that source this file.
{
    CA_CFG=/usr/local/share/pki-in-a-box/ca.cfg
    SIGNING_PROFILE=/usr/local/share/pki-in-a-box/caCert.profile
    PROFILE_DIR=/usr/local/share/pki-in-a-box/profiles
    DS_INSTANCE=pki
    PKI_INSTANCE=pki-tomcat
    EXPORT_DIR=/var/lib/pki-in-a-box/export
    ADMIN_P12=/root/.dogtag/pki-tomcat/ca_admin_cert.p12
    # common/transfer-disk.sh attaches the disk with this virtio serial.
    TRANSFER_DISK=/dev/disk/by-id/virtio-pki-transfer
    TRANSFER_MAX_BYTES=$((16 * 1024 * 1024))
}

die() { echo "${0##*/}: $*" >&2; exit 1; }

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

# Guest checks: run once, as root, with FIPS mode on.
require_fresh_install() {
    [[ $EUID -eq 0 ]] || die "must run as root (sudo -i)"
    [[ -r $CA_CFG ]] || die "missing $CA_CFG"
    [[ ! -e /var/lib/pki/$PKI_INSTANCE ]] || die "Dogtag instance $PKI_INSTANCE already exists"
    [[ ! -e /etc/dirsrv/slapd-$DS_INSTANCE ]] || die "389 DS instance $DS_INSTANCE already exists"
}

require_fips() {
    local ans
    if [[ $(cat /proc/sys/crypto/fips_enabled 2>/dev/null) != 1 ]]; then
        read -rp "WARNING: FIPS mode is not enabled. Continue anyway? [y/N] " ans
        [[ $ans == [yY] ]] || exit 1
    fi
}

# Show the configured identity and ask before generating keys.
# Usage: confirm_ca_settings QUESTION
confirm_ca_settings() {
    local ans
    sed -n \
        -e '/^pki_ca_signing_subject_dn=/{s//CA subject DN: /;s/%%/%/g;p;}' \
        -e '/^pki_security_domain_name=/{s//Security domain name: /;s/%%/%/g;p;}' \
        -e 's/^pki_ca_signing_signing_algorithm=/Signing algorithm: /p' \
        -e 's/^pki_ca_signing_key_size=/Signing curve: /p' "$CA_CFG"
    if [[ -f $SIGNING_PROFILE ]]; then
        echo "Using custom Dogtag CA signing profile: $SIGNING_PROFILE"
    fi
    read -rp "$1 [y/N] " ans
    [[ $ans == [yY] ]] || die "no CA created"
}

# Scratch space: sets a RAM-backed $work directory that is removed when the
# calling script exits.
make_workdir() {
    work=$(mktemp -d /dev/shm/pki-in-a-box.XXXXXX)
    trap 'rm -rf "$work"' EXIT
}

# Secrets: sets token_pw, admin_pw and ds_pw, and the $work directory.
collect_secrets() {
    echo "The NSS database password protects the CA private keys."
    token_pw=$(prompt_secret "NSS database password" 12)
    echo "The caadmin password is for the CA admin account and its PKCS#12 file."
    admin_pw=$(prompt_secret "caadmin password" 12)
    # Only Dogtag uses the DS password; it stores it in its own password.conf.
    ds_pw=$(openssl rand -hex 24)
    make_workdir
}

# Transfer disk: a small raw disk that the host attaches to one VM at a time.
# It holds a plain tar archive and no filesystem, so it is never mounted.
require_transfer_disk() {
    [[ -b $TRANSFER_DISK ]] ||
        die "transfer disk not attached; on the host run: common/transfer-disk.sh attach VM IMAGE"
}

transfer_disk_size() {
    local size
    size=$(blockdev --getsize64 "$TRANSFER_DISK")
    (( size <= TRANSFER_MAX_BYTES )) || die "transfer disk is larger than 16 MiB; is it the right disk?"
    printf '%s' "$size"
}

# Replace the disk's contents with an archive of FILEs from DIR.
# Usage: transfer_write DIR FILE...
transfer_write() {
    local dir=$1 size archive_size; shift
    size=$(transfer_disk_size)
    tar -C "$dir" --format=ustar --owner=0 --group=0 --mode=0644 -cf "$work/transfer.tar" -- "$@"
    archive_size=$(stat -c %s "$work/transfer.tar")
    (( archive_size <= size )) || die "files do not fit on the transfer disk"
    # Zero-fill the rest so nothing from an earlier transfer remains.
    { cat "$work/transfer.tar"; head -c "$((size - archive_size))" /dev/zero; } |
        dd of="$TRANSFER_DISK" bs=64K iflag=fullblock conv=fsync status=none
    rm -f "$work/transfer.tar"
}

# Extract exactly the named regular FILEs from the disk into DIR.
# Usage: transfer_read DIR FILE...
transfer_read() {
    local dir=$1 size listing file; shift
    size=$(transfer_disk_size)
    head -c "$size" "$TRANSFER_DISK" >"$work/transfer.tar"
    listing=$(tar -tf "$work/transfer.tar" 2>/dev/null | sort) ||
        die "the transfer disk does not hold a tar archive"
    [[ $listing == "$(printf '%s\n' "$@" | sort)" ]] ||
        die "expected only '$*' on the transfer disk, found: ${listing//$'\n'/ }"
    tar -C "$dir" --no-same-owner --no-same-permissions -xf "$work/transfer.tar" -- "$@"
    for file; do
        [[ -f $dir/$file && ! -L $dir/$file ]] || die "$file on the transfer disk is not a regular file"
    done
    rm -f "$work/transfer.tar"
}

# Print a PEM file's SHA-256 so operators can compare it on both consoles.
sha256_of() { sha256sum <"$1" | cut -d' ' -f1; }

# SHA-256 of a CSR's or certificate's public key (DER). It identifies a key
# across re-encodings, so the CA and the requester can compare it.
# Usage: pubkey_sha256 req|x509 FILE
pubkey_sha256() {
    openssl "$1" -in "$2" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1
}

# Normalized SHA-256 fingerprint of a certificate: lowercase hex, no colons.
cert_sha256() {
    local fp
    fp=$(openssl x509 -in "$1" -noout -fingerprint -sha256)
    fp=${fp#*=}
    fp=${fp//:/}
    printf '%s' "${fp,,}"
}

# Client NSS database for the pki CLI, in $work/nssdb, trusting the first
# CA certificate and holding any further chain certificates.
# Usage: make_client_nssdb ROOT_CERT [CA_CERT...]
make_client_nssdb() {
    local cert n=0
    # FIPS mode needs a strong password; the database is discarded on exit.
    printf 'Pk1-%s' "$(openssl rand -hex 16)" >"$work/client.pw"
    mkdir "$work/nssdb"
    certutil -N -d "$work/nssdb" -f "$work/client.pw"
    certutil -A -d "$work/nssdb" -f "$work/client.pw" -n "ca-0" -t CT,C,C -a -i "$1"
    shift
    for cert; do
        certutil -A -d "$work/nssdb" -f "$work/client.pw" -n "ca-$((++n))" -t ,, -a -i "$cert"
    done
}

# Write a secret typed at the console to a file. Usage: read_secret_file PROMPT FILE
read_secret_file() {
    local pw
    read -rsp "$1: " pw; echo
    printf '%s' "$pw" >"$2"
}

# Add the caadmin agent certificate to $work/nssdb.
# Usage: import_admin_cert P12_PASSWORD_FILE
import_admin_cert() {
    pk12util -i "$ADMIN_P12" -d "$work/nssdb" -k "$work/client.pw" -w "$1" >/dev/null ||
        die "could not open $ADMIN_P12; check the caadmin password"
}

# Run the pki CLI against URL with the $work/nssdb database. The chain and
# hostname are still verified, but not revocation: certificates the offline
# root issued point at an OCSP responder that is never reachable.
# Usage: pki_client URL [-n caadmin] COMMAND...
pki_client() {
    local url=$1; shift
    pki -d "$work/nssdb" -C "$work/client.pw" -U "$url" --skip-revocation-check "$@"
}

# Start this VM's Dogtag instance and wait until the CA answers.
# Usage: start_local_ca CA_CERT
start_local_ca() {
    systemctl start "pki-tomcatd@$PKI_INSTANCE"
    for _ in {1..90}; do
        curl -fsS --cacert "$1" "https://$(hostname -f):8443/ca/admin/ca/getStatus" 2>/dev/null |
            grep -q running && return
        sleep 2
    done
    die "the CA did not start; check: journalctl -u pki-tomcatd@$PKI_INSTANCE"
}

# Directory server: Dogtag's local 389 DS instance, restricted to loopback.
# Usage: create_directory_server FQDN
create_directory_server() {
    cat >"$work/ds.inf" <<EOF
[general]
full_machine_name = $1
strict_host_checking = False
start = True

[slapd]
instance_name = $DS_INSTANCE
root_password = $ds_pw
port = 389
self_sign_cert = False
EOF
    echo "==> Creating 389 Directory Server instance '$DS_INSTANCE'"
    dscreate from-file "$work/ds.inf"
    dsconf "$DS_INSTANCE" config replace nsslapd-listenhost=127.0.0.1
    dsctl "$DS_INSTANCE" restart
}

# pkispawn file: the rendered config plus the hostname, secrets and any
# role-specific pki_* lines. Usage: write_pkispawn_cfg FQDN [LINE...]
write_pkispawn_cfg() {
    local fqdn=$1; shift
    {
        cat "$CA_CFG"
        printf '\n'
        printf 'pki_hostname=%s\n' "$fqdn"
        printf 'pki_server_database_password=%s\n' "$(cfg_escape "$token_pw")"
        printf 'pki_admin_password=%s\n' "$(cfg_escape "$admin_pw")"
        printf 'pki_client_pkcs12_password=%s\n' "$(cfg_escape "$admin_pw")"
        printf 'pki_ds_password=%s\n' "$ds_pw"
        printf '%s\n' "$@"
    } >"$work/ca.cfg"
}

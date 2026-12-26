#!/usr/bin/env bash
# Provision the offline root CA VM on local KVM/libvirt from the RHEL DVD ISO.
#
# The VM is created with no network interface, no guest agent channel, no
# graphics and no USB controller. You drive it through `virsh console`.
#
# Usage: deploy.sh [config.toml]
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export LIBVIRT_DEFAULT_URI=${LIBVIRT_DEFAULT_URI:-qemu:///system}

die() { echo "deploy: $*" >&2; exit 1; }

# Validate and render before asking for credentials or creating a VM.
(( $# <= 1 )) || die "usage: $0 [config.toml]"
command -v python3 >/dev/null || die "Python 3.11 or newer is required"
umask 077
work=$(mktemp -d)
trap 'rm -f -- "$work/root-ca.ks.in" "$work/root-ca.ks"; rmdir -- "$work"' EXIT
settings=$(python3 "$SCRIPT_DIR/render.py" "$work/root-ca.ks.in" "$@") || exit 1
mapfile -t fields <<<"$settings"
(( ${#fields[@]} == 8 )) || die "invalid response from config renderer"
ISO=${fields[0]}
ISO_SHA256=${fields[1]}
VM_NAME=${fields[2]}
ADMIN_USER=${fields[3]}
MEMORY_MB=${fields[4]}
VCPUS=${fields[5]}
DISK_GB=${fields[6]}
OSINFO=${fields[7]}

# Check the host tools and installation media.
for cmd in virt-install virsh openssl sha256sum; do
    command -v "$cmd" >/dev/null || die "missing required command: $cmd"
done
[[ -r $ISO ]] || die "ISO not readable: $ISO"
! virsh dominfo "$VM_NAME" >/dev/null 2>&1 || die "VM '$VM_NAME' already exists"

ISO=$(realpath -- "$ISO")
echo "==> Checksumming $ISO"
actual_sha=$(sha256sum < "$ISO")
actual_sha=${actual_sha%% *}
echo "    SHA-256: $actual_sha"
if [[ -n $ISO_SHA256 ]]; then
    [[ ${ISO_SHA256,,} == "$actual_sha" ]] || die "ISO checksum mismatch (expected $ISO_SHA256)"
    echo "    matches ISO_SHA256"
else
    echo "    ISO_SHA256 not set: compare this value with the Red Hat download page."
fi

# Prepare the operator login. Kickstart gets the hash, not the password.
echo "==> Console password for '$ADMIN_USER' (leave empty to generate one)"
read -rsp "Password: " pw; echo
if [[ -z $pw ]]; then
    pw=$(openssl rand -base64 18)
    echo "Generated password (shown once, store it securely): $pw"
else
    read -rsp "Confirm: " pw2; echo
    [[ $pw == "$pw2" ]] || die "passwords do not match"
    (( ${#pw} >= 12 )) || die "password must be at least 12 characters"
fi
pw_hash=$(printf '%s' "$pw" | openssl passwd -6 -stdin)
unset pw pw2

# Fill only the account directive before the first Kickstart section.
printf '0,/^%%/{ /^user /s|@ADMIN_HASH@$|%s|; }\n' "$pw_hash" |
    sed -f /dev/stdin "$work/root-ca.ks.in" >"$work/root-ca.ks"
unset pw_hash

# Install from the DVD using only the serial console.
cat <<EOF
==> Installing '$VM_NAME'. The installer runs on this console.
    When prompted, enter the disk encryption (LUKS) passphrase. You will need
    it at every boot. The VM powers off when the install finishes.
EOF

virt-install \
    --name "$VM_NAME" \
    --osinfo "$OSINFO" \
    --memory "$MEMORY_MB" \
    --vcpus "$VCPUS" \
    --disk "size=$DISK_GB,format=qcow2" \
    --location "$ISO" \
    --initrd-inject "$work/root-ca.ks" \
    --extra-args "inst.ks=file:/root-ca.ks inst.text console=ttyS0,115200n8 fips=1" \
    --network none \
    --graphics none \
    --console pty,target_type=serial \
    --channel none \
    --controller usb,model=none \
    --autoconsole text \
    --noreboot

# Check the saved VM definition before handing it over for the key ceremony.
echo "==> Verifying isolation of '$VM_NAME'"
virsh autostart --disable "$VM_NAME" >/dev/null
xml=$(virsh dumpxml --inactive "$VM_NAME")
for tag in interface channel filesystem graphics redirdev hostdev smartcard; do
    if grep -q "<${tag}[ >]" <<<"$xml"; then
        die "ISOLATION CHECK FAILED: <${tag}> present in '$VM_NAME' - do not use this VM"
    fi
done
echo "    OK: no NIC, agent channel, shared folder, graphics or passthrough devices"

cat <<EOF

Done. Next steps:
  virsh start $VM_NAME && virsh console $VM_NAME   # Ctrl+] to detach
  Unlock the disk, log in as '$ADMIN_USER', then run: sudo /usr/local/sbin/init-root-ca
EOF

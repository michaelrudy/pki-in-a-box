#!/usr/bin/env bash
# Provision a PKI-in-a-box VM on local KVM/libvirt from the RHEL DVD ISO.
#
# Each role's deploy.sh calls this with its role name. Every VM is created with
# no guest agent channel, graphics, USB controller or shared folders, and you
# drive it through `virsh console`. The offline root has no NIC at all; the
# subordinate CA and lab client get one NIC on an isolated libvirt network.
#
# Usage: common/deploy.sh ROLE [config.toml]
set -euo pipefail

COMMON_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export LIBVIRT_DEFAULT_URI=${LIBVIRT_DEFAULT_URI:-qemu:///system}

die() { echo "deploy: $*" >&2; exit 1; }

# Validate and render before asking for credentials or creating a VM.
(( $# == 1 || $# == 2 )) || die "usage: $0 ROLE [config.toml]"
command -v python3 >/dev/null || die "Python 3.11 or newer is required"
umask 077
work=$(mktemp -d)
trap 'rm -f -- "$work/vm.ks.in" "$work/vm.ks"; rmdir -- "$work"' EXIT
settings=$(python3 "$COMMON_DIR/render.py" "$1" "$work/vm.ks.in" "${@:2}") || exit 1
mapfile -t fields <<<"$settings"
(( ${#fields[@]} == 11 )) || die "invalid response from config renderer"
ISO=${fields[0]}
ISO_SHA256=${fields[1]}
VM_NAME=${fields[2]}
ADMIN_USER=${fields[3]}
MEMORY_MB=${fields[4]}
VCPUS=${fields[5]}
DISK_GB=${fields[6]}
OSINFO=${fields[7]}
NETWORK_NAME=${fields[8]}
NETWORK_ADDRESS=${fields[9]}
INIT_COMMAND=${fields[10]}

# Check the host tools, the lab network and the installation media.
for cmd in virt-install virsh openssl sha256sum; do
    command -v "$cmd" >/dev/null || die "missing required command: $cmd"
done
[[ -r $ISO ]] || die "ISO not readable: $ISO"
! virsh dominfo "$VM_NAME" >/dev/null 2>&1 || die "VM '$VM_NAME' already exists"

if [[ -n $NETWORK_NAME ]]; then
    virsh net-info "$NETWORK_NAME" 2>/dev/null | grep -Eq '^Active:[[:space:]]+yes$' ||
        die "libvirt network '$NETWORK_NAME' is not defined and active"
    virsh net-dumpxml "$NETWORK_NAME" |
        python3 "$COMMON_DIR/isolation.py" network "$NETWORK_ADDRESS" || exit 1
    network_args=(--network "network=$NETWORK_NAME,model=virtio")
else
    network_args=(--network none)
fi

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
    sed -f /dev/stdin "$work/vm.ks.in" >"$work/vm.ks"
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
    --initrd-inject "$work/vm.ks" \
    --extra-args "inst.ks=file:/vm.ks inst.text console=ttyS0,115200n8 fips=1" \
    "${network_args[@]}" \
    --graphics none \
    --console pty,target_type=serial \
    --channel none \
    --controller usb,model=none \
    --autoconsole text \
    --noreboot

# Check the saved VM definition before handing it over.
echo "==> Verifying isolation of '$VM_NAME'"
virsh autostart --disable "$VM_NAME" >/dev/null
virsh dumpxml --inactive "$VM_NAME" |
    python3 "$COMMON_DIR/isolation.py" domain ${NETWORK_NAME:+"$NETWORK_NAME"} ||
    die "do not use '$VM_NAME'"
if [[ -n $NETWORK_NAME ]]; then
    echo "    OK: one NIC on isolated network '$NETWORK_NAME'; no agent channel, shared folder, graphics or passthrough"
else
    echo "    OK: no NIC, agent channel, shared folder, graphics or passthrough devices"
fi

cat <<EOF

Done. Next steps:
  virsh start $VM_NAME && virsh console $VM_NAME   # Ctrl+] to detach
  Unlock the disk, log in as '$ADMIN_USER', then run: sudo /usr/local/sbin/$INIT_COMMAND
EOF

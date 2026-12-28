#!/usr/bin/env bash
# Move CSRs and certificates between CA VMs without a network connection.
#
# The transfer disk is a small raw image holding a plain tar archive, with no
# filesystem or partition table. It is hot-plugged into one running VM at a
# time with the virtio serial "pki-transfer", so guests find it at
# /dev/disk/by-id/virtio-pki-transfer. Attachments are live only; they never
# change a VM's saved definition.
#
# Usage:
#   common/transfer-disk.sh create IMAGE      create an empty 1 MiB image
#   common/transfer-disk.sh attach VM IMAGE   plug it into a running VM
#   common/transfer-disk.sh detach VM IMAGE   unplug it again
#   common/transfer-disk.sh list IMAGE        show the archive on the host
set -euo pipefail

export LIBVIRT_DEFAULT_URI=${LIBVIRT_DEFAULT_URI:-qemu:///system}
SERIAL=pki-transfer
TARGET=vdz

die() { echo "transfer-disk: $*" >&2; exit 1; }
usage() { sed -n 's/^#   //p' "$0" >&2; exit 2; }

# Print the domains whose live or saved definition uses IMAGE.
domains_using() {
    local domain
    while read -r domain; do
        [[ -n $domain ]] || continue
        if virsh domblklist --details "$domain" 2>/dev/null | awk '{print $4}' | grep -Fxq -- "$1" ||
           virsh domblklist --inactive --details "$domain" 2>/dev/null | awk '{print $4}' | grep -Fxq -- "$1"; then
            echo "$domain"
        fi
    done < <(virsh list --all --name)
}

require_running() {
    [[ $(virsh domstate "$1" 2>/dev/null) == running ]] || die "VM '$1' is not running"
}

# Commands: create, attach, detach and list.
cmd_create() {
    [[ ! -e $1 ]] || die "$1 already exists"
    (umask 077 && truncate -s 1M -- "$1")
    echo "Created $(realpath -- "$1") (1 MiB, empty)"
}

cmd_attach() {
    local vm=$1 image users
    image=$(realpath -e -- "$2") || die "no such image: $2"
    [[ -f $image ]] || die "$image is not a regular file"
    require_running "$vm"
    users=$(domains_using "$image")
    [[ -z $users ]] || die "$image is already attached to: $users"
    virsh domblklist "$vm" | awk '{print $1}' | grep -Fxq "$TARGET" &&
        die "VM '$vm' already has a disk at $TARGET"
    virsh attach-disk "$vm" "$image" "$TARGET" --live --targetbus virtio \
        --driver qemu --subdriver raw --serial "$SERIAL" >/dev/null
    echo "Attached $image to '$vm' (guest device /dev/disk/by-id/virtio-$SERIAL)"
}

cmd_detach() {
    local vm=$1 image
    image=$(realpath -e -- "$2") || die "no such image: $2"
    require_running "$vm"
    virsh detach-disk "$vm" "$image" --live >/dev/null
    # The guest acknowledges the unplug asynchronously.
    for _ in {1..30}; do
        if ! domains_using "$image" | grep -Fxq -- "$vm"; then
            echo "Detached $image from '$vm'"
            return
        fi
        sleep 1
    done
    die "'$vm' did not release $image; check the guest console"
}

cmd_list() {
    [[ -r $1 ]] || die "cannot read $1 (is it still attached to a VM?)"
    tar -tvf "$1" || die "$1 does not hold a tar archive yet"
}

case ${1:-} in
    create) (( $# == 2 )) || usage; cmd_create "$2" ;;
    attach) (( $# == 3 )) || usage; cmd_attach "$2" "$3" ;;
    detach) (( $# == 3 )) || usage; cmd_detach "$2" "$3" ;;
    list)   (( $# == 2 )) || usage; cmd_list "$2" ;;
    *) usage ;;
esac

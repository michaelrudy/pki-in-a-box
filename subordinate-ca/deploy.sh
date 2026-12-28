#!/usr/bin/env bash
# Provision a subordinate CA VM: one NIC on an isolated libvirt network.
# Usage: deploy.sh [config.toml]
exec "$(dirname -- "${BASH_SOURCE[0]}")/../common/deploy.sh" subordinate-ca "$@"

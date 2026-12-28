#!/usr/bin/env bash
# Provision a lab client VM: one NIC on the isolated lab network, Cockpit and
# the pki CLI for requesting a TLS certificate from the subordinate CA.
# Usage: deploy.sh [config.toml]
exec "$(dirname -- "${BASH_SOURCE[0]}")/../common/deploy.sh" lab-client "$@"

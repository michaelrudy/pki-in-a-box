#!/usr/bin/env bash
# Provision the offline root CA VM: no NIC, serial console only.
# Usage: deploy.sh [config.toml]
exec "$(dirname -- "${BASH_SOURCE[0]}")/../common/deploy.sh" offline-root "$@"

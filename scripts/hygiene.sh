#!/usr/bin/env bash
set -euo pipefail

echo "Running open-source hygiene scan..."

# Check for common secret/token patterns
if git grep -nE '(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|sk-[A-Za-z0-9]{32,})' -- . ':!scripts/hygiene.sh'; then
  echo "ERROR: Potential secret or private key detected!"
  exit 1
fi

# Ensure no real .env files are tracked
if git ls-files | grep -E '(^|/)\.env($|\.)' | grep -v '\.env\.example$'; then
  echo "ERROR: Tracked .env file detected!"
  exit 1
fi

# Ensure no hardcoded Bearer tokens or PVEAPIToken secrets outside tests/docs
if git grep -nE 'PVEAPIToken=[^=]+=[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}' -- . ':!scripts/hygiene.sh' | grep -v '00000000-0000-0000-0000-000000000000'; then
  echo "ERROR: Hardcoded Proxmox API token UUID detected!"
  exit 1
fi

echo "Hygiene scan passed."

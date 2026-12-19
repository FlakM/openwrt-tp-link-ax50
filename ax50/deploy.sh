#!/usr/bin/env bash
# Run install-with-rollback.sh detached so it survives losing this session's network.
# Usage: ax50/deploy.sh <probe|flash>
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
img=$repo/bin/targets/lantiq/xrx500/openwrt-ax50-fullimage.img
pw=${AX50_PWFILE:-$HOME/.local/state/ax50/tp.pwd}
[ -f "$img" ] && [ -f "$pw" ]
systemd-run --user --unit="ax50-deploy-$(date +%s)" --working-directory="$repo" \
  --setenv=PATH="$PATH" \
  --property=StandardOutput=append:"$repo/out/deploy.log" \
  --property=StandardError=append:"$repo/out/deploy.log" \
  bash "$repo/ax50/install-with-rollback.sh" "$1" "$img" "$pw"
echo "log: $repo/out/deploy.log"

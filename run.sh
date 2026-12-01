#!/bin/sh
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "Usage: sh run.sh DSPY_CHECKOUT [test|report|mutant-allowlist|mutant-missing|all]" >&2
  exit 2
fi
checkout=$(cd "$1" && pwd -P)
mode=test
if [ "$#" -eq 2 ]; then
  mode=$2
fi
case "$mode" in
  test|report|mutant-allowlist|mutant-missing|all) ;;
  *) echo "Unknown audit mode" >&2; exit 2 ;;
esac
cd "$(dirname "$0")"
# Private tmpfs avoids thousands of slow WSL/OneDrive metadata operations.
# Host .runtime stays intact; the mount disappears with this namespace.
exec unshare --user --map-root-user --mount --net sh -eu -c '
  mount -t tmpfs -o size=512m tmpfs .runtime
  tar --blocking-factor=16384 -xf .runtime.tar -C .runtime
  mkdir -p .isolated-home
  mount -t tmpfs -o size=64m tmpfs .isolated-home
  exec timeout 180s python3 -I -S -B isolated_run.py "$1" "$2"
' sh "$checkout" "$mode"

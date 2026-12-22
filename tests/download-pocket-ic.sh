#!/bin/bash

# Fetches the PocketIC server, in which the integration tests run the canisters, and checks the
# download against the hash recorded here. The version must fit the `pocket-ic` crate in
# Cargo.toml: when one of them changes, change the other one and the hashes too.

set -euo pipefail
cd "$(dirname "$0")"

POCKET_IC_VERSION="16.1.0"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    ASSET=pocket-ic-x86_64-linux
    SHA256=131219d90dcf9bf6f3ed8ee02d8f55504ea24a6db382f5680675b7bd6b7ed3bf
    ;;
  Linux-aarch64 | Linux-arm64)
    ASSET=pocket-ic-arm64-linux
    SHA256=83e16ef92cafab5a0b155b8db868c28191b92915e4fba04c76544cca09081ab1
    ;;
  Darwin-arm64)
    ASSET=pocket-ic-arm64-darwin
    SHA256=9ae843fbb7ae6c6eb30137671c8629a80ef53b3a3652eb85b344847ac39f9fcd
    ;;
  Darwin-x86_64)
    ASSET=pocket-ic-x86_64-darwin
    SHA256=af9ad2d781530a43556ef2d1c8f93db99a2425c6cabdc78520f61922399ed530
    ;;
  *)
    echo "Unsupported platform $(uname -s) $(uname -m): install PocketIC $POCKET_IC_VERSION manually" >&2
    exit 1
    ;;
esac

# Nothing to do if the right version is here already.
if [ -x pocket-ic ] && ./pocket-ic --version 2>/dev/null | grep -q " ${POCKET_IC_VERSION}\$"; then
  echo "PocketIC $POCKET_IC_VERSION is already here"
  exit 0
fi

curl -fsSL "https://github.com/dfinity/pocketic/releases/download/${POCKET_IC_VERSION}/${ASSET}.gz" -o pocket-ic.gz

if command -v sha256sum >/dev/null; then
  ACTUAL=$(sha256sum pocket-ic.gz | cut -d ' ' -f 1)
else
  ACTUAL=$(shasum -a 256 pocket-ic.gz | cut -d ' ' -f 1)
fi
if [ "$ACTUAL" != "$SHA256" ]; then
  echo "The download has the hash $ACTUAL, expected was $SHA256: not using it" >&2
  rm -f pocket-ic.gz
  exit 1
fi

gunzip -f pocket-ic.gz
chmod +x pocket-ic

if [ "$(uname -s)" = Darwin ]; then
  xattr -dr com.apple.quarantine pocket-ic 2>/dev/null || true
fi

./pocket-ic --version

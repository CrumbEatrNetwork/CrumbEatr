#!/bin/sh

# Downloads a build tool and checks it against the hash recorded here, so that the Docker release
# build and CI always work with the same files. When a tool's version changes (.ic-wasm-version,
# .node-version, the dfx version in dfx.json, RUSTUP_INIT_VERSION in the Dockerfile), add the hash of
# the new file below: a file without a recorded hash is refused.
#
# Usage: ./fetch-tool.sh <url> <name> <destination>

set -eu

URL=$1
NAME=$2
DEST=$3

case "$NAME" in
  ic-wasm-0.5.1-linux64)
    SHA256=6305a03e7755a8d38505b360a6c09b63d7676a89ce6c839e0641ef8992d3682a
    ;;
  dfx-0.24.3-x86_64-linux.tar.gz)
    SHA256=fa10310e7af763d53cac9607049cc9d60e0afc72f36239e044060e7a98210842
    ;;
  node-v22.19.0-linux-x64.tar.gz)
    SHA256=d36e56998220085782c0ca965f9d51b7726335aed2f5fc7321c6c0ad233aa96d
    ;;
  rustup-init-1.29.4-x86_64-unknown-linux-gnu)
    SHA256=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
    ;;
  *)
    echo "No hash is recorded for $NAME: add it to fetch-tool.sh" >&2
    exit 1
    ;;
esac

curl -fsSL "$URL" -o "$DEST"

if command -v sha256sum >/dev/null; then
  ACTUAL=$(sha256sum "$DEST" | cut -d ' ' -f 1)
else
  ACTUAL=$(shasum -a 256 "$DEST" | cut -d ' ' -f 1)
fi
if [ "$ACTUAL" != "$SHA256" ]; then
  echo "$NAME has the hash $ACTUAL, expected was $SHA256: not using it" >&2
  rm -f "$DEST"
  exit 1
fi
echo "$NAME: hash ok"

#!/bin/bash

FEATURES="${FEATURES:-}"
echo "Features: $FEATURES"

for pkg in $1; do
    cargo build -q --target wasm32-unknown-unknown --release --package $pkg --features "$FEATURES" --locked
    WASM_FILE=target/wasm32-unknown-unknown/release/$pkg.wasm
    ic-wasm $WASM_FILE -o $WASM_FILE shrink
    # The public interface goes into the file here and not through dfx.json, so that what gets
    # installed is exactly the file this script built, whoever installs it.
    if [ "$pkg" = "crumbeatr" ]; then
        ic-wasm $WASM_FILE -o $WASM_FILE metadata candid:service -f src/backend/crumbeatr.did -v public
    fi
    gzip -nf9v $WASM_FILE
done

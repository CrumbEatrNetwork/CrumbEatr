FROM --platform=linux/amd64 ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f

ENV RUSTUP_HOME=/opt/rustup
ENV CARGO_HOME=/opt/cargo
ENV RUSTUP_INIT_VERSION=1.29.4

# Install a basic environment needed for our build tools
RUN apt -yq update && \
    apt -yqq install --no-install-recommends curl ca-certificates \
        build-essential pkg-config libssl-dev llvm-dev liblmdb-dev clang cmake rsync libunwind-dev jq

# The tools below come through fetch-tool.sh, which checks each download against a recorded hash
COPY fetch-tool.sh ./

# Install Node.js
ENV PATH=/opt/node/bin:${PATH}
COPY .node-version ./
RUN NODE="node-v$(cat .node-version | xargs)-linux-x64" && \
    ./fetch-tool.sh "https://nodejs.org/dist/v$(cat .node-version | xargs)/${NODE}.tar.gz" "${NODE}.tar.gz" /tmp/node.tar.gz && \
    mkdir -p /opt/node && \
    tar -xzf /tmp/node.tar.gz -C /opt/node --strip-components=1 --no-same-owner && \
    rm /tmp/node.tar.gz

# Install Rust and Cargo: rustup first, then the toolchain named in rust-toolchain.toml
ENV PATH=/opt/cargo/bin:${PATH}
COPY rust-toolchain.toml ./
RUN ./fetch-tool.sh "https://static.rust-lang.org/rustup/archive/${RUSTUP_INIT_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
        "rustup-init-${RUSTUP_INIT_VERSION}-x86_64-unknown-linux-gnu" /tmp/rustup-init && \
    chmod +x /tmp/rustup-init && \
    /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain none && \
    rm /tmp/rustup-init && \
    rustup toolchain install --no-self-update

# Install ic-wasm
ENV PATH=/opt/ic-wasm:${PATH}
COPY .ic-wasm-version ./
RUN mkdir -p /opt/ic-wasm && \
    ./fetch-tool.sh "https://github.com/dfinity/ic-wasm/releases/download/$(cat .ic-wasm-version | xargs)/ic-wasm-linux64" \
        "ic-wasm-$(cat .ic-wasm-version | xargs)-linux64" /opt/ic-wasm/ic-wasm && \
    chmod +x /opt/ic-wasm/ic-wasm

# Install dfx
COPY dfx.json ./
RUN DFX="dfx-$(cat dfx.json | jq -r .dfx)-x86_64-linux.tar.gz" && \
    ./fetch-tool.sh "https://github.com/dfinity/sdk/releases/download/$(cat dfx.json | jq -r .dfx)/${DFX}" "${DFX}" /tmp/dfx.tar.gz && \
    tar -xzf /tmp/dfx.tar.gz -C /usr/local/bin --no-same-owner dfx && \
    rm /tmp/dfx.tar.gz

# Install NPM dependencies
COPY package.json package-lock.json ./
RUN npm ci

COPY . .

# Build
RUN make build

ENTRYPOINT [ "./release.sh" ]

#!/bin/bash

set -euo pipefail

# Change to the directory where the script is located
cd "$(dirname "$0")"

# Set up rust build environment
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
sudo apt-get update
sudo apt-get install -y patchelf gcc-mips-linux-gnu g++-mips-linux-gnu binutils-mips-linux-gnu musl-tools

command -v mips-linux-gnu-gcc
command -v mips-linux-gnu-g++
command -v mips-linux-gnu-ar

export CC_mips_unknown_linux_gnu=mips-linux-gnu-gcc
export CXX_mips_unknown_linux_gnu=mips-linux-gnu-g++
export AR_mips_unknown_linux_gnu=mips-linux-gnu-ar
export CARGO_TARGET_MIPS_UNKNOWN_LINUX_GNU_LINKER=mips-linux-gnu-gcc

# Set up for glibc
rm -rf ~/.rustup/mips-unknown-linux-gnu.json
rustc +nightly \
    -Z unstable-options \
    --print target-spec-json \
    --target mips-unknown-linux-gnu \
    > ~/.rustup/mips-unknown-linux-gnu.json

# Edit the JSON file to change `is-builtin` to `false` and add `+soft-float` to `features` list
sed -i 's/"is-builtin": true/"is-builtin": false/' ~/.rustup/mips-unknown-linux-gnu.json
sed -i 's/"features": "/"features": "\+soft-float,/' ~/.rustup/mips-unknown-linux-gnu.json

cd ../..

# Configure linker
mkdir -p .cargo
rm -rf .cargo/config.toml
cat > .cargo/config.toml <<EOF
[target.mips-unknown-linux-gnu]
linker = "mips-linux-gnu-gcc"
EOF

cargo +nightly build --release -Zbuild-std -Zjson-target-spec --target ~/.rustup/mips-unknown-linux-gnu.json


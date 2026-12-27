#!/usr/bin/env bash
# Download the pinned PDP and gateway release binaries into downloads/ and bin/.
# Every file is checked against the checksum file the project publishes with the release
# (copies of those files are kept in downloads/ so the check works offline later).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p downloads bin
get() { [ -s "$2" ] || curl -fsSL --retry 3 -o "$2" "$1"; }
get https://github.com/cerbos/cerbos/releases/download/v0.58.0/cerbos_0.58.0_Linux_x86_64.tar.gz downloads/cerbos.tgz
get https://github.com/openfga/openfga/releases/download/v1.23.1/openfga_1.23.1_linux_amd64.tar.gz downloads/openfga.tgz
get https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-linux-amd64 downloads/agentgateway
# fail before unpacking anything if a download does not match its published checksum
python3 experiments/check_binaries.py > /dev/null || { echo "checksum mismatch, see results/binaries.json" >&2; exit 1; }
tar -xzf downloads/cerbos.tgz -C bin cerbos
tar -xzf downloads/openfga.tgz -C bin openfga
cp downloads/agentgateway bin/agentgateway
chmod +x bin/cerbos bin/openfga bin/agentgateway
echo "binaries ok: $(ls bin | tr '\n' ' ')"

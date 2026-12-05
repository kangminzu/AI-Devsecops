#!/bin/sh
# Provision declared external tools on a fresh Debian 13 node, then install a wheel.
set -eu
: "${1:?usage: bootstrap-debian.sh /absolute/path/ai_devsecops.whl}"
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ]
wheel=$(realpath "$1")
deploy=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
. /etc/os-release
[ "$ID" = debian ] && [ "$VERSION_ID" = 13 ] || { echo 'Debian 13 required' >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv ca-certificates curl openssl xz-utils mmdebstrap squashfs-tools uidmap systemd-container e2fsprogs
case "$(dpkg --print-architecture)" in
    arm64)
        node_arch=arm64
        node_sha=6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c
        trivy_arch=ARM64
        trivy_sha=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
        ;;
    amd64)
        node_arch=x64
        node_sha=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb
        trivy_arch=64bit
        trivy_sha=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
        ;;
    *) echo 'Unsupported architecture' >&2; exit 1;;
esac
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
node_tar="$stage/node.tar.xz"
curl -fL --retry 3 --max-time 300 "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-$node_arch.tar.xz" -o "$node_tar"
echo "$node_sha  $node_tar" | sha256sum -c -
curl -fL --retry 3 --max-time 300 "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-$trivy_arch.tar.gz" -o "$stage/trivy.tar.gz"
echo "$trivy_sha  $stage/trivy.tar.gz" | sha256sum -c -
tar -xJf "$node_tar" --no-same-owner --strip-components=1 -C /usr/local
tar -xzf "$stage/trivy.tar.gz" --no-same-owner -C "$stage" trivy
install -m 0755 "$stage/trivy" /usr/local/bin/trivy
install -d -m 0755 /opt/ai-devsecops/runtimes
builder_sha=$(sha256sum "$deploy/build-runtime.sh" | cut -c1-12)
runtime="/opt/ai-devsecops/runtimes/node-24.22.3-$builder_sha.squashfs"
if [ ! -e "$runtime" ]; then
    sh "$deploy/build-runtime.sh" "$node_tar" "$node_sha" "$runtime"
fi
runtime_sha=$(sha256sum "$runtime" | cut -d' ' -f1)
sh "$deploy/install-linux.sh" "$runtime" "$runtime_sha" "$wheel"

#!/bin/sh
# Build an operator-owned, immutable Node runtime on a native Debian Linux host.
set -eu
if [ "$(id -u)" != 0 ] || [ "$(uname -s)" != Linux ]; then
    echo "Linux 관리자 권한으로 실행하세요." >&2
    exit 1
fi
: "${1:?usage: build-runtime.sh /absolute/path/to/node-vVERSION-linux-ARCH.tar.xz SHA256 /absolute/output.squashfs}"
: "${2:?reviewed Node tarball SHA256 required}"
: "${3:?new output image path required}"
node_tar=$(realpath "$1")
image=$(realpath -m "$3")
case "$image" in *[!A-Za-z0-9./_+-]*) echo "지원하지 않는 출력 경로" >&2; exit 1;; esac
[ ! -e "$image" ] || { echo "출력 경로가 이미 있습니다." >&2; exit 1; }
[ "$(sha256sum "$node_tar" | cut -d' ' -f1)" = "$2" ] || { echo "Node SHA-256 불일치" >&2; exit 1; }
stage=$(mktemp -d)
pending=$(mktemp "$(dirname "$image")/.runtime-XXXXXXXX")
trap 'rm -rf -- "$stage"; rm -f -- "$pending"' EXIT
# Older native npm dependencies still import distutils. Python >= 3.12 no
# longer ships it; Debian's setuptools supplies the compatibility module.
mmdebstrap --variant=minbase --include=ca-certificates,make,g++,python3,python3-setuptools,python3-pip trixie "$stage/os" https://deb.debian.org/debian
chroot "$stage/os" /usr/bin/python3 -c 'from distutils.version import StrictVersion; assert StrictVersion("1.0") < StrictVersion("2.0")'
for role in job probe; do
    uid=65532
    [ "$role" != probe ] || uid=65531
    chroot "$stage/os" groupadd --gid "$uid" "ai-devsecops-$role"
    chroot "$stage/os" useradd --uid "$uid" --gid "$uid" --no-create-home --home-dir /work --shell /usr/sbin/nologin "ai-devsecops-$role"
done
install -d "$stage/os/usr/local" "$stage/os/source/project" "$stage/os/work" "$stage/os/tmp"
tar -xJf "$node_tar" --no-same-owner --strip-components=1 -C "$stage/os/usr/local"
chroot "$stage/os" /usr/local/bin/node --version
chroot "$stage/os" /usr/local/bin/node /usr/local/lib/node_modules/npm/bin/npm-cli.js --version
rm -f "$stage/os/etc/resolv.conf"
touch "$stage/os/etc/resolv.conf"
mksquashfs "$stage/os" "$pending" -noappend -all-root -no-progress
chmod 0444 "$pending"
ln "$pending" "$image"
sha256sum "$image"

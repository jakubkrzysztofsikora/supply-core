#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022

if [[ $# != 4 && $# != 5 ]]; then
    echo "usage: $0 GUEST_BINARY STATIC_BUSYBOX STATIC_VERITYSETUP NEW_OUTPUT_DIRECTORY [PREPARED_BUNDLE]" >&2
    exit 2
fi

guest=$(realpath -- "$1")
busybox=$(realpath -- "$2")
veritysetup=$(realpath -- "$3")
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)

binaries=("$guest" "$busybox" "$veritysetup")
if [[ $# == 5 ]]; then
    bundle=$(realpath -- "$5")
    binaries+=("$bundle/supply-bwrap")
fi
for binary in "${binaries[@]}"; do
    if [[ ! -x "$binary" ]] || ! readelf -h "$binary" >/dev/null ||
       readelf -lW "$binary" | grep -q INTERP; then
        echo "expected a static executable: $binary" >&2
        exit 1
    fi
done

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p -- "$scratch"/{root,ramdisk/{bin,dev,etc,proc,sbin,supervisor,sys,sysroot,work}}
if [[ $# == 5 ]]; then
    cp -a -- "$bundle"/{app,runtime,bundle.json,policy.json,supply-bwrap} "$scratch/root/"
fi
install -m 0755 -- "$guest" "$scratch/root/supply-enclave-guest"
install -m 0755 -- "$busybox" "$scratch/ramdisk/bin/busybox"
install -m 0755 -- "$veritysetup" "$scratch/ramdisk/sbin/veritysetup"
install -m 0755 -- "$script_dir/init" "$scratch/ramdisk/init"
ln -s busybox "$scratch/ramdisk/bin/sh"
ln -s busybox "$scratch/ramdisk/bin/mount"
ln -s busybox "$scratch/ramdisk/bin/sleep"

mksquashfs "$scratch/root" "$scratch/root.img" -noappend -all-root -no-xattrs \
    -mkfs-time 0 -all-time 0 -processors 1 >/dev/null
root_size=$(stat -c %s "$scratch/root.img")
offset=$(( (root_size + 4095) / 4096 * 4096 ))
truncate -s "$offset" "$scratch/root.img"
salt=$(sha256sum "$scratch/root.img")
salt=${salt%% *}
touch "$scratch/hash.img"
veritysetup format "$scratch/root.img" "$scratch/hash.img" \
    --no-superblock --hash=sha256 --data-block-size=4096 --hash-block-size=4096 \
    --salt="$salt" --root-hash-file="$scratch/root-digest" >/dev/null
root_hash=$(cat "$scratch/root-digest")
[[ "$root_hash" =~ ^[0-9a-f]{64}$ ]]
veritysetup verify "$scratch/root.img" "$scratch/hash.img" "$root_hash" \
    --no-superblock --hash=sha256 --data-block-size=4096 --hash-block-size=4096 \
    --salt="$salt" --data-blocks="$((offset / 4096))"
cat "$scratch/hash.img" >> "$scratch/root.img"

printf 'ROOT_HASH=%s\nSALT=%s\nDATA_BLOCKS=%d\nHASH_OFFSET=%d\n' \
    "$root_hash" "$salt" "$((offset / 4096))" "$offset" > "$scratch/ramdisk/etc/supply-enclave-root"
find "$scratch/ramdisk" -exec touch -h -d @0 -- {} +
(
    cd -- "$scratch/ramdisk"
    find . -print0 | sort -z | cpio --null --create --format=newc --reproducible --owner=0:0 --quiet
) | gzip -n > "$scratch/initramfs.cpio.gz"

mkdir -- "$4"
install -m 0644 -- "$scratch/"{root.img,root-digest,initramfs.cpio.gz} "$4/"
if [[ $# == 5 ]]; then
    install -m 0644 -- "$scratch/root/policy.json" "$4/"
fi

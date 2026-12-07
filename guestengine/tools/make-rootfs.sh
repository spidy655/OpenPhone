#!/bin/bash
# OpenPhone Phase 2 (M2.3) — build the minimal guest rootfs zip from the
# official AOSP 10 arm64 GSI (aosp_arm64-QP1A.190771.020).
#
# Usage:
#   guestengine/tools/make-rootfs.sh [system.img] [guestprobe] [out.zip] [guest-init]
# Defaults: ~/workspace/openphone/aosp/gsi/system.img, /tmp/guestprobe,
#   guest-rootfs.zip in the current directory, /tmp/guest-init.
#
# What it does (read-only on the image; debugfs never writes to it):
#   1. Extracts /system/bin/init and reads its DT_NEEDED, then walks
#      the closure over /system/lib64 (+ the bootstrap bionic trio
#      libc/libdl/libm from /system/lib64/bootstrap — the /system/lib64
#      copies are symlinks into /apex, which we deliberately do NOT
#      ship: apex mounting is out of scope for boot-to-shell).
#   2. Extracts the guest linker (/system/bin/bootstrap/linker64),
#      the shell + toolbox (getprop), build.prop / prop.default, the
#      root init .rc files, /system/etc/init/*.rc and
#      /system/etc/selinux/* (sepolicy init needs to load).
#   3. Recreates the GSI symlinks the loader needs:
#      /init -> system/bin/init, /system/bin/linker64 ->
#      bootstrap/linker64, /system/bin/getprop -> toolbox,
#      /default.prop -> system/etc/prop.default.
#      (The GSI's own /system/bin/linker64 points into /apex; we point
#      it at the bootstrap copy instead — same bionic, real file.)
#   4. Adds the cross-compiled guest probe (guest_probe.c) as
#      /system/bin/guestprobe when the file is given.
#   5. Zips it all (symlinks preserved, -y) and prints the manifest
#      with sizes.
#
# The whole 1.5 GB system.img is NEVER shipped: the zip is ~11 MB
# uncompressed, ~5-6 MB compressed. The zip is stored in git as
# app/src/main/assets/guest-rootfs.zip.b64 (repo convention: *.b64
# files are decoded by the CI "Restore binary files" step); the
# decoded .zip itself is gitignored.
set -euo pipefail
IMG="${1:-$HOME/workspace/openphone/aosp/gsi/system.img}"
PROBE="${2:-/tmp/guestprobe}"
OUT="${3:-guest-rootfs.zip}"
OUT_ABS="$(readlink -f "$OUT")"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/rootfs"
mkdir -p "$ROOT"

dump() { # dump <img-path> <dest> — fail loudly on a missing entry
    local src="$1" dest="$2"
    mkdir -p "$(dirname "$dest")"
    debugfs -R "dump $src $dest" "$IMG" 2>/dev/null
    if [ ! -s "$dest" ]; then echo "make-rootfs: FAILED to extract $src" >&2; exit 1; fi
}
is_regular() { # is_regular <img-path> — true when the entry is a regular file
    local t
    t=$(debugfs -R "stat $1" "$IMG" 2>/dev/null | awk '/Type:/ {print $4}')
    [ "$t" = "regular" ]
}

# ---- 1. init + DT_NEEDED closure -------------------------------------
dump /system/bin/init "$WORK/init"
SEED=$(readelf -d "$WORK/init" | grep NEEDED | sed -E 's/.*\[([^]]+)\]/\1/' | tr '\n' ' ' | sed 's/^ *//;s/ *$//')
mkdir -p "$ROOT/system/lib64" "$ROOT/system/lib64/bootstrap"
declare -A SEEN
QUEUE="$SEED"
while [ -n "$QUEUE" ]; do
    lib="${QUEUE%% *}"
    if [ "$QUEUE" = "$lib" ]; then QUEUE=""; else QUEUE="${QUEUE#* }"; fi
    [ -n "${SEEN[$lib]:-}" ] && continue
    SEEN[$lib]=1
    case "$lib" in
        libc.so|libdl.so|libm.so)
            dump "/system/lib64/bootstrap/$lib" "$ROOT/system/lib64/bootstrap/$lib" ;;
        *)
            if ! is_regular "/system/lib64/$lib"; then
                echo "make-rootfs: $lib is not a regular file under /system/lib64" >&2
                exit 1
            fi
            dump "/system/lib64/$lib" "$ROOT/system/lib64/$lib"
            for d in $(readelf -d "$ROOT/system/lib64/$lib" 2>/dev/null | grep NEEDED | sed -E 's/.*\[([^]]+)\]/\1/'); do
                [ -z "${SEEN[$d]:-}" ] && QUEUE="${QUEUE:+$QUEUE }$d"
            done ;;
    esac
done
echo "closure libs: ${#SEEN[@]}"

# ---- 2. binaries, props, rc files ------------------------------------
dump /system/bin/init "$ROOT/system/bin/init"
dump /system/bin/bootstrap/linker64 "$ROOT/system/bin/bootstrap/linker64"
dump /system/bin/sh "$ROOT/system/bin/sh"
dump /system/bin/toolbox "$ROOT/system/bin/toolbox"
dump /system/build.prop "$ROOT/system/build.prop"
dump /system/etc/prop.default "$ROOT/system/etc/prop.default"
dump /system/etc/fstab.postinstall "$ROOT/system/etc/fstab.postinstall"
for rc in init.rc init.environ.rc init.usb.rc init.usb.configfs.rc \
          init.zygote32.rc init.zygote32_64.rc init.zygote64_32.rc ueventd.rc; do
    dump "/$rc" "$ROOT/$rc"
done
# rdump creates <dest>/<basename-of-src>/..., so point it at the parent.
mkdir -p "$ROOT/system/etc"
debugfs -R "rdump /system/etc/init $ROOT/system/etc" "$IMG" 2>/dev/null
debugfs -R "rdump /system/etc/selinux $ROOT/system/etc" "$IMG" 2>/dev/null
echo "etc/init files: $(find "$ROOT/system/etc/init" -type f | wc -l)"
echo "selinux files: $(find "$ROOT/system/etc/selinux" -type f | wc -l)"

# ---- 3. symlinks -------------------------------------------------------
ln -s system/bin/init "$ROOT/init"
ln -s bootstrap/linker64 "$ROOT/system/bin/linker64"
ln -s toolbox "$ROOT/system/bin/getprop"
ln -s system/etc/prop.default "$ROOT/default.prop"

# ---- 4. guest probe (optional) ----------------------------------------
if [ -n "$PROBE" ] && [ -f "$PROBE" ]; then
    cp "$PROBE" "$ROOT/system/bin/guestprobe"
    chmod 755 "$ROOT/system/bin/guestprobe"
    echo "probe: $(stat -c%s "$PROBE") bytes"
else
    echo "probe: skipped (not found at $PROBE)"
fi

# ---- 4b. custom guest init (optional, M2.4) ---------------------------
# The stock AOSP init cannot boot under the app seccomp KILL filter
# (see docs/PHASE2-SIGSYS.md); this minimal guest-mode init replaces
# it. Built with the NDK for aarch64-linux-android29, like the probe.
INIT="${4:-/tmp/guest-init}"
if [ -n "$INIT" ] && [ -f "$INIT" ]; then
    cp "$INIT" "$ROOT/system/bin/guest-init"
    chmod 755 "$ROOT/system/bin/guest-init"
    echo "guest-init: $(stat -c%s "$INIT") bytes"
else
    echo "guest-init: skipped (not found at $INIT)"
fi

# ---- 5. zip + manifest -------------------------------------------------
chmod 755 "$ROOT/system/bin/init" "$ROOT/system/bin/bootstrap/linker64" \
          "$ROOT/system/bin/sh" "$ROOT/system/bin/toolbox" \
          "$ROOT/system/bin/guestprobe" "$ROOT/system/bin/guest-init" 2>/dev/null || \
chmod 755 "$ROOT/system/bin/init" "$ROOT/system/bin/bootstrap/linker64" \
          "$ROOT/system/bin/sh" "$ROOT/system/bin/toolbox"
cd "$ROOT"
rm -f "$OUT_ABS"  # zip updates in place; drop any stale entries first
zip -9 -y -r -q "$OUT_ABS" .
cd - >/dev/null
echo "--- manifest (uncompressed rootfs) ---"
( cd "$ROOT" && find . -type f | sort | while read -r f; do
    printf "%10s  %s\n" "$(stat -c%s "$f")" "$f"
done; find . -type l | sort | while read -r f; do
    printf "     link  %s -> %s\n" "$f" "$(readlink "$f")"
done )
echo "uncompressed total: $(du -sb "$ROOT" | cut -f1) bytes"
echo "zip: $OUT_ABS $(stat -c%s "$OUT_ABS") bytes"

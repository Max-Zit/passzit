#!/bin/sh
# Makes the PassZit appliance installer: the official Debian netinst ISO
# with an unattended installation (preseed.cfg) that installs Debian,
# PostgreSQL and the given PassZit server package.
#
#   ./build-iso.sh passzit-server_X_amd64.deb [debian-netinst.iso]
#
# OUT=file chooses the output, IMAGE=1 makes the variant build-images.sh
# installs into a VM (it powers off at the end instead of restarting).
# Needs xorriso, isolinux, cpio, gzip, wget, gpg and gpgv (Debian /
# Proxmox host).
set -eu

pkg=$(readlink -f "${1:?usage: build-iso.sh passzit-server_X_amd64.deb [debian-netinst.iso]}")
ver=$(basename "$pkg" | sed -n 's/^passzit-server_\([0-9.]*\)_.*/\1/p')
[ -n "$ver" ] || { echo "not a passzit-server package: $pkg" >&2; exit 1; }
src=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$PWD/passzit-appliance-$ver.iso}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The Debian CD signing key (https://www.debian.org/CD/verify), pinned by
# its full fingerprint: SHA256SUMS must carry its signature.
DEBIAN_CD_KEY=DF9B9C49EAA9298432589D76DA87E80D6294BE9B # public key fingerprint, not a secret  gitleaks:allow

# fetch_netinst downloads the current Debian netinst ISO (kept in a cache)
# and checks it, also when it comes from the cache, against Debian's
# SHA256SUMS, whose signature by the Debian CD signing key is checked first.
fetch_netinst() {
    dir=/var/cache/passzit-appliance
    mkdir -p "$dir"
    rm -f "$dir/debian-netinst.iso" # the cache name before 0.9.13
    mirror=https://cdimage.debian.org/debian-cd/current/amd64/iso-cd
    # (set -e does not hold inside $(...) || exit: every step returns)
    wget -q -O "$tmp/sums" "$mirror/SHA256SUMS" || return 1
    wget -q -O "$tmp/sums.sign" "$mirror/SHA256SUMS.sign" || return 1
    keyring=$dir/debian-cd-signing-key.gpg
    if [ ! -s "$keyring" ]; then
        mkdir -m 700 "$tmp/gnupg" || return 1
        # from Debian's key server, else from the page above; whatever
        # comes, only the pinned key is exported and trusted
        gpg --homedir "$tmp/gnupg" --batch --quiet --keyserver hkps://keyring.debian.org --recv-keys "$DEBIAN_CD_KEY" >&2 ||
            { wget -q -O "$tmp/cd-key.txt" "https://www.debian.org/CD/key-${DEBIAN_CD_KEY#????????????????????????}.txt" &&
                gpg --homedir "$tmp/gnupg" --batch --quiet --import "$tmp/cd-key.txt" >&2; }
        gpg --homedir "$tmp/gnupg" --batch --list-keys "$DEBIAN_CD_KEY" >/dev/null || {
            echo "cannot get the Debian CD signing key $DEBIAN_CD_KEY" >&2
            return 1
        }
        gpg --homedir "$tmp/gnupg" --batch --export "$DEBIAN_CD_KEY" > "$keyring.part" &&
            mv "$keyring.part" "$keyring" || return 1
    fi
    # gpgv accepts any key of the keyring: the signer must be the pinned key
    if ! gpgv --keyring "$keyring" --status-fd 3 "$tmp/sums.sign" "$tmp/sums" 3>"$tmp/status" 2>/dev/null ||
        ! grep -q "^\[GNUPG:\] VALIDSIG .* $DEBIAN_CD_KEY\$" "$tmp/status"; then
        echo "SHA256SUMS of the Debian ISO is not signed by the Debian CD signing key" >&2
        return 1
    fi
    name=$(awk '$2 ~ /netinst\.iso$/ && $2 !~ /edu|mac/ { print $2; exit }' "$tmp/sums")
    case "$name" in "" | */* | .*) echo "no netinst ISO in SHA256SUMS" >&2; return 1 ;; esac
    sum=$(awk -v n="$name" '$2 == n { print $1; exit }' "$tmp/sums")
    cache=$dir/$name
    if [ -f "$cache" ] && ! printf '%s  %s\n' "$sum" "$cache" | sha256sum -c - >/dev/null 2>&1; then
        rm -f "$cache"
    fi
    if [ ! -f "$cache" ]; then
        wget -q -O "$cache.part" "$mirror/$name"
        if ! printf '%s  %s\n' "$sum" "$cache.part" | sha256sum -c - >/dev/null 2>&1; then
            rm -f "$cache.part"
            echo "$name does not match the signed SHA256SUMS" >&2
            return 1
        fi
        mv "$cache.part" "$cache"
    fi
    echo "$cache"
}

if [ -n "${2:-}" ]; then
    netinst=$2
else
    netinst=$(fetch_netinst) || exit 1
fi
xorriso -osirrox on -indev "$netinst" -extract / "$tmp/cd" >/dev/null 2>&1
chmod -R u+w "$tmp/cd"

# Our files on the CD; the preseed copies them into the new system.
mkdir "$tmp/cd/passzit"
cp "$pkg" "$src/install.sh" "$src/passzit-firstboot" "$src/passzit-firstboot.service" "$src/SOURCE-CODE.txt" "$tmp/cd/passzit/"
cp "$src/SOURCE-CODE.txt" "$tmp/cd/"
cp "$src/preseed.cfg" "$tmp/preseed.cfg"
if [ "${IMAGE:-0}" = 1 ]; then
    touch "$tmp/cd/passzit/IMAGE"
    sed -i 's#^d-i debian-installer/exit/poweroff boolean false#d-i debian-installer/exit/poweroff boolean true#' "$tmp/preseed.cfg"
fi

# The preseed goes into the installer's initrd, so no question is asked.
mkdir "$tmp/initrd"
(cd "$tmp/initrd" && gzip -dc "$tmp/cd/install.amd/initrd.gz" | cpio -id --quiet)
cp "$tmp/preseed.cfg" "$tmp/initrd/preseed.cfg"
(cd "$tmp/initrd" && find . | cpio -o -H newc --quiet | gzip -9) > "$tmp/cd/install.amd/initrd.gz"

# Boot menus for BIOS (isolinux) and UEFI (grub): the installation starts
# by itself after 5 seconds.
title="PassZit appliance $ver (erases the first disk)"
printf 'path\ninclude menu.cfg\ndefault vesamenu.c32\nprompt 0\ntimeout 50\n' > "$tmp/cd/isolinux/isolinux.cfg"
cat > "$tmp/cd/isolinux/menu.cfg" <<EOF
menu hshift 4
menu width 70
menu title PassZit appliance installer
include stdmenu.cfg
default passzit
label passzit
	menu label ^Install $title
	menu default
	kernel /install.amd/vmlinuz
	append auto=true priority=critical vga=788 initrd=/install.amd/initrd.gz --- quiet
EOF
cat > "$tmp/cd/boot/grub/grub.cfg" <<EOF
set timeout=5
set default=0
insmod all_video
menuentry "Install $title" {
	linux /install.amd/vmlinuz auto=true priority=critical --- quiet
	initrd /install.amd/initrd.gz
}
EOF

(cd "$tmp/cd" && find . -type f ! -name md5sum.txt ! -path './isolinux/*' -print0 | xargs -0 md5sum > md5sum.txt)
xorriso -as mkisofs -r -V "PassZit $ver" -o "$out" -J -joliet-long -cache-inodes \
    -isohybrid-mbr /usr/lib/ISOLINUX/isohdpfx.bin \
    -b isolinux/isolinux.bin -c isolinux/boot.cat -boot-load-size 4 -boot-info-table -no-emul-boot \
    -eltorito-alt-boot -e boot/grub/efi.img -no-emul-boot -isohybrid-gpt-basdat \
    "$tmp/cd" >/dev/null 2>&1
echo "built $out"

#!/usr/bin/env bash
# Deleted files on real file systems: makes small disk images, fills them, deletes from
# them (or formats them, or wipes their partition table), and has Rattib bring the files
# back, byte for byte. Linux; needs sudo to mount the images, and ntfs-3g, dosfstools
# and exfatprogs. Nothing outside a temporary folder is touched.
#
#   bash tools/recover_check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
mnt=$work/mnt
loop=
mkdir "$mnt"
cleanup() {
  sudo umount "$mnt" 2>/dev/null || true
  [ -z "$loop" ] || sudo losetup -d "$loop" || true
  rm -rf "$work"
}
trap cleanup EXIT

# (built once: cargo would build everything again for each check)
tests=$(cargo test --release --no-run --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("executable") and m["target"]["name"] == "rattib" and m["profile"]["test"]:
        print(m["executable"])')
[ -x "$tests" ]
run() { "$tests" "$1" --ignored --nocapture --test-threads=1 | tee /dev/stderr | grep "1 passed" >/dev/null; }

export RATTIB_SAMPLES=$work/samples
run live_samples

# what to search, by name (1) or only by contents (0), deep (1) or quick (0)
check() {
  echo "::group::$1: $(basename "$2"), names=$3 deep=$4"
  RATTIB_LOOK=$2 RATTIB_WANT=$RATTIB_SAMPLES RATTIB_NAMES=$3 RATTIB_DEEP=$4 run live_recover
  echo "::endgroup::"
}

format() {
  case $1 in
    ntfs) mkfs.ntfs -F -Q -q "$2" ;;
    vfat) mkfs.vfat -F 32 "$2" ;;
    exfat) mkfs.exfat "$2" ;;
    ext4) mkfs.ext4 -q -F "$2" ;;
  esac >/dev/null
}

attach() { # file system, image or device
  local type=$1 opt=rw
  [ -b "$2" ] || opt=loop
  case $type in
    ntfs) type=ntfs-3g ;;
    vfat) opt=$opt,utf8 ;; # (or Arabic names cannot be written)
  esac
  sudo mount -t "$type" -o "$opt" "$2" "$mnt"
}

fill() {
  sudo cp -r "$RATTIB_SAMPLES/." "$mnt/"
  # the same files once more: these stay, so the deleted ones are not alone
  sudo mkdir -p "$mnt/keep"
  sudo cp -r "$RATTIB_SAMPLES/." "$mnt/keep/"
  sync
}

for fs in ntfs vfat exfat ext4; do
  img=$work/$fs.img
  truncate -s 160M "$img"
  format $fs "$img"
  if ! attach $fs "$img"; then
    echo "::notice::$fs cannot be mounted here, so deleted files on it were not checked"
    continue
  fi
  fill
  sudo rm -r "$mnt/Users"
  sync
  sudo umount "$mnt"
  # (Linux' own file system wipes where a file was, so there are only the contents)
  [ $fs = ext4 ] || check "deleted" "$img" 1 0
  check "deleted" "$img" 0 1
done

# formatted by mistake: the names are in what is left of the old file table
img=$work/ntfs.img
attach ntfs "$img"
fill
sudo umount "$mnt"
format ntfs "$img"
check "formatted" "$img" 1 1

# a disk whose partition table is gone, first and last copy
img=$work/disk.img
truncate -s 200M "$img"
printf 'label: gpt\nstart=2048, size=300000, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n' | sfdisk -q "$img"
loop=$(sudo losetup -fP --show "$img")
sudo mkfs.ntfs -Q -q "${loop}p1" >/dev/null
attach ntfs "${loop}p1"
fill
sudo umount "$mnt"
sudo losetup -d "$loop"
loop=
dd if=/dev/zero of="$img" bs=512 count=34 conv=notrunc status=none
dd if=/dev/zero of="$img" bs=512 count=34 seek=$((200 * 2048 - 34)) conv=notrunc status=none
check "partition gone" "$img" 1 1

echo "every deleted file came back"

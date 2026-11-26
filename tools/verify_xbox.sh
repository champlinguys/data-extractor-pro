#!/usr/bin/env bash
# Regression test for Xbox One/Series external drives.
#
# The console formats its external storage as GPT + NTFS but leaves two marks
# that make every PC tool report a blank disk (case benjamin, 5 TB Seagate):
#   - the protective MBR ends in 0x99CC instead of 0x55AA (disk signature
#     0x12345678), so the GPT behind it is never read;
#   - the NTFS boot sector at LBA 4 has no jump, no boot code and no 0x55AA,
#     so even a probe at the right offset says "cannot read NTFS boot sector".
# The GPT is also unusual: entry array at LBA 3, a single entry.
#
# This builds that exact layout around a real mkntfs volume, checks de-cli
# finds and browses it, and checks a 0x99CC sector without a protective entry
# is still not taken for a partition table.
#
# No sudo needed (files go in with ntfscp). Usage: tools/verify_xbox.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLI="$ROOT/build/de-cli"
WORK="$(mktemp -d)"
IMG="$WORK/xbox.img"
trap 'rm -rf "$WORK"' EXIT

[ -x "$CLI" ] || { echo "build de-cli first"; exit 1; }
command -v mkntfs >/dev/null || { echo "need ntfs-3g (mkntfs)"; exit 1; }
command -v ntfscp >/dev/null || { echo "need ntfs-3g (ntfscp)"; exit 1; }

SECTORS=$(( 256 * 2048 ))          # 256 MiB disk
P_FIRST=4
P_LAST=$(( SECTORS - 6 ))          # Xbox leaves the backup GPT one sector short
P_LEN=$(( (P_LAST - P_FIRST + 1) * 512 ))

echo "== building a 256 MiB NTFS volume (4 KiB clusters) =="
FS="$WORK/ntfs.img"
truncate -s "$P_LEN" "$FS"
mkntfs -F -f -q -c 4096 -s 512 -L "Xbox games" "$FS" >/dev/null 2>&1
echo "the file that has to survive the Xbox formatting" > "$WORK/canary.txt"
head -c 65536 /dev/urandom > "$WORK/17332640-D20C-4028-928A-B2876BE8CB98"
ntfscp -f "$FS" "$WORK/canary.txt" canary.txt >/dev/null 2>&1
ntfscp -f "$FS" "$WORK/17332640-D20C-4028-928A-B2876BE8CB98" \
       17332640-D20C-4028-928A-B2876BE8CB98 >/dev/null 2>&1

echo "== laying it out the way the console does =="
truncate -s $(( SECTORS * 512 )) "$IMG"
dd if="$FS" of="$IMG" bs=512 seek=$P_FIRST conv=notrunc status=none
python3 -I - "$IMG" "$SECTORS" "$P_FIRST" "$P_LAST" <<'EOF'
import struct, sys, uuid, zlib
path, sectors, first, last = sys.argv[1], *map(int, sys.argv[2:])
f = open(path, 'r+b')

# Protective MBR: disk signature 0x12345678, one 0xEE entry, end marker 99 CC.
mbr = bytearray(512)
mbr[0x1B8:0x1BC] = bytes.fromhex('12345678')
mbr[0x1C2] = 0xEE
struct.pack_into('<II', mbr, 0x1C6, 1, 0xFFFFFFFF)
mbr[0x1FE:0x200] = b'\x99\xcc'
f.seek(0); f.write(mbr)

# One Basic Data entry; array at LBA 3 primary, just before the backup header.
entry = bytearray(128)
entry[0:16] = uuid.UUID('EBD0A0A2-B9E5-4433-87C0-68B6B72699C7').bytes_le
entry[16:32] = uuid.uuid4().bytes_le
struct.pack_into('<QQ', entry, 32, first, last)
backup_lba = sectors - 2
disk_guid = uuid.uuid4().bytes_le

def header(cur, alt, ent_lba):
    h = bytearray(92)
    h[0:8] = b'EFI PART'
    struct.pack_into('<IIIIQQQQ', h, 8, 0x10000, 92, 0, 0, cur, alt, first, last)
    h[56:72] = disk_guid
    struct.pack_into('<QIII', h, 72, ent_lba, 1, 128, zlib.crc32(entry))
    struct.pack_into('<I', h, 16, zlib.crc32(h))
    return h + bytes(420)

f.seek(1 * 512); f.write(header(1, backup_lba, 3))
f.seek(3 * 512); f.write(entry)
f.seek((backup_lba - 1) * 512); f.write(entry)
f.seek(backup_lba * 512); f.write(header(backup_lba, 1, backup_lba - 1))

# Strip the boot sector to what the console writes: BPB only.
f.seek(first * 512)
vbr = bytearray(f.read(512))
vbr[0:3] = bytes(3)
vbr[0x54:0x1FE] = bytes(0x1FE - 0x54)
vbr[0x1FE:0x200] = bytes(2)
f.seek(first * 512); f.write(vbr)
EOF

# Sanity: the layout really is invisible to a standard parser.
if sfdisk -d "$IMG" 2>/dev/null | grep -q 'start='; then
    echo "FAIL: test image is not Xbox-shaped (sfdisk sees a partition)"; exit 1
fi
echo "   ok - sfdisk sees no partition table, as on the real drive"

echo "== de-cli must find the partition and identify NTFS =="
OUT="$("$CLI" "$IMG" --no-scan)"
echo "$OUT"
echo "$OUT" | grep -q "\[1\] Xbox GPT @ $(( P_FIRST * 512 )), .*fs=NTFS" || {
    echo "FAIL: Xbox partition not found at LBA $P_FIRST as NTFS"; exit 1; }
echo "   ok"

echo "== and browse it =="
LS="$("$CLI" "$IMG" ls 1)"
echo "$LS" | grep -q canary.txt || { echo "FAIL: canary.txt not listed"; exit 1; }
REC="$(echo "$LS" | awk '$NF=="17332640-D20C-4028-928A-B2876BE8CB98"{print $1}')"
[ -n "$REC" ] || { echo "FAIL: package file not listed"; exit 1; }
"$CLI" "$IMG" extract 1 "$REC" "$WORK/out.bin" >/dev/null
cmp -s "$WORK/out.bin" "$WORK/17332640-D20C-4028-928A-B2876BE8CB98" || {
    echo "FAIL: extracted package file differs"; exit 1; }
echo "   ok - root listed, 64 KiB file read back byte-for-byte"

echo "== 99 CC alone (no protective entry) must not become a partition table =="
python3 -I -c "
import sys; f=open(sys.argv[1],'r+b'); f.seek(0x1C2); f.write(b'\x07')" "$IMG"
if "$CLI" "$IMG" --no-scan | grep -q "Xbox"; then
    echo "FAIL: accepted 0x99CC without a protective 0xEE entry"; exit 1
fi
echo "   ok"

echo
echo "PASS: an Xbox-formatted drive was found, identified and read back."

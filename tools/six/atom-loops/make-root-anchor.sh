#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Build a single-payload authenticated root image:
#
#     [ UFS data image ][ Merkle hash tree ][ anchor footer, 1 sector ]
#
# The footer carries the SHAPE of the tree, not just the root hash:
# {magic, version, data_block_size, hash_block_size, salt_len, data_blocks,
#  salt[32], root_hash[32]}.  A root hash alone does not pin the geometry, and
# an attacker who can rewrite the geometry can forge a match; the kernel
# compares this footer field-for-field against a const anchor compiled into the
# signed kernel, so every field here is load-bearing.
#
# The tree is produced by veritysetup (data-block 4096, hash-block 4096, salt
# prepended, sha256), which lays out a verity superblock at hash-block 0 and the
# tree top-first from hash-block 1.  That is exactly the layout the kernel
# provider (g_verity_load_tree) walks, so the same bytes serve both.
#
# This script is one of two independent implementations of the format; the other
# is verify-root-anchor.py.  They must agree on the root hash.
#
# Usage:
#   make-root-anchor.sh [options] <source-dir|--data-image image> <payload-out>
#
# Options:
#   --data-image           treat the first positional as a prebuilt UFS image
#   --salt HEX             64 hex chars (32 bytes); default is a fixed dev salt
#   --size SIZE            makefs image size (default 8m); ignored with --data-image
#   --makefs PATH          makefs binary (default: $MAKEFS or "makefs")
#   --emit-anchor-c FILE   also write a C anchor (sys/six/six_root_anchor.c body)
#   --emit-anchor-json F   also write the anchor fields as JSON
#
set -eu

BLOCK=4096
FOOTER_SECTOR=512
MAGIC="SIXROOT"          # 7 chars + implicit NUL == 8 bytes
VERSION=1

MAKEFS="${MAKEFS:-makefs}"
SALT_HEX="0000000000000000000000000000000000000000000000000000000000000001"
SIZE="8m"
DATA_IS_IMAGE=0
EMIT_C=""
EMIT_JSON=""
# The release sequence baked into the compiled anchor (sra_sequence).  It is the
# anti-rollback value the kernel refuses to boot below (six_antirollback.c); it
# must equal the manifest's `sequence` for this release.
SEQUENCE=0

die() { echo "make-root-anchor: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
	--data-image) DATA_IS_IMAGE=1; shift;;
	--salt) SALT_HEX="$2"; shift 2;;
	--sequence) SEQUENCE="$2"; shift 2;;
	--size) SIZE="$2"; shift 2;;
	--makefs) MAKEFS="$2"; shift 2;;
	--emit-anchor-c) EMIT_C="$2"; shift 2;;
	--emit-anchor-json) EMIT_JSON="$2"; shift 2;;
	--) shift; break;;
	-*) die "unknown option $1";;
	*) break;;
	esac
done

[ $# -eq 2 ] || die "usage: make-root-anchor.sh [options] <source|image> <payload-out>"
SRC="$1"
OUT="$2"

[ ${#SALT_HEX} -eq 64 ] || die "salt must be 64 hex chars (32 bytes), got ${#SALT_HEX}"
case "$SALT_HEX" in *[!0-9a-fA-F]*) die "salt is not hex";; esac
case "$SEQUENCE" in ''|*[!0-9]*) die "sequence must be a non-negative integer";; esac

WORK="$(mktemp -d "${TMPDIR:-/tmp}/mkanchor.XXXXXX")"
OUT_TMP="$OUT.tmp.$$"
trap 'rm -rf "$WORK"; rm -f "$OUT_TMP"' EXIT HUP INT TERM

[ ! -e "$OUT" ] || die "output already exists: $OUT"
[ ! -e "$OUT_TMP" ] || die "temporary output already exists: $OUT_TMP"

# ---------------------------------------------------------------------------
# 1. Obtain the UFS data image.
# ---------------------------------------------------------------------------
DATA="$WORK/data.img"
if [ "$DATA_IS_IMAGE" -eq 1 ]; then
	[ -f "$SRC" ] || die "data image $SRC not found"
	DATA=$(realpath "$SRC")
else
	[ -d "$SRC" ] || die "source directory $SRC not found"
	"$MAKEFS" -t ffs -s "$SIZE" -o version=2 "$DATA" "$SRC" >/dev/null \
	    || die "makefs failed"
fi

DATA_SIZE=$(wc -c < "$DATA")
[ $((DATA_SIZE % BLOCK)) -eq 0 ] || \
    die "data image size $DATA_SIZE is not a multiple of $BLOCK"
DATA_BLOCKS=$((DATA_SIZE / BLOCK))
[ "$DATA_BLOCKS" -gt 0 ] || die "empty data image"

# ---------------------------------------------------------------------------
# 2. Build the Merkle tree with veritysetup (superblock + tree, top-first).
# ---------------------------------------------------------------------------
HASH="$WORK/hash.img"
VS_OUT="$WORK/vs.out"
veritysetup format "$DATA" "$HASH" \
	--data-block-size=$BLOCK --hash-block-size=$BLOCK \
	--salt="$SALT_HEX" --hash=sha256 >"$VS_OUT" 2>&1 \
	|| { cat "$VS_OUT" >&2; die "veritysetup format failed"; }

ROOT_HEX=$(awk '/Root hash:/ { print $NF }' "$VS_OUT")
[ ${#ROOT_HEX} -eq 64 ] || die "could not read a 32-byte root hash from veritysetup"
HASH_SIZE=$(wc -c < "$HASH")
[ $((HASH_SIZE % BLOCK)) -eq 0 ] || \
    die "hash device size $HASH_SIZE is not a multiple of $BLOCK"

# ---------------------------------------------------------------------------
# 3. Build the 512-byte anchor footer, little-endian.
#    Layout (offsets): 0 magic[8], 8 version u32, 12 data_block_size u32,
#    16 hash_block_size u32, 20 salt_len u32, 24 data_blocks u64,
#    32 salt[32], 64 root_hash[32], 96..512 zero.
# ---------------------------------------------------------------------------
# raw byte from a decimal value
byte() { printf "\\$(printf '%03o' "$1")"; }
# little-endian integer: $1=value $2=nbytes
emit_le() {
	v=$1; n=$2; i=0
	while [ "$i" -lt "$n" ]; do
		byte $((v & 255)); v=$((v >> 8)); i=$((i + 1))
	done
}
# hex string -> raw bytes
emit_hex() {
	h=$1; i=0; len=${#h}
	while [ "$i" -lt "$len" ]; do
		byte $((0x$(printf '%s' "$h" | cut -c$((i+1))-$((i+2))))); i=$((i + 2))
	done
}

FOOTER="$WORK/footer.bin"
{
	printf '%s' "$MAGIC"; byte 0                    # magic[8]
	emit_le "$VERSION" 4                            # version
	emit_le "$BLOCK" 4                              # data_block_size
	emit_le "$BLOCK" 4                              # hash_block_size
	emit_le 32 4                                    # salt_len
	emit_le "$DATA_BLOCKS" 8                        # data_blocks
	emit_hex "$SALT_HEX"                            # salt[32]
	emit_hex "$ROOT_HEX"                            # root_hash[32]
} > "$FOOTER"
# pad footer out to one sector
FLEN=$(wc -c < "$FOOTER")
[ "$FLEN" -le "$FOOTER_SECTOR" ] || die "footer overflowed a sector ($FLEN)"
dd if=/dev/zero bs=1 count=$((FOOTER_SECTOR - FLEN)) >> "$FOOTER" 2>/dev/null

# ---------------------------------------------------------------------------
# 4. Concatenate: data | hash | footer.
# ---------------------------------------------------------------------------
cp --reflink=auto --sparse=always "$DATA" "$OUT_TMP"
cat "$HASH" "$FOOTER" >> "$OUT_TMP"
mv "$OUT_TMP" "$OUT"
TOTAL=$(wc -c < "$OUT")

echo "make-root-anchor: wrote $OUT"
echo "  data_blocks      = $DATA_BLOCKS  ($DATA_SIZE bytes)"
echo "  hash region      = $HASH_SIZE bytes ($((HASH_SIZE / BLOCK)) blocks incl superblock)"
echo "  footer offset    = $((DATA_SIZE + HASH_SIZE))  (last $FOOTER_SECTOR bytes)"
echo "  total size       = $TOTAL bytes"
echo "  data_block_size  = $BLOCK"
echo "  hash_block_size  = $BLOCK"
echo "  salt             = $SALT_HEX"
echo "  root_hash        = $ROOT_HEX"

# ---------------------------------------------------------------------------
# 5. Optional: emit the compiled-in anchor for the kernel.
# ---------------------------------------------------------------------------
c_hex_array() {
	# $1 = hex string -> "0x.., 0x.., ..." (comma separated)
	h=$1; i=0; len=${#h}; sep=""
	while [ "$i" -lt "$len" ]; do
		printf '%s0x%s' "$sep" "$(printf '%s' "$h" | cut -c$((i+1))-$((i+2)))"
		sep=", "; i=$((i + 2))
	done
}

if [ -n "$EMIT_JSON" ]; then
	{
		printf '{\n'
		printf '  "magic": "%s",\n' "$MAGIC"
		printf '  "version": %d,\n' "$VERSION"
		printf '  "data_block_size": %d,\n' "$BLOCK"
		printf '  "hash_block_size": %d,\n' "$BLOCK"
		printf '  "salt_len": %d,\n' 32
		printf '  "data_blocks": %d,\n' "$DATA_BLOCKS"
		printf '  "salt": "%s",\n' "$SALT_HEX"
		printf '  "root_hash": "%s",\n' "$ROOT_HEX"
		printf '  "sequence": %d\n' "$SEQUENCE"
		printf '}\n'
	} > "$EMIT_JSON"
	echo "  wrote anchor JSON -> $EMIT_JSON"
fi

if [ -n "$EMIT_C" ]; then
	{
		echo "/*"
		echo " * Generated by tools/six/atom-loops/make-root-anchor.sh."
		echo " * The compiled-in trust anchor for the single-payload root provider."
		echo " * Editing this by hand defeats the point; regenerate it."
		echo " */"
		echo ""
		echo "#include <sys/param.h>"
		echo "#include <six/six_root_anchor.h>"
		echo ""
		echo "const struct six_root_anchor six_root_anchor = {"
		echo "	.sra_magic = SIX_ANCHOR_MAGIC,"
		echo "	.sra_version = SIX_ANCHOR_VERSION,"
		echo "	.sra_data_block_size = $BLOCK,"
		echo "	.sra_hash_block_size = $BLOCK,"
		echo "	.sra_salt_len = 32,"
		echo "	.sra_data_blocks = $DATA_BLOCKS,"
		echo "	.sra_salt = { $(c_hex_array "$SALT_HEX") },"
		echo "	.sra_root_hash = { $(c_hex_array "$ROOT_HEX") },"
		echo "	.sra_sequence = $SEQUENCE,"
		echo "};"
	} > "$EMIT_C"
	echo "  wrote anchor C   -> $EMIT_C"
fi

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
data_image=${1:-}
output_dir=${2:-}
sequence=${3:-}
allow_dirty=${SIX_ALLOW_DIRTY:-0}

if [ -z "$data_image" ] || [ -z "$output_dir" ] || [ -z "$sequence" ]; then
	echo "usage: $0 <ufs-data-image> <output-dir> <release-sequence>" >&2
	exit 2
fi
case "$sequence" in
	''|*[!0-9]*)
		echo "release sequence must be a positive integer" >&2
		exit 2
		;;
esac
case "$allow_dirty" in
	0|1)
		;;
	*)
		echo "SIX_ALLOW_DIRTY must be 0 or 1" >&2
		exit 2
		;;
esac
for command_name in df git python3 realpath sha256sum stat; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done
python3 - "$sequence" <<'PY'
import sys

value = int(sys.argv[1], 10)
if value <= 0 or value > (1 << 64) - 1:
    raise SystemExit("release sequence is outside the positive uint64 range")
PY
if [ ! -f "$data_image" ] || [ -L "$data_image" ]; then
	echo "the UFS data image must be a regular non-symlink file" >&2
	exit 1
fi
data_image=$(realpath "$data_image")
case "$data_image" in
	*[![:graph:]]*)
		echo "the UFS data image path must not contain whitespace" >&2
		exit 2
		;;
esac
if [ -e "$output_dir" ]; then
	echo "output directory already exists: $output_dir" >&2
	exit 1
fi

data_size=$(stat -Lc %s "$data_image")
if [ "$data_size" -eq 0 ] || [ $((data_size % 4096)) -ne 0 ]; then
	echo "the UFS data image must be a non-empty multiple of 4096 bytes" >&2
	exit 1
fi
available_kb=$(df -Pk "$(dirname "$output_dir")" | awk 'NR == 2 { print $4 }')
free_floor_gib=${SIX_FREE_FLOOR_GIB:-20}
case "$free_floor_gib" in
	''|*[!0-9]*)
		echo "invalid free-space floor: $free_floor_gib" >&2
		exit 2
		;;
esac
minimum_kb=$((free_floor_gib * 1024 * 1024))
payload_budget_kb=$((data_size / 1024 + 128 * 1024))
if [ "$available_kb" -lt $((minimum_kb + payload_budget_kb)) ]; then
	echo "insufficient space to preserve the ${free_floor_gib} GiB SIX reserve" >&2
	exit 1
fi

source_dirty=0
if [ -n "$(git -C "$root" status --porcelain --untracked-files=normal)" ]; then
	source_dirty=1
	if [ "$allow_dirty" -eq 0 ]; then
		echo "the SIX source tree is not clean" >&2
		exit 1
	fi
fi
source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse HEAD^{tree})
data_sha256=$(sha256sum "$data_image" | awk '{ print $1 }')
data_identity=$(stat -Lc '%d:%i:%s:%Y' "$data_image")
salt=${SIX_ROOT_SALT:-$(printf 'SIX-ROOT-SALT-v1\n%s\n%s\n' \
    "$data_sha256" "$sequence" | sha256sum | awk '{ print $1 }')}
case "$salt" in
	????????????????????????????????????????????????????????????????)
		;;
	*)
		echo "SIX_ROOT_SALT must contain exactly 64 hexadecimal characters" >&2
		exit 2
		;;
esac
case "$salt" in
	*[!0-9a-fA-F]*)
		echo "SIX_ROOT_SALT is not hexadecimal" >&2
		exit 2
		;;
esac

mkdir "$output_dir"
payload=$output_dir/six-root.payload
anchor_c=$output_dir/six-root-anchor.c
anchor_json=$output_dir/six-root-anchor.json
"$root/tools/six/atom-loops/make-root-anchor.sh" --data-image \
    --salt "$salt" --sequence "$sequence" \
    --emit-anchor-json "$anchor_json" "$data_image" "$payload"
python3 "$root/tools/six/atom-loops/verify-root-anchor.py" \
    --anchor "$anchor_json" --emit-anchor-c "$anchor_c" \
    "$payload" release-root \
    > "$output_dir/verification.log"

if [ "$(stat -Lc '%d:%i:%s:%Y' "$data_image")" != "$data_identity" ]; then
	echo "the UFS data image changed while the trust payload was built" >&2
	exit 1
fi

manifest=$output_dir/root-trust.manifest
{
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf 'source_dirty=%s\n' "$source_dirty"
	printf 'release_sequence=%s\n' "$sequence"
	printf 'salt=%s\n' "$salt"
	printf 'data_size=%s\n' "$data_size"
	printf 'data_sha256=%s\n' "$data_sha256"
	printf 'payload_size=%s\n' "$(stat -Lc %s "$payload")"
	printf 'payload_sha256=%s\n' \
	    "$(sha256sum "$payload" | awk '{ print $1 }')"
	printf 'anchor_c_sha256=%s\n' \
	    "$(sha256sum "$anchor_c" | awk '{ print $1 }')"
	printf 'anchor_json_sha256=%s\n' \
	    "$(sha256sum "$anchor_json" | awk '{ print $1 }')"
	printf 'builder_sha256=%s\n' \
	    "$(sha256sum "$root/tools/six/atom-loops/make-root-anchor.sh" | awk '{ print $1 }')"
	printf 'verifier_sha256=%s\n' \
	    "$(sha256sum "$root/tools/six/atom-loops/verify-root-anchor.py" | awk '{ print $1 }')"
} > "$manifest"

(
	cd "$output_dir"
	sha256sum root-trust.manifest six-root-anchor.c \
	    six-root-anchor.json six-root.payload verification.log \
	    > artifacts.sha256
)
available_kb=$(df -Pk "$output_dir" | awk 'NR == 2 { print $4 }')
if [ "$available_kb" -lt "$minimum_kb" ]; then
	echo "the root trust build crossed the ${free_floor_gib} GiB free-space floor" >&2
	exit 1
fi

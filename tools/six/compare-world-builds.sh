#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
machine=${1:-}
left_run=${2:-}
right_run=${3:-}

case "$machine" in
	amd64|arm64)
		;;
	*)
		echo "usage: $0 <amd64|arm64> <left-run> <right-run>" >&2
		exit 2
		;;
esac

for run_id in "$left_run" "$right_run"; do
	case "$run_id" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid run ID: $run_id" >&2
		exit 2
		;;
	esac
done

if [ "$left_run" = "$right_run" ]; then
	echo "independent run IDs are required" >&2
	exit 2
fi

obj_base=${SIX_OBJROOT:-$root/../six-obj/world}
allow_dirty=${SIX_ALLOW_DIRTY:-0}
case "$allow_dirty" in
	0|1)
		;;
	*)
		echo "SIX_ALLOW_DIRTY must be 0 or 1" >&2
		exit 2
		;;
esac
left=$obj_base/$machine/$left_run
right=$obj_base/$machine/$right_run
left_stage=$left/stage
right_stage=$right/stage

for build in "$left" "$right"; do
	if [ ! -f "$build/six-world-build.manifest" ]; then
		echo "missing world manifest: $build/six-world-build.manifest" >&2
		exit 1
	fi
	if ! grep -qx 'stage=1' "$build/six-world-build.manifest"; then
		echo "world manifest does not record a completed stage: $build" >&2
		exit 1
	fi
	if [ "$allow_dirty" -eq 0 ] &&
	    ! grep -qx 'incremental=0' "$build/six-world-build.manifest"; then
		echo "world manifest is not from a clean object tree: $build" >&2
		exit 1
	fi
	if [ "$allow_dirty" -eq 0 ] &&
	    ! grep -qx 'source_dirty=0' "$build/six-world-build.manifest"; then
		echo "world manifest is not bound to a clean source tree: $build" >&2
		exit 1
	fi
	for artifact in METALOG bin/sh usr/bin/clang; do
		if [ ! -f "$build/stage/$artifact" ]; then
			echo "missing staged world artifact: $build/stage/$artifact" >&2
			exit 1
		fi
	done
done

if [ "$left_stage" -ef "$right_stage" ]; then
	echo "stage directories resolve to the same tree" >&2
	exit 2
fi

if ! cmp -s "$left/six-world-build.manifest" \
    "$right/six-world-build.manifest"; then
	echo "world build manifests differ" >&2
	diff -u "$left/six-world-build.manifest" \
		"$right/six-world-build.manifest" >&2 || true
	exit 1
fi

tmp_dir=$(mktemp -d "$obj_base/.compare-world.XXXXXX")
trap 'rm -rf -- "$tmp_dir"' EXIT HUP INT TERM

left_device=$(stat -c '%d' "$left_stage")
right_device=$(stat -c '%d' "$right_stage")
if [ "$left_device" = "$right_device" ]; then
	(
		cd "$left_stage"
		find . -xdev -type f -printf '%D:%i\n' | LC_ALL=C sort -u
	) > "$tmp_dir/left.inodes"
	(
		cd "$right_stage"
		find . -xdev -type f -printf '%D:%i\n' | LC_ALL=C sort -u
	) > "$tmp_dir/right.inodes"
	if comm -12 "$tmp_dir/left.inodes" "$tmp_dir/right.inodes" |
	    grep -q .; then
		echo "stage directories share regular-file inodes" >&2
		exit 1
	fi
fi

write_inventory()
{
	tree=$1
	prefix=$2
	(
		cd "$tree"
		find . -xdev -type f ! -path './METALOG' -printf '%P\n' |
			LC_ALL=C sort > "$tmp_dir/$prefix.files"
		find . -xdev -type f ! -path './METALOG' -print0 |
			LC_ALL=C sort -z | xargs -0r sha256sum --zero \
			> "$tmp_dir/$prefix.sha256"
		find . -xdev -type l -printf '%P\t%l\n' |
			LC_ALL=C sort > "$tmp_dir/$prefix.links"
		find . -xdev -type d -printf '%P\n' |
			LC_ALL=C sort > "$tmp_dir/$prefix.dirs"
		find . -xdev \( -type f -o -type l -o -type d \) \
			-printf '%m\t%y\t%P\n' |
			LC_ALL=C sort > "$tmp_dir/$prefix.modes"
		find . -xdev ! -type f ! -type l ! -type d -printf '%y\t%P\n' |
			LC_ALL=C sort > "$tmp_dir/$prefix.special"
		LC_ALL=C sort METALOG > "$tmp_dir/$prefix.metalog"
		find . -xdev -type f -links +1 -printf '%i\t%P\n' |
			LC_ALL=C sort -n -k1,1 -k2,2 |
			awk -F '\t' '
				NR == 1 { inode = $1; paths = $2; count = 1; next }
				$1 == inode { paths = paths "|" $2; count++; next }
				{
					if (count > 1) print paths
					inode = $1; paths = $2; count = 1
				}
				END { if (count > 1) print paths }
			' | LC_ALL=C sort > "$tmp_dir/$prefix.hardlinks"
	)
}

write_inventory "$left_stage" left
write_inventory "$right_stage" right

if [ -s "$tmp_dir/left.special" ] || [ -s "$tmp_dir/right.special" ]; then
	echo "staged worlds contain unsupported special files" >&2
	exit 1
fi

for inventory in files sha256 links dirs modes hardlinks metalog; do
	if ! cmp -s "$tmp_dir/left.$inventory" \
	    "$tmp_dir/right.$inventory"; then
		echo "staged world $inventory differ" >&2
		if [ "$inventory" = sha256 ]; then
			while IFS= read -r relative; do
				if ! cmp -s "$left_stage/$relative" \
				    "$right_stage/$relative"; then
					echo "first differing file: $relative" >&2
					sha256sum "$left_stage/$relative" \
						"$right_stage/$relative" >&2
					break
				fi
			done < "$tmp_dir/left.files"
		fi
		diff -u "$tmp_dir/left.$inventory" \
			"$tmp_dir/right.$inventory" >&2 || true
		exit 1
	fi
done

file_count=$(wc -l < "$tmp_dir/left.files" | tr -d ' ')
link_count=$(wc -l < "$tmp_dir/left.links" | tr -d ' ')
directory_count=$(wc -l < "$tmp_dir/left.dirs" | tr -d ' ')
world_digest=$(sha256sum "$tmp_dir/left.sha256" | awk '{ print $1 }')
metadata_digest=$(sha256sum "$tmp_dir/left.metalog" | awk '{ print $1 }')

printf 'files\t%s\n' "$file_count"
printf 'links\t%s\n' "$link_count"
printf 'directories\t%s\n' "$directory_count"
printf 'world\t%s\n' "$world_digest"
printf 'metadata\t%s\n' "$metadata_digest"
if [ "$allow_dirty" -eq 1 ]; then
	printf 'diagnostic-match\t%s\t%s\n' "$left_run" "$right_run"
else
	printf 'reproducible\t%s\t%s\n' "$left_run" "$right_run"
fi

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Compile individual SIX kernel objects for one architecture.
#
# This is a source and object gate, not a kernel build: it produces object
# files for the named sources only, so it can run inside the space budget that
# forbids a full buildkernel.  It never proves link, boot, or runtime
# behaviour.
#
set -eu

usage()
{
	echo "usage: $0 [amd64|arm64] source.c [source.c ...]" >&2
	exit 2
}

if [ "$#" -lt 2 ]; then
	usage
fi

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
machine=$1
shift

case "$machine" in
	amd64)
		triple=x86_64-unknown-freebsd15
		cpuarch=amd64
		;;
	arm64)
		triple=aarch64-unknown-freebsd15
		cpuarch=arm64
		;;
	*)
		usage
		;;
esac

cc=${SIX_OBJECT_CC:-clang}
nm=${SIX_OBJECT_NM:-llvm-nm}
readelf=${SIX_OBJECT_READELF:-readelf}
awk_command=${SIX_OBJECT_AWK:-awk}
for tool in "$cc" "$nm" "$readelf" "$awk_command"; do
	command -v "$tool" >/dev/null 2>&1 || {
		echo "missing build tool: $tool" >&2
		exit 1
	}
done
if ! "$cc" --target="$triple" -E -x c /dev/null -o /dev/null 2>/dev/null; then
	echo "compiler cannot target $triple: $cc" >&2
	exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/six-kernel-objects.XXXXXX")
cleanup()
{
	rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

free_floor_gib=${SIX_FREE_FLOOR_GIB:-20}
case "$free_floor_gib" in
	''|*[!0-9]*)
		echo "invalid free-space floor: $free_floor_gib" >&2
		exit 2
		;;
esac
minimum_kb=$((free_floor_gib * 1024 * 1024))
available_kb=$(df -Pk "$work" | awk 'NR == 2 { print $4 }')
if [ "$available_kb" -lt "$minimum_kb" ]; then
	echo "the SIX object gate crossed the ${free_floor_gib} GiB free-space floor" >&2
	exit 1
fi

ln -s "$root/sys/$cpuarch/include" "$work/machine"
if [ "$machine" = amd64 ]; then
	ln -s "$root/sys/x86/include" "$work/x86"
fi

# config(8) writes one header per declared option.  The gate declares them all
# as empty so that every option defaults to off, then turns on exactly the
# options the SIX kernel configuration selects for these sources.  An option
# line names its header explicitly (opt_foo.h) or, when it omits one, config(8)
# writes it to opt_<lowercased-option>.h; the gate synthesizes both forms.
"$awk_command" '
/^[[:space:]]*#/ { next }
NF == 0 { next }
{
	header = ""
	for (i = 1; i <= NF; i++)
		if ($i ~ /^opt_[a-z0-9_]+\.h$/)
			header = $i
	if (header == "")
		header = "opt_" tolower($1) ".h"
	print header
}' "$root/sys/conf/options" "$root/sys/conf/options.$cpuarch" |
    sort -u |
    while IFS= read -r header; do
	: > "$work/$header"
    done

: > "$work/opt_global.h"
if [ "$machine" = amd64 ]; then
	printf '%s\n' '#define COMPAT_LINUX 1' > "$work/opt_global.h"
fi
cat > "$work/opt_six.h" <<'EOF'
#define SIX 1
#define SIX_MTS 1
#define SIX_TPM 1
#define SIX_DEVELOPMENT_NATIVE 1
EOF
cat > "$work/opt_mac.h" <<'EOF'
#define MAC 1
EOF

includes="-nostdinc -I$work -I$root/sys -I$root/sys/contrib/ck/include"
warnings="-Wall -Wredundant-decls -Wnested-externs -Wstrict-prototypes
    -Wmissing-prototypes -Wpointer-arith -Wcast-qual -Wundef
    -Wno-pointer-sign -Wmissing-include-dirs -Wno-unknown-pragmas -Werror"
# shellcheck disable=SC2086
base="--target=$triple -O2 -pipe -fno-strict-aliasing -std=gnu99 $includes
    -D_KERNEL -DHAVE_KERNEL_OPTION_HEADERS -include opt_global.h -fno-common
    -ffreestanding -fwrapv"

# offset.inc and vnode_if.h are generated exactly as sys/conf/kern.post.mk
# generates them.
# shellcheck disable=SC2086
"$cc" $base -c -fcommon -DGENOFFSET -o "$work/genoffset.o" \
    "$root/sys/kern/genoffset.c" 2>/dev/null
NM="$nm" sh "$root/sys/kern/genoffset.sh" "$work/genoffset.o" \
    > "$work/offset.inc"
for mode in -q -p -h; do
	(cd "$work" && "$awk_command" -f "$root/sys/tools/vnode_if.awk" \
	    "$root/sys/kern/vnode_if.src" "$mode")
done

status=0
for pass in default invariants; do
	case "$pass" in
		default)
			extra=
			;;
		invariants)
			extra='-DINVARIANTS -DINVARIANT_SUPPORT'
			;;
	esac
	for options in without with; do
		layout_options=
		if [ "$options" = with ]; then
			layout_options=-DSIX_LAYOUT_WITH_OPTIONS
		fi
		object=$work/layout-$options.o
		# shellcheck disable=SC2086
		"$cc" $base $warnings $extra $layout_options -c -o "$object" \
		    "$root/tools/six/kernel-layout.c"
		"$readelf" -x .rodata "$object" > "$work/layout-$options.txt"
		if ! grep -q '0x00000000' "$work/layout-$options.txt"; then
			echo "missing kernel layout data: $object" >&2
			exit 1
		fi
	done
	if ! cmp -s "$work/layout-without.txt" "$work/layout-with.txt"; then
		printf 'SIX_KERNEL_LAYOUT_FAIL machine=%s pass=%s\n' \
		    "$machine" "$pass" >&2
		diff -u "$work/layout-without.txt" "$work/layout-with.txt" >&2 || :
		exit 1
	fi
	printf 'SIX_KERNEL_LAYOUT_OK machine=%s pass=%s optional_headers=consistent\n' \
	    "$machine" "$pass"
done

for source in "$@"; do
	if [ ! -f "$source" ]; then
		echo "missing source: $source" >&2
		exit 1
	fi
	object=$work/$(basename "$source" .c).o
	for pass in default invariants; do
		case "$pass" in
			default)
				extra=
				;;
			invariants)
				extra='-DINVARIANTS -DINVARIANT_SUPPORT'
				;;
		esac
		# shellcheck disable=SC2086
		if "$cc" $base $warnings $extra -c -o "$object" "$source"; then
			printf 'SIX_OBJECT_OK machine=%s pass=%s source=%s\n' \
			    "$machine" "$pass" "$source"
		else
			printf 'SIX_OBJECT_FAIL machine=%s pass=%s source=%s\n' \
			    "$machine" "$pass" "$source"
			status=1
		fi
	done
done

if [ "$status" -ne 0 ]; then
	exit "$status"
fi
printf 'SIX_OBJECT_GATE_OK machine=%s objects=%s passes=2\n' "$machine" "$#"

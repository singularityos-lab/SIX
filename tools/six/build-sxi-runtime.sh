#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

# Symbol of the untrusted-input CBOR parser that every .sxi manifest is
# decoded through. The sanitizer gate asserts this specific translation unit
# is instrumented, not merely that the linked binary pulls in the runtime.
SXI_PARSER_SYMBOL=${SXI_PARSER_SYMBOL:-sxi_v1_decode}

# verify_sanitized <binary>
#
# Refuse to publish a sanitized runtime whose parser was not actually built
# with address-sanitizer instrumentation. Confirming the binary merely links
# the ASan runtime is not enough: a split build that sanitizes only the CLI
# wrapper still links the runtime while shipping an uninstrumented parser.
# The gate therefore disassembles the parser symbol itself and requires it to
# carry shadow-memory checks. An uninstrumented (or stripped) parser carries
# none and is rejected. Fail closed on any missing tool or symbol.
verify_sanitized()
{
	_bin=$1
	_objdump=${SIX_OBJDUMP:-objdump}
	_nm=${SIX_NM:-nm}

	if ! command -v "$_objdump" >/dev/null 2>&1; then
		echo "verify_sanitized: missing objdump ($_objdump)" >&2
		return 1
	fi
	if ! command -v "$_nm" >/dev/null 2>&1; then
		echo "verify_sanitized: missing nm ($_nm)" >&2
		return 1
	fi
	if ! "$_nm" "$_bin" 2>/dev/null | \
	    grep -Eq '__asan_init|asan[._]module_ctor'; then
		echo "verify_sanitized: $_bin carries no address-sanitizer" \
		    "runtime" >&2
		return 1
	fi
	_markers=$("$_objdump" -d "--disassemble=$SXI_PARSER_SYMBOL" "$_bin" \
	    2>/dev/null | grep -Ec '0x7fff8000|__asan' || true)
	if [ "${_markers:-0}" -lt 1 ]; then
		echo "verify_sanitized: parser $SXI_PARSER_SYMBOL carries no" \
		    "address-sanitizer shadow checks in $_bin" >&2
		echo "verify_sanitized: refusing split or uninstrumented" \
		    "build" >&2
		return 1
	fi
	printf 'verify_sanitized: %s parser %s instrumented (markers=%s)\n' \
	    "$_bin" "$SXI_PARSER_SYMBOL" "$_markers"
	return 0
}

# Allow the mutation test to source this script for verify_sanitized alone,
# without triggering a build.
if [ "${SXI_RUNTIME_SOURCE_ONLY:-0}" = 1 ]; then
	return 0
fi

if [ "$#" -ne 1 ]; then
	echo "usage: $0 output-binary" >&2
	exit 2
fi

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
output=$1
output_parent=$(dirname "$output")
cc=${SIX_HOST_CC:-cc}
source=$root/tools/six/sxi/sxi-v1.c
inspect=$root/tools/six/sxi/sxi-inspect.c
staging=

for input in "$source" "$inspect" "$root/tools/six/sxi/sxi-v1.h"; do
	if [ ! -f "$input" ]; then
		echo "missing SXI runtime input: $input" >&2
		exit 1
	fi
done
if [ ! -d "$output_parent" ]; then
	echo "SXI runtime output parent does not exist: $output_parent" >&2
	exit 1
fi
if [ -e "$output" ]; then
	echo "SXI runtime output already exists: $output" >&2
	exit 1
fi
command -v "$cc" >/dev/null 2>&1 || {
	echo "missing C compiler: $cc" >&2
	exit 1
}

staging=$(mktemp "$output_parent/.sxi-inspect.XXXXXX")
cleanup()
{
	if [ -n "$staging" ] && [ -e "$staging" ]; then
		rm -f "$staging"
	fi
}
trap cleanup EXIT HUP INT TERM

if [ "${SIX_SXI_SANITIZE:-0}" = 1 ]; then
	"$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -Wpedantic \
	    -fno-omit-frame-pointer -fsanitize=address,undefined \
	    "$source" "$inspect" -lcrypto -o "$staging"
	if ! verify_sanitized "$staging"; then
		echo "build-sxi-runtime: sanitizer verification failed" >&2
		exit 1
	fi
else
	"$cc" -std=c11 -O2 -g -Wall -Wextra -Werror -Wpedantic \
	    "$source" "$inspect" -lcrypto -o "$staging"
fi
chmod 0555 "$staging"
mv "$staging" "$output"
staging=
printf 'SXI runtime built: %s\n' "$output"

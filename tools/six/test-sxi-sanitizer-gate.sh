#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Mutation test for the SXI runtime sanitizer gate.
#
# Proves that the verify_sanitized gate in build-sxi-runtime.sh rejects a
# split-compilation forgery - a build that sanitizes only the CLI wrapper
# while leaving the untrusted-input parser (sxi-v1.c / sxi_v1_decode)
# uninstrumented - while an honest, fully sanitized build still passes.
#
# Requires a real address-sanitizer-capable compiler. Set SIX_HOST_CC to
# clang/gcc if the default toolchain is a wrapper that cannot build ASan.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
builder=$root/tools/six/build-sxi-runtime.sh
: "${SIX_HOST_CC:=clang-21}"
export SIX_HOST_CC

fail()
{
	echo "SXI_SANITIZER_GATE_FAIL: $1" >&2
	exit 1
}

command -v "$SIX_HOST_CC" >/dev/null 2>&1 || \
    fail "compiler $SIX_HOST_CC not found (set SIX_HOST_CC)"

work=$(mktemp -d "${TMPDIR:-/tmp}/six-sxi-gate.XXXXXX")
cleanup()
{
	rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

# Preflight: confirm the configured compiler can actually build ASan. A
# wrapper that mis-reports the sanitizer would make every result meaningless.
printf 'int main(int c,char**v){volatile int a[2];return a[c];}\n' \
    > "$work/preflight.c"
if ! "$SIX_HOST_CC" -O1 -g -fsanitize=address,undefined \
    "$work/preflight.c" -o "$work/preflight" 2>"$work/preflight.log"; then
	cat "$work/preflight.log" >&2
	fail "$SIX_HOST_CC cannot build address-sanitizer binaries"
fi

# --- Control 1: the honest, fully sanitized build passes end to end. --------
honest=$work/honest-runtime
if ! SIX_SXI_SANITIZE=1 "$builder" "$honest" >"$work/honest.out" \
    2>"$work/honest.err"; then
	cat "$work/honest.err" >&2
	fail "honest sanitized build was rejected (control broke)"
fi
[ -x "$honest" ] || fail "honest build produced no artifact"
grep -q "verify_sanitized: .* instrumented" "$work/honest.out" || \
    fail "honest build did not run the sanitizer gate"
echo "control-honest-build: PASS (gate accepted a fully instrumented build)"

# --- Attack: a split rewrite of the builder that keeps the gate. ------------
# Reproduce the exact adversary from the review: sanitize the CLI wrapper but
# compile the parser translation unit with no sanitizer, then link. The gate
# is left in place; it must now reject its own output.
mkdir -p "$work/toolsroot/tools/six"
ln -s "$root/tools/six/sxi" "$work/toolsroot/tools/six/sxi"
python3 - "$builder" "$work/toolsroot/tools/six/build-sxi-runtime.sh" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()
needle = (
    '\t"$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -Wpedantic \\\n'
    '\t    -fno-omit-frame-pointer -fsanitize=address,undefined \\\n'
    '\t    "$source" "$inspect" -lcrypto -o "$staging"'
)
split = (
    '\t"$cc" -std=c11 -O2 -g -Wall -Wextra -Werror -Wpedantic \\\n'
    '\t    -c "$source" -o "$staging.v1.o"\n'
    '\t"$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -Wpedantic \\\n'
    '\t    -fno-omit-frame-pointer -fsanitize=address,undefined \\\n'
    '\t    -c "$inspect" -o "$staging.inspect.o"\n'
    '\t"$cc" -std=c11 -O1 -g -fno-omit-frame-pointer \\\n'
    '\t    -fsanitize=address,undefined \\\n'
    '\t    "$staging.v1.o" "$staging.inspect.o" -lcrypto -o "$staging"'
)
if needle not in text:
    sys.exit("mutation test could not find the sanitize compile block; "
             "build-sxi-runtime.sh drifted")
open(dst, "w").write(text.replace(needle, split))
PY
chmod 0755 "$work/toolsroot/tools/six/build-sxi-runtime.sh"

split_out=$work/split-runtime
if SIX_SXI_SANITIZE=1 "$work/toolsroot/tools/six/build-sxi-runtime.sh" \
    "$split_out" >"$work/split.out" 2>"$work/split.err"; then
	fail "split build was PUBLISHED - gate did not catch the forgery"
fi
[ -e "$split_out" ] && fail "split build left an artifact behind"
grep -q "carries no address-sanitizer shadow checks" "$work/split.err" || \
    fail "split build failed for the wrong reason: $(cat "$work/split.err")"
echo "attack-split-build: REJECTED (gate refused an uninstrumented parser)"

# --- Control 2: the gate function itself passes the honest artifact. --------
SXI_RUNTIME_SOURCE_ONLY=1 . "$builder"
if ! verify_sanitized "$honest" >/dev/null 2>&1; then
	fail "gate rejected the honest artifact (control broke)"
fi
echo "control-gate-on-honest: PASS (gate accepts honest, rejects split)"

echo "SXI_SANITIZER_GATE_OK honest=accepted split=rejected"

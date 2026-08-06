#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
cc=${SIX_HOST_CC:-/usr/bin/clang}
readelf=${SIX_READELF:-/usr/bin/readelf}
amd64_toolbin=${SIX_AMD64_TOOLBIN:-}
arm64_toolbin=${SIX_ARM64_TOOLBIN:-}
work=$(mktemp -d "${TMPDIR:-/tmp}/six-compat-artifacts.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM

for input in "$cc" "$readelf" "$root/tools/six/sign-launch-manifest.sh" \
    "$root/tools/six/native-abi/compat-launch.c" \
    "$root/tools/six/native-abi/compat-freebsd.S"; do
	[ -e "$input" ] || {
		echo "missing compatibility artifact input: $input" >&2
		exit 1
	}
done
for command_name in awk chmod grep mkdir openssl sha256sum tr wc; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done
for toolbin in "$amd64_toolbin" "$arm64_toolbin"; do
	[ -n "$toolbin" ] && [ -x "$toolbin/ld" ] || {
		echo "set SIX_AMD64_TOOLBIN and SIX_ARM64_TOOLBIN" >&2
		exit 1
	}
done

build_target()
{
	arch=$1
	target=$2
	note=$3
	toolbin=$4
	out=$work/$arch
	mkdir "$out"
	"$cc" --target="$target" -B"$toolbin" -I"$root/sys" \
	    -I"${toolbin%/tmp/usr/bin}/sys/SIX" -nostdlib -static \
	    -Wl,--build-id=none -Wl,-e,_start -DSIX_AUTHORITY_START \
	    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
	    "$root/tools/six/native-abi/compat-launch.c" \
	    "$root/tools/six/native-abi/$note" \
	    -o "$out/native-compat-launch"
	"$cc" --target="$target" -B"$toolbin" -nostdlib -static \
	    -Wl,--build-id=none -Wl,-e,_start \
	    "$root/tools/six/native-abi/compat-freebsd.S" \
	    -o "$out/compat-freebsd-target"
	"$readelf" -h -l -n "$out/native-compat-launch" > \
	    "$out/native-compat-launch.readelf"
	"$readelf" -h -l "$out/compat-freebsd-target" > \
	    "$out/compat-freebsd-target.readelf"
	grep -q 'SIX' "$out/native-compat-launch.readelf"
	grep -q 'FreeBSD' "$out/compat-freebsd-target.readelf"
	if grep -q ' INTERP ' "$out/native-compat-launch.readelf" ||
	    grep -q ' INTERP ' "$out/compat-freebsd-target.readelf"; then
		echo "$arch compatibility artifact has an ELF interpreter" >&2
		exit 1
	fi
	sha256sum "$out/native-compat-launch" \
	    "$out/compat-freebsd-target" > "$out/artifacts.sha256"
}

build_target amd64 x86_64-unknown-freebsd15.1 amd64.S "$amd64_toolbin"
build_target arm64 aarch64-unknown-freebsd15.1 arm64.S "$arm64_toolbin"

key=$work/signing.key
cert=$work/signing.pem
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=SIX-test/ \
    -keyout "$key" -out "$cert" >/dev/null 2>&1
signed=$work/signed
"$root/tools/six/sign-launch-manifest.sh" \
    "$work/amd64/native-compat-launch" \
    /usr/local/libexec/six-native-root "$key" "$cert" "$signed" \
    compat-launch "$work/amd64/compat-freebsd-target" \
    /usr/local/libexec/six-compat-target >/dev/null
root_sha=$(sha256sum "$work/amd64/native-compat-launch" | \
    awk '{ print $1 }')
compat_sha=$(sha256sum "$work/amd64/compat-freebsd-target" | \
    awk '{ print $1 }')
grep -Fx "/usr/local/libexec/six-native-root sha256=$root_sha six_launch_root" \
    "$signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-compat-target sha256=$compat_sha six_compat_image" \
    "$signed/six.manifest" >/dev/null
test "$(wc -l < "$signed/six.manifest" | tr -d ' ')" = 2

printf '%s\n' \
    'SIX_S3_COMPAT_ARTIFACT_OK architectures=2 targets=2 manifest_entries=2'

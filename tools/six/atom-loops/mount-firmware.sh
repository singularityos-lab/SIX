#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Mount a signed Atom Loops firmware slot on SIX.

set -eu

usage()
{
	echo "usage: $0 bundle-dir bundle-name root-pub mountpoint" >&2
	exit 2
}

die()
{
	echo "$0: $*" >&2
	exit 1
}

[ "$#" -eq 4 ] || usage
dir=$1
bundle=$2
rootpub=$3
target=$4
case "$bundle" in
	""|*[!a-zA-Z0-9_-]*) usage ;;
esac
case "$target" in
	/*) ;;
	*) usage ;;
esac

image=$dir/firmware-active.img
tree=$dir/firmware-active.hash
provider=fw-$bundle

[ -f "$image" ] && [ -f "$tree" ] || die "missing active firmware image or hash tree"
[ -d "$target" ] || die "mountpoint must exist"
target=$(CDPATH='' cd "$target" && pwd -P) ||
	die "could not resolve mountpoint"

lock=$target.fw-attach
mkdir "$lock" || die "mountpoint is busy"
data_md=
hash_md=
attached=no

cleanup()
{
	status=$?
	trap - EXIT HUP INT TERM
	if [ "$attached" = yes ]; then
		gverity detach "verity/$provider" || status=1
	fi
	if [ -n "$hash_md" ]; then
		mdconfig -d -u "$hash_md" || status=1
	fi
	if [ -n "$data_md" ]; then
		mdconfig -d -u "$data_md" || status=1
	fi
	rmdir "$lock" || status=1
	exit "$status"
}

trap cleanup EXIT
trap 'exit 1' HUP INT TERM

[ ! -e "/dev/verity/$provider" ] || die "provider already exists"
roothash=$(fw-verify "$dir" active "$rootpub" "$bundle") ||
	die "firmware signature verification failed"
case "$roothash" in
	""|*[!a-fA-F0-9]*) die "invalid firmware root hash" ;;
esac
[ "${#roothash}" -eq 64 ] || die "invalid firmware root hash length"

data_md=$(mdconfig -a -t vnode -o readonly -f "$image") ||
	die "could not attach firmware image"
hash_md=$(mdconfig -a -t vnode -o readonly -f "$tree") ||
	die "could not attach firmware hash tree"
gverity attach -r "$roothash" -n "$provider" "$data_md" "$hash_md" ||
	die "firmware hash tree verification failed"
attached=yes
mount -t erofs -o ro,noexec,nosuid "/dev/verity/$provider" "$target" ||
	die "could not mount verified firmware"

trap - EXIT HUP INT TERM
rmdir "$lock"

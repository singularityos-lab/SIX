#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
abi=$root/sys/sys/six_abi.h
handle=$root/sys/six/six_handle.c
master=$root/sys/six/syscalls.master
native=$root/tools/six/native-abi/native-atom.c
flua=${SIX_FLUA:-}
generated=$(mktemp -d "${TMPDIR:-/tmp}/six-seal-syscalls.XXXXXX")
trap 'rm -rf "$generated"' EXIT HUP INT TERM

require_fixed()
{
	grep -F "$1" "$2" >/dev/null
}

require_fixed '#define	SIX_ABI_KERNEL_BUILD_ID		34' "$abi"
require_fixed \
    '#define	SIX_ABI_FEATURE_IMAGE_SEAL	0x0000000000000020' "$abi"
require_fixed '#define	SIX_OBJECT_SEAL			7' "$abi"
require_fixed \
    '#define	SIX_RIGHT_IMAGE_SEAL		0x0000000000000800' "$abi"
require_fixed \
    '#define	SIX_RIGHTS_IMAGE_ALL		0x0000000000021807' "$abi"
require_fixed \
    '#define	SIX_RIGHT_SEAL_CONSUME		0x0000000000008000' "$abi"
require_fixed \
    '#define	SIX_RIGHTS_SEAL_ALL		0x0000000000008007' "$abi"
require_fixed '#define	SIX_SEAL_INFO_SIZE		176' "$abi"

if [ -z "$flua" ]; then
	flua=$(command -v flua || true)
fi
if [ -z "$flua" ] || [ ! -x "$flua" ]; then
	echo "set SIX_FLUA to an executable FreeBSD flua" >&2
	exit 1
fi
mkdir -p "$generated/six" "$generated/sys"
cp "$master" "$root/sys/six/syscalls.conf" "$generated/six/"
(
	cd "$generated/six"
	"$flua" "$root/sys/tools/syscalls/main.lua" syscalls.master \
	    syscalls.conf
)
cmp "$generated/six/six_syscalls.c" "$root/sys/six/six_syscalls.c"
cmp "$generated/six/six_sysent.c" "$root/sys/six/six_sysent.c"
cmp "$generated/six/six_sysproto.h" "$root/sys/six/six_sysproto.h"
cmp "$generated/sys/six_syscall.h" "$root/sys/sys/six_syscall.h"

seal_syscalls=$(sed -n '/^16[[:space:]]/,/^}$/p; /^17[[:space:]]/,/^}$/p' \
    "$master")
test "$(printf '%s\n' "$seal_syscalls" | grep -c '^\(16\|17\)')" = 2
seal_parameters='(^|[^a-z])(fd|path|pathname|filename)([^a-z]|$)'
seal_parameters="$seal_parameters|char[[:space:]]*\*"
if printf '%s\n' "$seal_syscalls" |
    grep -Eiq "$seal_parameters"; then
	echo "seal syscall ABI exposes a pathname or file descriptor" >&2
	exit 1
fi

for field in so_seal_file_system so_seal_file_id \
    so_seal_file_generation so_seal_file_size so_seal_principal_id \
    so_seal_domain_id so_seal_domain_generation so_seal_policy_epoch \
    so_seal_digest_size so_seal_digest_type so_seal_digest; do
	require_fixed "$field" "$handle"
done
require_fixed 'mac_veriexec_get_fingerprint_status(vp) != FINGERPRINT_VALID' \
    "$handle"
require_fixed 'vp->v_writecount != 0' "$handle"
require_fixed 'table->sht_domain_generation !=' "$handle"
require_fixed 'table->sht_policy_epoch != object->so_seal_policy_epoch' \
    "$handle"
require_fixed 'memcmp(file_info->fingerprint, object->so_seal_digest,' \
    "$handle"
require_fixed 'six_handle_consume(table, image, SIX_RIGHT_IMAGE_SEAL,' \
    "$handle"
require_fixed 'six_handle_consume(table, seal, SIX_RIGHT_SEAL_CONSUME,' \
    "$handle"
require_fixed 'vrefact(vp);' "$handle"
seal_drop=$(sed -n '/^six_object_drop(/,/^}/p' "$handle" |
    sed -n '/if (object->so_type == SIX_OBJECT_IMAGE ||/,/vrele(object->so_image_vp);/p')
printf '%s\n' "$seal_drop" | grep -F 'object->so_type == SIX_OBJECT_SEAL ||' \
    >/dev/null
printf '%s\n' "$seal_drop" | grep -F 'vrele(object->so_image_vp);' >/dev/null
require_fixed 'object->so_seal_source_grant = source_grant;' "$handle"
require_fixed '*authorityp = authority;' "$handle"
require_fixed 'if (!six_seal_source_lock(object,' "$handle"
require_fixed '&consumption->ssc_source_authority)) {' "$handle"
require_fixed 'sx_sunlock(&consumption->ssc_source_authority->sa_lock);' \
    "$handle"
require_fixed 'six_handle_test_seal_handoff_revoke(void)' "$handle"
require_fixed 'six_handle_test_seal_handoff_copy);' "$handle"
require_fixed 'uap->info, copyout);' "$handle"
require_fixed 'six_handle_release(&consumed);' "$handle"
handoff_body=$(sed -n '/^six_seal_consume_handoff(/,/^}/p' "$handle")
handoff_line=$(printf '%s\n' "$handoff_body" |
    grep -n 'error = handoff(info, destination' | cut -d: -f1)
release_line=$(printf '%s\n' "$handoff_body" |
    grep -n 'six_seal_consumption_release(consumption);' | cut -d: -f1)
test -n "$handoff_line"
test -n "$release_line"
test "$handoff_line" -lt "$release_line"

require_fixed 'SIX_STATUS_WRONG_OBJECT' "$native"
require_fixed 'SIX_STATUS_RIGHTS_DENIED' "$native"
require_fixed 'SIX_STATUS_REVOKED' "$native"
require_fixed 'SIX_STATUS_STALE_HANDLE' "$native"
least_privilege=$(sed -n \
    '/if (six_handle_derive(&seal_handle,/,/six_exit(119);/p' "$native")
if printf '%s\n' "$least_privilege" | grep -F 'SIX_RIGHT_QUERY' >/dev/null; then
	echo "seal consumer test grants query rights" >&2
	exit 1
fi
test "$(printf '%s\n' "$least_privilege" |
    grep -c 'SIX_STATUS_RIGHTS_DENIED')" = 3
test "$(printf '%s\n' "$least_privilege" |
    grep -c 'six_seal_consume(&derived_seal_handle')" = 2
require_fixed 'six_handle_derive(&seal_handle, SIX_RIGHT_SEAL_CONSUME,' \
    "$native"
require_fixed 'six_image_seal(&restricted_image_handle, &seal_handle,' \
    "$native"
seal_test=$(sed -n '/^six_atom_seal_test(/,/^}/p' "$native")
test "$(printf '%s\n' "$seal_test" | grep -c 'SIX_STATUS_')" = 18
printf '%s\n' "$seal_test" | grep -F 'six_file_from_seal(&seal_handle,' \
    >/dev/null
printf '%s\n' "$seal_test" | grep -F 'six_file_read(&derived_file_handle,' \
    >/dev/null

printf '%s%s\n' \
    'SIX_ATOM_KERNEL_SEAL_SOURCE_OK syscalls=2 generated=4 ' \
    'identity=4 context=4 digest=1 lifetime=5 least=5 negative=18'

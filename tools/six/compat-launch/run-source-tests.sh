#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
abi=$root/sys/sys/six_abi.h
handle=$root/sys/six/six_handle.c
mac=$root/sys/security/mac_six/mac_six.c
master=$root/sys/six/syscalls.master
native_tests=$root/tools/six/build-native-abi-tests.sh
compat_root=$root/tools/six/native-abi/compat-launch.c
compat_target=$root/tools/six/native-abi/compat-freebsd.S
sdk=$root/tools/six/native-sdk/libsix.c
veriexec=$root/sys/security/mac_veriexec/mac_veriexec.h
veriexec_parser=$root/sys/security/mac_veriexec_parser/mac_veriexec_parser.c
flua=${SIX_FLUA:-}
generated=$(mktemp -d "${TMPDIR:-/tmp}/six-compat-syscalls.XXXXXX")
trap 'rm -rf "$generated"' EXIT HUP INT TERM

require_fixed()
{
	grep -F "$1" "$2" >/dev/null
}

require_fixed '#define	SIX_ABI_KERNEL_BUILD_ID		34' "$abi"
require_fixed \
    '#define	SIX_ABI_FEATURE_COMPAT_LAUNCH	0x0000000000000040' "$abi"
require_fixed '#define	SIX_OBJECT_COMPAT_TICKET	8' "$abi"
require_fixed \
    '#define	SIX_RIGHT_COMPAT_TICKET_CREATE	0x0000000000020000' "$abi"
require_fixed \
    '#define	SIX_RIGHT_COMPAT_LAUNCH		0x0000000000040000' "$abi"
require_fixed \
    '#define	SIX_RIGHTS_COMPAT_TICKET_ALL	0x0000000000040007' "$abi"
require_fixed \
    '#define	SIX_RIGHTS_COMPAT_IMAGE		0x0000000000020001' "$abi"
require_fixed \
    '#define	SIX_RIGHTS_IMAGE_ALL		0x0000000000021807' "$abi"
require_fixed '16	AUE_NULL	STD|CAPENABLED {' "$master"
require_fixed '17	AUE_NULL	STD|CAPENABLED {' "$master"
require_fixed '18	AUE_NULL	STD|CAPENABLED {' "$master"
require_fixed '19	AUE_NULL	STD|CAPENABLED {' "$master"
require_fixed '20	AUE_EXECVE	STD|CAPENABLED {' "$master"
require_fixed '#define	SIX_SYS_six_compat_image_admit	18' \
    "$root/sys/sys/six_syscall.h"
require_fixed '#define	SIX_SYS_six_compat_ticket_create	19' \
    "$root/sys/sys/six_syscall.h"
require_fixed '#define	SIX_SYS_six_compat_launch	20' \
    "$root/sys/sys/six_syscall.h"
require_fixed 'SIX_NOTE_FEATURES=0x8000000000000000' \
    "$native_tests"
require_fixed 'SIX_NOTE_MIN_BUILD_ID=0xffffffffffffffff' \
    "$native_tests"

if [ -z "$flua" ]; then
	flua=$(command -v flua || true)
fi
if [ -z "$flua" ] || [ ! -x "$flua" ]; then
	echo "set SIX_FLUA to an executable host flua" >&2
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

compat_syscalls=$(sed -n \
    '/^18[[:space:]]/,/^}$/p; /^19[[:space:]]/,/^}$/p; /^20[[:space:]]/,/^}$/p' \
    "$master")
test "$(printf '%s\n' "$compat_syscalls" |
    grep -c '^\(18\|19\|20\)[[:space:]]')" = 3
ticket_launch_syscalls=$(sed -n \
    '/^19[[:space:]]/,/^}$/p; /^20[[:space:]]/,/^}$/p' "$master")
compat_parameters='(^|[^a-z])(fd|path|pathname|filename)([^a-z]|$)'
compat_parameters="$compat_parameters|char[[:space:]]*\*"
if printf '%s\n' "$ticket_launch_syscalls" |
    grep -Eiq "$compat_parameters"; then
	echo "compatibility ticket or launch ABI exposes a path or descriptor" >&2
	exit 1
fi
require_fixed '_In_z_ const char *path' "$master"
require_fixed 'VERIEXEC_SIX_COMPAT_IMAGE (1<<7)' "$veriexec"
require_fixed '{"six_compat_image", VERIEXEC_SIX_COMPAT_IMAGE}' \
    "$veriexec_parser"
require_fixed 'six_compat_image_policy_check(struct thread *td,' "$handle"
require_fixed 'VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE' "$handle"
require_fixed '(flags & VERIEXEC_SIX_COMPAT_IMAGE) == 0' "$handle"
require_fixed 'SIX_RIGHTS_COMPAT_IMAGE, &image' "$handle"
compat_policy_body=$(sed -n '/^six_compat_image_policy_check(/,/^}/p' "$handle")
if ! printf '%s\n' "$compat_policy_body" | grep -Fq 'IO_NOMACCHECK);'; then
	echo "signed compatibility admission must read without an application grant" >&2
	exit 1
fi

for field in so_ticket_image so_ticket_principal so_ticket_domain \
    so_ticket_grant_set so_ticket_task_generation \
    so_ticket_domain_generation so_ticket_policy_epoch \
    so_ticket_personality so_ticket_authority_profile \
    so_ticket_confinement_flags so_ticket_consumed; do
	require_fixed "$field" "$handle"
done
require_fixed 'ticket->so_ticket_consumed = true;' "$handle"
require_fixed 'error = EALREADY;' "$handle"
require_fixed 'ticket->so_ticket_image->so_image_vp != imgp->vp' "$handle"
require_fixed 'mac_veriexec_get_fingerprint_status(vp) !=' "$handle"
require_fixed 'imgp->vp != NULL && imgp->textset &&' "$handle"
require_fixed \
    '(text_active ? vp->v_writecount >= 0 : vp->v_writecount != 0)' \
    "$handle"
test "$(printf '%s\n' "$compat_policy_body" | grep -Fc 'vp->v_writecount != 0')" = 1
compat_admission_bodies=$(sed -n \
    '/^sys_six_compat_image_admit(/,/^}/p; /^sys_six_compat_ticket_create(/,/^}/p' \
    "$handle")
test "$(printf '%s\n' "$compat_admission_bodies" | grep -Fc '&attr, false);')" = 2
test "$(grep -Fc '&attr, true) == 0' "$handle")" = 1
require_fixed 'personality != transition->stt_personality' "$handle"
require_fixed 'has_interp ||' "$handle"
require_fixed 'imgp->credential_setid' "$handle"
require_fixed 'imgp->interpreted' "$handle"
require_fixed 'six_handle_context_verify(transition->stt_previous,' "$handle"
require_fixed 'six_handle_compat_onexec_pre(struct proc *p,' "$handle"
require_fixed 'table->sht_authority_ceiling = 0;' "$handle"
require_fixed 'SIX_RIGHT_TASK_CLONE | SIX_RIGHT_COMPAT_LAUNCH |' "$handle"
require_fixed 'imgp->close_all_fds = true;' "$handle"
require_fixed 'six_handle_fork_check(struct thread *td)' "$handle"
require_fixed 'SIX_S3_COMPAT_NEGATIVE_OK replay=1 stale=10' "$handle"
require_fixed '(context->msc_confinement_flags & MAC_SIX_CONTEXT_COMPAT)' \
    "$mac"
require_fixed 'MAC_SIX_CONTEXT_COMPAT | MAC_SIX_CONTEXT_LAUNCH_ROOT' "$mac"
require_fixed 'six_compat_image_admit(compat_path, &compat_image,' \
    "$compat_root"
require_fixed 'if (uap->size != sizeof(desc))' "$handle"
require_fixed 'SIX_COMPAT_TICKET_DESC_SIZE));' "$compat_root"
require_fixed 'SIX_COMPAT_TICKET_DESC_SIZE, 0));' "$sdk"
require_fixed 'handle_info.shi_rights != SIX_RIGHTS_COMPAT_IMAGE' \
    "$compat_root"
require_fixed 'status = six_compat_launch();' "$compat_root"

compat_admit_body=$(sed -n '/^sys_six_compat_image_admit(/,/^}/p' "$handle")
admit_issuer=$(printf '%s\n' "$compat_admit_body" | grep -Fn \
    'six_compat_issuer_check(table);' | cut -d: -f1)
admit_guard=$(printf '%s\n' "$compat_admit_body" | grep -Fn \
    'mac_six_effect_guard_enter(table->sht_grant_set,' | cut -d: -f1)
admit_lookup=$(printf '%s\n' "$compat_admit_body" | grep -Fn \
    'NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF | NOMACCHECK | AUDITVNODE1,' | \
    cut -d: -f1)
admit_policy=$(printf '%s\n' "$compat_admit_body" | grep -Fn \
    'six_compat_image_policy_check(td, nd.ni_vp, &attr, false);' | \
    cut -d: -f1)
admit_install=$(printf '%s\n' "$compat_admit_body" | grep -Fn \
    'six_handle_install_object(table, object,' | cut -d: -f1)
test "$admit_issuer" -lt "$admit_guard"
test "$admit_guard" -lt "$admit_lookup"
test "$admit_lookup" -lt "$admit_policy"
test "$admit_policy" -lt "$admit_install"

compat_launch_body=$(sed -n '/^sys_six_compat_launch(/,/^}/p' "$handle")
ceiling_line=$(printf '%s\n' "$compat_launch_body" | grep -Fn \
    'six_rights_subset(SIX_RIGHT_COMPAT_LAUNCH,' | cut -d: -f1)
consume_line=$(printf '%s\n' "$compat_launch_body" | grep -Fn \
    'six_handle_consume(table, &ticket, SIX_RIGHT_COMPAT_LAUNCH,' | \
    cut -d: -f1)
test -n "$ceiling_line"
test -n "$consume_line"
test "$ceiling_line" -lt "$consume_line"
printf '%s\n' "$compat_launch_body" | \
    grep -F 'table->sht_authority_ceiling))' >/dev/null
printf '%s\n' "$compat_launch_body" | grep -F 'error = ENOTCAPABLE;' \
    >/dev/null
require_fixed 'cmpl	$9, %eax' "$compat_target"
require_fixed 'cmp	x0, #9' "$compat_target"

printf '%s%s\n' \
    'SIX_S3_COMPAT_LAUNCH_SOURCE_OK syscalls=3 generated=4 ' \
    'seal=2 binding=15 personality=3 negatives=19 ceiling=1 admission=veriexec'

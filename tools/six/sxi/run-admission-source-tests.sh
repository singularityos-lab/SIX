#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
abi=$root/sys/sys/six_abi.h
handle=$root/sys/six/six_handle.c
mac=$root/sys/security/mac_six/mac_six.c
master=$root/sys/six/syscalls.master
sdk=$root/tools/six/native-sdk/libsix.c
sdk_header=$root/tools/six/native-sdk/include/six/six.h
native_replace=$root/tools/six/native-abi/task-replace.c
signer=$root/tools/six/sign-launch-manifest.sh
sxi=$root/sys/six/six_sxi_launch.c
veriexec=$root/sys/security/mac_veriexec/mac_veriexec.h
veriexec_parser=$root/sys/security/mac_veriexec_parser/mac_veriexec_parser.c
importer=$root/tools/six/sxi/sxi-import.c
builder=$root/tools/six/sxi/build-admission.py
lua=${SIX_LUA:-}
generated=$(mktemp -d "${TMPDIR:-/tmp}/six-sxi-syscalls.XXXXXX")
cleanup()
{
	status=$?
	rm -rf "$generated"
	exit "$status"
}
trap cleanup EXIT HUP INT TERM

require_fixed()
{
	grep -F "$1" "$2" >/dev/null
}

require_fixed '#define	SIX_ABI_KERNEL_BUILD_ID		34' "$abi"
require_fixed \
    '#define	SIX_ABI_FEATURE_SXI_LAUNCH	0x0000000000000080' "$abi"
require_fixed '#define	SIX_OBJECT_SXI_IMAGE		9' "$abi"
require_fixed '#define	SIX_RIGHT_SXI_LAUNCH		0x0000000000080000' "$abi"
require_fixed '#define	SIX_RIGHTS_SXI_IMAGE		0x0000000000081007' "$abi"
require_fixed '#define	SIX_SXI_ADMIT_DESC_SIZE		3552' "$abi"
require_fixed '#define	SIX_SXI_CONTROL_SIZE_MAX	262144' "$abi"
require_fixed '21	AUE_NULL	STD|CAPENABLED {' "$master"
require_fixed '#define	SIX_SYS_six_sxi_image_admit	21' \
    "$root/sys/sys/six_syscall.h"
require_fixed '#define	SIX_SDK_VERSION_MINOR	28' "$sdk_header"
sxi_syscall=$(sed -n '/^21[[:space:]]/,/^}$/p' "$master")
printf '%s\n' "$sxi_syscall" | grep -F '_In_z_ const char *admission_path' \
    >/dev/null
if printf '%s\n' "$sxi_syscall" | grep -F 'six_sxi_admit_desc *' >/dev/null; then
	echo "SXI admission metadata remains caller supplied" >&2
	exit 1
fi

if grep -R -F 'SIX_TASK_REPLACE_FLAG_SXI_LAUNCH' "$root/sys" \
    "$root/tools/six/native-abi" "$root/tools/six/native-sdk" >/dev/null; then
	echo "SXI launch remains selectable by a task-replace caller flag" >&2
	exit 1
fi
require_fixed 'replace_desc.str_flags = 1;' "$native_replace"

if [ -z "$lua" ]; then
	lua=$(command -v lua || command -v flua || true)
fi
if [ -z "$lua" ] || [ ! -x "$lua" ]; then
	echo "set SIX_LUA to an executable Lua interpreter" >&2
	exit 1
fi
mkdir -p "$generated/six" "$generated/sys"
cp "$master" "$root/sys/six/syscalls.conf" "$generated/six/"
(
	cd "$generated/six"
	"$lua" "$root/sys/tools/syscalls/main.lua" syscalls.master \
	    syscalls.conf
)
cmp "$generated/six/six_syscalls.c" "$root/sys/six/six_syscalls.c"
cmp "$generated/six/six_sysent.c" "$root/sys/six/six_sysent.c"
cmp "$generated/six/six_sysproto.h" "$root/sys/six/six_sysproto.h"
cmp "$generated/sys/six_syscall.h" "$root/sys/sys/six_syscall.h"

require_fixed 'uint32_t flags;' "$veriexec"
require_fixed '#define VERIEXEC_SIX_SXI_MANIFEST (1<<9)' "$veriexec"
require_fixed '#define VERIEXEC_SIX_SXI_PUBLISHER (1<<10)' "$veriexec"
require_fixed '#define VERIEXEC_SIX_SXI_ADMISSION (1<<11)' "$veriexec"
require_fixed '{"six_sxi_manifest", VERIEXEC_SIX_SXI_MANIFEST}' \
    "$veriexec_parser"
require_fixed '{"six_sxi_publisher", VERIEXEC_SIX_SXI_PUBLISHER}' \
    "$veriexec_parser"
require_fixed '{"six_sxi_admission", VERIEXEC_SIX_SXI_ADMISSION}' \
    "$veriexec_parser"

for field in so_sxi_admission_vp so_sxi_manifest_vp so_sxi_publisher_vp \
    so_sxi_release_sequence so_sxi_policy_epoch so_sxi_trust_epoch \
    so_sxi_architecture so_sxi_personality so_sxi_abi_epoch \
    so_sxi_requested_grants so_sxi_application_id so_sxi_admission_digest \
    so_sxi_entry_digest so_sxi_manifest_digest so_sxi_publisher_digest \
    so_sxi_release_id; do
	require_fixed "$field" "$handle"
done
require_fixed 'object->so_type = SIX_OBJECT_SXI_IMAGE;' "$handle"
require_fixed 'transition->stt_sxi_launch =' "$handle"
require_fixed 'consumed.sch_object->so_type == SIX_OBJECT_SXI_IMAGE;' "$handle"
require_fixed 'transition->stt_effect_authority->sa_object->so_image_vp !=' \
    "$handle"
require_fixed 'table->sht_authority_ceiling = 0;' "$handle"
require_fixed 'table->sht_kernel_launch_root = false;' "$handle"
require_fixed 'child->sht_kernel_launch_root = false;' "$handle"
require_fixed 'child->sht_authority_ceiling = SIX_RIGHT_TASK_REPLACE |' \
    "$handle"
require_fixed 'proc_set_cred(child, child_cred);' "$handle"
require_fixed 'mac_six_cred_bind_guarded(child_cred,' "$handle"
require_fixed 'six_sxi_image_policy_check(td, consumed.sch_object,' "$handle"
require_fixed 'SIX_SXI_LAUNCH_OK generation=%ju' "$handle"
require_fixed 'six_sxi_admit_desc_check(desc, table->sht_policy_epoch);' \
    "$handle"
require_fixed 'VERIEXEC_SIX_SXI_ADMISSION, NULL, SIX_SXI_ADMIT_DESC_SIZE' \
    "$handle"
require_fixed 'VERIEXEC_SIX_LAUNCH_SXI, desc->sad_entry_digest, 0' \
    "$handle"
require_fixed 'error = vn_rdwr(UIO_READ, admission_nd.ni_vp, desc,' \
    "$handle"
python3 -B "$root/tools/six/test-sxi-admission-read.py"

bind_line=$(grep -Fn 'mac_six_cred_bind_guarded(child_cred,' "$handle" |
    cut -d: -f1)
publish_line=$(grep -Fn 'child->p_six_handles = child_table;' "$handle" |
    cut -d: -f1)
test -n "$bind_line"
test -n "$publish_line"
test "$bind_line" -lt "$publish_line"

require_fixed 'desc->sad_requested_grants != 0' "$sxi"
require_fixed '!six_sxi_trust_epoch_valid(desc->sad_trust_epoch)' "$sxi"
require_fixed '!six_sxi_digest_valid(desc->sad_entry_digest)' "$sxi"
require_fixed '!six_sxi_digest_valid(desc->sad_manifest_digest)' "$sxi"
require_fixed 'VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE' "$sxi"
require_fixed 'file_info->ops->digest_len != SIX_SXI_DIGEST_SIZE' "$sxi"
require_fixed 'strcasecmp(file_info->ops->type, "SHA256") != 0' "$sxi"
require_fixed '(flags & classes) != required_flag' "$sxi"
require_fixed 'attr->va_size > size_limit' "$sxi"
require_fixed 'security.six.sxi_trust_epoch' "$sxi"

require_fixed 'MAC_SIX_CONTEXT_LAUNCH_ROOT) != 0 &&' "$mac"
require_fixed 'MAC_SIX_CONTEXT_LAUNCH_SXI) != 0)' "$mac"
require_fixed 'SIX_HANDLE_SIZE, 0, 0));' "$sdk"
require_fixed 'before.st_size > SXI_IMPORT_CONTROL_MAX' "$importer"
require_fixed 'six_sxi_admission' "$signer"
require_fixed 'six_launch_sxi' "$signer"
require_fixed 'six_sxi_manifest' "$signer"
require_fixed 'six_sxi_publisher' "$signer"

printf 'manifest\n' > "$generated/Manifest.cose"
printf 'publisher\n' > "$generated/Publisher.certs"
python3 -B "$builder" "$generated/Application.admission" \
    org.singularity.test 1 1 1 amd64 /Applications/Test/bin/test \
    /Applications/Test/SXI/Signatures/Manifest.cose \
    /Applications/Test/SXI/Signatures/Publisher.certs \
    "$builder" "$generated/Manifest.cose" "$generated/Publisher.certs" \
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
    >/dev/null
test "$(wc -c < "$generated/Application.admission")" = 3552

printf '%s%s\n' \
    'SIX_SXI_ADMISSION_SOURCE_OK syscall=1 generated=4 immutable=16 ' \
    'veriexec=7 bounds=2 confinement=7 record=1 entry-binding=2 caller-flags=0'

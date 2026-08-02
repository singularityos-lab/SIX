#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

. /etc/six/image-inputs

artifact_dir=/usr/local/libexec/six-native-abi
checker=$artifact_dir/exec-check
accepted='native-authority native-valid native-valid-osabi-six'
task_replace=native-task-replace
rejected='native-bad-desc-size native-bad-epoch native-bad-struct-size
native-duplicate-note native-malformed-note native-newer-kernel
native-osabi-only native-oversized-note native-reserved-set
native-truncated-note native-unaligned-note native-unsupported-feature
native-with-interp'

race_attempt=0
race_status=$(/sbin/sysctl -n debug.six.authority_race_status)
while [ "$race_status" = 0 ] && [ "$race_attempt" -lt 30 ]; do
	/bin/sleep 1
	race_attempt=$((race_attempt + 1))
	race_status=$(/sbin/sysctl -n debug.six.authority_race_status)
done
test "$race_status" = 1

test "$(/sbin/sha256 -q /etc/six/native-abi-artifacts.sha256)" = \
    "$native_artifacts_manifest_sha256"
test "$(/sbin/sha256 -q /etc/six/native-abi-build.manifest)" = \
    "$native_build_manifest_sha256"
/usr/bin/grep -Fx "source_commit=$native_source_commit" \
    /etc/six/native-abi-build.manifest >/dev/null
/usr/bin/grep -Fx "source_tree=$native_source_tree" \
    /etc/six/native-abi-build.manifest >/dev/null
/usr/bin/grep -Fx 'machine=amd64' \
    /etc/six/native-abi-build.manifest >/dev/null

while read -r expected relative; do
	test -f "$artifact_dir/$relative"
	test "$(/sbin/sha256 -q "$artifact_dir/$relative")" = "$expected"
done < /etc/six/native-abi-artifacts.sha256

"$checker" deny "$artifact_dir/native-valid" > /dev/console
/sbin/sysctl debug.six.compat_bootstrap=1 >/dev/null
test "$(/sbin/sysctl -n debug.six.compat_bootstrap)" = 1

for mode in deny-aio deny-pdeath deny-pending deny-posix-timer \
    deny-prof-timer deny-real-timer deny-virtual-timer; do
	"$checker" "$mode" "$artifact_dir/native-valid" > /dev/console
done
/sbin/sysctl debug.six.fail_after_transition_mark=1 >/dev/null
"$checker" abort "$artifact_dir/native-valid" > /dev/console
/sbin/sysctl debug.six.fail_after_transition_mark=0 >/dev/null

accepted_count=0
for artifact in $accepted; do
	"$checker" accept "$artifact_dir/$artifact" > /dev/console
	accepted_count=$((accepted_count + 1))
done
"$checker" replace "$artifact_dir/$task_replace" > /dev/console
accepted_count=$((accepted_count + 1))

rejected_count=0
for artifact in $rejected; do
	"$checker" reject "$artifact_dir/$artifact" > /dev/console
	rejected_count=$((rejected_count + 1))
done

test "$accepted_count" = "$native_accepted_count"
test "$rejected_count" = "$native_rejected_count"
printf 'SIX_NATIVE_ABI_RUNTIME_OK accepted=%s rejected=%s\n' \
    "$accepted_count" "$rejected_count" > /dev/console
/usr/local/libexec/six-atom-poweroff

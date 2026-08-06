#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/six-sxi-import.XXXXXX")
cleanup()
{
	rm -r "$work"
}
trap cleanup EXIT HUP INT TERM

for command_name in python3 strings; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

"$root/tools/six/sxi/build-importer.sh" "$work/sxi-import-production"
for variable in SIX_SXI_CRASH_POINT SIX_SXI_TEST_CLEANUP_FAIL \
    SIX_SXI_TEST_MOUNT_MISMATCH SIX_SXI_TEST_PARENT_SYNC_FAIL \
    SIX_SXI_TEST_TRANSACTION_ID SIX_SXI_TEST_LOCK_FD; do
	if strings "$work/sxi-import-production" | grep -Fq "$variable"; then
		echo "production importer contains test hook: $variable" >&2
		exit 1
	fi
done
printf 'SXI_IMPORT_PRODUCTION_HOOKS_OK variables=6\n'
SIX_SXI_TESTING=1 "$root/tools/six/sxi/build-importer.sh" \
    "$work/sxi-import-test"
python3 -B "$root/tools/six/sxi/test-import.py" "$work/sxi-import-test"

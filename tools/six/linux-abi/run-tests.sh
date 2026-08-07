#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run the SIX Linux-personality deny-set probes on a booted SIX host.
#
# Two independent proofs of the deny-set:
#
#   1. In-kernel table.  The kernel selftest in six_handle.c evaluates
#      six_linux_policy_arg_decision() over every deny-set and allowed syscall
#      and publishes debug.six.linux_policy_status (1 = pass).  This proves the
#      decision function itself, including clone CLONE_NEW*, prctl(PR_SET_
#      SECCOMP) and the ioctl allowlist.
#
#   2. End-to-end pairing.  For every probe, the identical binary is run twice:
#      confined (launch-<name> obtains a SIX_PERSONALITY_LINUX compat ticket and
#      launches it with a shadow credential) and unconfined (the probe executed
#      directly as a plain Linux process).  A deny probe must exit 0 confined
#      and non-zero unconfined; the unconfined control is what proves the
#      confined EPERM is produced by SIX rather than by the Linuxulator or by
#      privilege.  An allow probe must produce the same non-zero code in both
#      runs, proving the deny-set does not over-refuse ordinary calls.
set -eu

here=$(dirname "$0")
artifact_dir=${ARTIFACT_DIR:-/usr/local/libexec/six-linux-abi}
manifest=${MANIFEST:-$here/probe-manifest}

# 1. In-kernel table.
attempt=0
status=$(/sbin/sysctl -n debug.six.linux_policy_status)
while [ "$status" = 0 ] && [ "$attempt" -lt 30 ]; do
	/bin/sleep 1
	attempt=$((attempt + 1))
	status=$(/sbin/sysctl -n debug.six.linux_policy_status)
done
test "$status" = 1
printf 'SIX_L2_LINUX_POLICY_KERNEL_OK status=1\n' > /dev/console

# 2. End-to-end confined/unconfined pairing.
run_get_status()
{
	# Run "$@" in a child and return its exit code without aborting -e.
	set +e
	"$@" >/dev/null 2>&1
	code=$?
	set -e
	return "$code"
}

deny=0 allow=0
grep -v '^#' "$manifest" | while read -r name sysnr arg0 arg1 arg2 class \
    confined unconfined; do
	[ -n "${name:-}" ] || continue

	run_get_status "$artifact_dir/launch-$name" || got_confined=$?
	got_confined=${got_confined:-0}
	run_get_status "$artifact_dir/$name" || got_unconfined=$?
	got_unconfined=${got_unconfined:-0}

	test "$got_confined" = "$confined"
	test "$got_unconfined" = "$unconfined"
	if [ "$class" = deny ]; then
		# Confined refusal (0) must be absent from the unconfined run.
		test "$got_unconfined" != 0
	fi
	printf 'SIX_L2_LINUX_ABI_CASE name=%s class=%s confined=%s unconfined=%s\n' \
	    "$name" "$class" "$got_confined" "$got_unconfined" > /dev/console
	unset got_confined got_unconfined
done

printf 'SIX_L2_LINUX_ABI_OK kernel=1 paired=1\n' > /dev/console

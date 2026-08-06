#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Attempt to unseal the SIX boot secret against the LIVE PCR state and
# report the outcome.  Mirrors exactly what the kernel does in
# six_tpm_launch_gate(): a policy session bound to the current PCR 7,8,9,11
# followed by TPM2_Unseal of the persistent object.
#
# This is the harness oracle for Phase 2.3:
#   - good image  -> unseal SUCCEEDS  -> prints SIX_UNSEAL_OK
#   - lookalike / post-dbx image -> unseal FAILS -> prints SIX_UNSEAL_FAIL
#
# Phase 2.3 control: seal a SECOND blob under NO PCR policy and unseal it
# with --nopcr; it must succeed in every mode, proving the PCR binding is
# what does the work, not an incidental image difference.
#
# A harness component; not run during a build.  Requires TPM2TOOLS_TCTI set
# to the swtpm socket.
#
# Usage:
#   unseal-check.sh [<persist-handle>]        # PCR-bound unseal
#   unseal-check.sh --nopcr <persist-handle>  # control: no PCR policy
#
set -eu

pcr_list="sha256:7,8,9,11"
nopcr=0
if [ "${1:-}" = "--nopcr" ]; then
	nopcr=1
	shift
fi
handle=${1:-0x81010001}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ "$nopcr" -eq 1 ]; then
	# Control object sealed with an empty auth policy.
	if tpm2_unseal -c "$handle" -o "$work/out.bin" 2>/dev/null; then
		echo "SIX_UNSEAL_OK (nopcr control)"
		exit 0
	fi
	echo "SIX_UNSEAL_FAIL (nopcr control)"
	exit 1
fi

tpm2_startauthsession --policy-session -S "$work/policy.ctx"
tpm2_policypcr -S "$work/policy.ctx" -l "$pcr_list"
if tpm2_unseal -c "$handle" -p "session:$work/policy.ctx" \
    -o "$work/out.bin" 2>/dev/null; then
	tpm2_flushcontext "$work/policy.ctx" 2>/dev/null || true
	echo "SIX_UNSEAL_OK"
	exit 0
fi
tpm2_flushcontext "$work/policy.ctx" 2>/dev/null || true
echo "SIX_UNSEAL_FAIL"
exit 1

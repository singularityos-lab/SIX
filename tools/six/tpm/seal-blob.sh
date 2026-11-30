#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Seal the SIX boot secret against a PCR policy, and persist it where the
# kernel expects it (SIX_TPM_SEALED_HANDLE, default 0x81005358). Production
# kernels do not accept a loader override for this trust identity.
#
# The policy binds PCR 7-11.  The policy is computed from
# PCR values the HARNESS predicts for the GOOD image (predict_pcr.py), not
# read from the machine under test: that is what makes the Phase 2.3
# negative test real.  Boot a lookalike (PCR 9/11 differ) or a post-dbx
# image (PCR 7 differs) and TPM2_Unseal must fail.
#
# A harness component; not run during a build.  Requires tpm2-tools with
# TPM2TOOLS_TCTI pointed at the swtpm control socket, e.g.
#   export TPM2TOOLS_TCTI="swtpm:path=<statedir>/swtpm-sock"
#
# Usage:
#   seal-blob.sh <pcr-values-file> <secret-file> [<persist-handle>]
#
# <pcr-values-file> is the concatenation of the 32-byte predicted digests
# for PCR 7,8,9,10,11 in that order (see predict_pcr.py).
#
set -eu

pcr_values=$1
secret=$2
handle=${3:-0x81005358}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pcr_list="sha256:7,8,9,10,11"
printf '%s' 'SIX-MEASURED-BOOT-v1' > "$work/expected-secret"
cmp -s "$secret" "$work/expected-secret" || {
	echo "the SIX boot secret does not match the kernel contract" >&2
	exit 1
}

# 1. Compute the policy digest with a trial session over the PREDICTED PCR
#    values supplied by the harness.
tpm2_startauthsession -S "$work/trial.ctx"
tpm2_policypcr -S "$work/trial.ctx" -l "$pcr_list" -f "$pcr_values" \
    -L "$work/policy.digest"
tpm2_flushcontext "$work/trial.ctx"

# 2. Create a primary object and seal the secret under that policy.
if tpm2_getcap handles-transient | grep -q '^- '; then
	echo "the SIX sealing TPM must have no loaded objects" >&2
	exit 1
fi
tpm2_createprimary -C o -g sha256 -G ecc -c "$work/primary.ctx"
primary=$(tpm2_getcap handles-transient | awk '
	/^- 0x8[0-9a-fA-F]+$/ { handle = $2; count++ }
	END { if (count == 1) print handle }
')
test -n "$primary" || {
	echo "unable to identify the SIX sealing primary object" >&2
	exit 1
}
tpm2_create -C "$primary" \
    -u "$work/seal.pub" -r "$work/seal.priv" \
    -L "$work/policy.digest" -a "fixedtpm|fixedparent|adminwithpolicy" \
    -i "$secret"
tpm2_load -C "$primary" \
    -u "$work/seal.pub" -r "$work/seal.priv" -c "$work/seal.ctx"
sealed=$(tpm2_getcap handles-transient | awk -v primary="$primary" '
	/^- 0x8[0-9a-fA-F]+$/ && $2 != primary { handle = $2; count++ }
	END { if (count == 1) print handle }
')
test -n "$sealed" || {
	echo "unable to identify the SIX sealed object" >&2
	exit 1
}

# 3. Make it persistent at the handle the kernel unseals.
tpm2_evictcontrol -C o -c "$handle" 2>/dev/null || true
tpm2_evictcontrol -C o -c "$sealed" "$handle"
tpm2_flushcontext "$sealed"
tpm2_flushcontext "$primary"

echo "sealed SIX secret persisted at $handle (policy $pcr_list)" >&2

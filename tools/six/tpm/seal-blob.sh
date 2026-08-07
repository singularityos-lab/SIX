#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Seal the SIX boot secret against a PCR policy, and persist it where the
# kernel expects it (six.tpm.sealed_handle, default 0x81010001).
#
# The policy binds PCR 7, 8, 9, 11.  Crucially the policy is computed from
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
# for PCR 7,8,9,11 in that order (see predict_pcr.py).
#
set -eu

pcr_values=$1
secret=$2
handle=${3:-0x81010001}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pcr_list="sha256:7,8,9,11"

# 1. Compute the policy digest with a trial session over the PREDICTED PCR
#    values supplied by the harness.
tpm2_startauthsession -S "$work/trial.ctx"
tpm2_policypcr -S "$work/trial.ctx" -l "$pcr_list" -f "$pcr_values" \
    -L "$work/policy.digest"
tpm2_flushcontext "$work/trial.ctx"

# 2. Create a primary object and seal the secret under that policy.
tpm2_createprimary -C o -g sha256 -G ecc -c "$work/primary.ctx"
tpm2_create -C "$work/primary.ctx" \
    -u "$work/seal.pub" -r "$work/seal.priv" \
    -L "$work/policy.digest" -a "fixedtpm|fixedparent|adminwithpolicy" \
    -i "$secret"
tpm2_load -C "$work/primary.ctx" \
    -u "$work/seal.pub" -r "$work/seal.priv" -c "$work/seal.ctx"

# 3. Make it persistent at the handle the kernel unseals.
tpm2_evictcontrol -C o -c "$handle" 2>/dev/null || true
tpm2_evictcontrol -C o -c "$work/seal.ctx" "$handle"

echo "sealed SIX secret persisted at $handle (policy $pcr_list)" >&2

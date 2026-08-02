#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 4 ]; then
	echo "usage: $0 loader.efi signing-key signing-cert output-dir" >&2
	exit 2
fi

loader=$1
signing_key=$2
signing_cert=$3
output_dir=$4

for input in "$loader" "$signing_key" "$signing_cert"; do
	if [ ! -f "$input" ]; then
		echo "missing SIX EFI signing input: $input" >&2
		exit 1
	fi
done
for command_name in awk basename chmod cmp cp dirname grep mkdir mktemp mv \
    openssl rm sbsign sbverify sha256sum; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done
if [ -e "$output_dir" ]; then
	echo "SIX EFI signing output already exists: $output_dir" >&2
	exit 1
fi
output_parent=$(dirname "$output_dir")
output_name=$(basename "$output_dir")
if [ ! -d "$output_parent" ]; then
	echo "SIX EFI signing output parent does not exist: $output_parent" >&2
	exit 1
fi
staging=$(mktemp -d "$output_parent/.${output_name}.XXXXXX")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/six-efi-sign.XXXXXX")
cleanup()
{
	if [ -n "$scratch" ] && [ -d "$scratch" ]; then
		rm -r "$scratch"
	fi
	if [ -n "$staging" ] && [ -d "$staging" ]; then
		rm -r "$staging"
	fi
}
trap cleanup EXIT HUP INT TERM

openssl x509 -in "$signing_cert" -noout >/dev/null 2>&1 || {
	echo "the SIX EFI signer is not an X.509 certificate" >&2
	exit 1
}
key_public=$scratch/key-public.der
cert_public=$scratch/cert-public.der
openssl pkey -in "$signing_key" -pubout -outform DER -out "$key_public"
openssl x509 -in "$signing_cert" -pubkey -noout |
    openssl pkey -pubin -outform DER -out "$cert_public"
cmp -s "$key_public" "$cert_public" || {
	echo "the SIX EFI signing key does not match its certificate" >&2
	exit 1
}

signed_loader=$staging/loader.efi
sbsign --key "$signing_key" --cert "$signing_cert" \
    --output "$signed_loader" "$loader" >/dev/null
sbverify --cert "$signing_cert" "$signed_loader" >/dev/null
sbverify --list "$signed_loader" > "$staging/loader-signatures.txt"
grep -q 'signature 1' "$staging/loader-signatures.txt"

{
	printf 'unsigned_loader_sha256=%s\n' \
	    "$(sha256sum "$loader" | awk '{ print $1 }')"
	printf 'signed_loader_sha256=%s\n' \
	    "$(sha256sum "$signed_loader" | awk '{ print $1 }')"
	printf 'signer_cert_sha256=%s\n' \
	    "$(sha256sum "$signing_cert" | awk '{ print $1 }')"
	printf 'signer_spki_sha256=%s\n' \
	    "$(sha256sum "$cert_public" | awk '{ print $1 }')"
} > "$staging/six-efi-sign.inputs"

chmod 0444 "$signed_loader" "$staging/loader-signatures.txt" \
    "$staging/six-efi-sign.inputs"
mv "$staging" "$output_dir"
staging=
printf 'SIX EFI loader signed: %s/loader.efi\n' "$output_dir"

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 4 ]; then
	echo "usage: $0 boot-root signing-key signer-certs output-dir" >&2
	exit 2
fi

boot_root=$1
signing_key=$2
signer_certs=$3
output_dir=$4

for input in "$boot_root" "$signing_key" "$signer_certs"; do
	if [ ! -e "$input" ]; then
		echo "missing SIX boot manifest input: $input" >&2
		exit 1
	fi
done
if [ ! -d "$boot_root" ]; then
	echo "the SIX boot manifest root is not a directory" >&2
	exit 1
fi
for command_name in awk basename chmod cmp cp dirname find grep mkdir \
    mktemp mv openssl rm sed sha256sum sort wc; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

if [ -e "$output_dir" ]; then
	echo "SIX boot manifest output already exists: $output_dir" >&2
	exit 1
fi
output_parent=$(dirname "$output_dir")
output_name=$(basename "$output_dir")
if [ ! -d "$output_parent" ]; then
	echo "SIX boot manifest output parent does not exist: $output_parent" >&2
	exit 1
fi
staging=$(mktemp -d "$output_parent/.${output_name}.XXXXXX")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/six-boot-sign.XXXXXX")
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

openssl x509 -in "$signer_certs" -noout >/dev/null 2>&1 || {
	echo "the SIX boot signer chain is not an X.509 certificate" >&2
	exit 1
}
openssl x509 -in "$signer_certs" -text -noout |
    grep -q 'Public Key Algorithm: ED25519' || {
	echo "the SIX boot manifest signer must use Ed25519" >&2
	exit 1
}

key_public=$scratch/key-public.der
cert_public=$scratch/cert-public.der
cert_public_pem=$scratch/cert-public.pem
openssl pkey -in "$signing_key" -pubout -outform DER \
    -out "$key_public"
if [ "$(wc -c < "$key_public")" -ne 44 ]; then
	echo "the SIX signing key is not Ed25519" >&2
	exit 1
fi
openssl x509 -in "$signer_certs" -pubkey -noout |
    openssl pkey -pubin -outform DER -out "$cert_public"
cmp -s "$key_public" "$cert_public" || {
	echo "the SIX signing key does not match the boot signer certificate" >&2
	exit 1
}
openssl x509 -in "$signer_certs" -pubkey -noout > "$cert_public_pem"

paths=$scratch/paths
(
	cd "$boot_root"
	find . \( -type f -o -type l \) -printf '%P\n' | LC_ALL=C sort
) > "$paths"
if [ ! -s "$paths" ]; then
	echo "the SIX boot tree contains no files" >&2
	exit 1
fi

manifest=$staging/manifest
while IFS= read -r relative; do
	case "$relative" in
		''|/*|../*|*/../*|*/..|*[!A-Za-z0-9_.+/-]*)
			echo "unsupported SIX boot path: $relative" >&2
			exit 1
			;;
	esac
	if [ ! -e "$boot_root/$relative" ]; then
		echo "broken SIX boot path: $relative" >&2
		exit 1
	fi
	digest=$(sha256sum "$boot_root/$relative" | awk '{ print $1 }')
	printf '%s sha256=%s\n' "$relative" "$digest"
done < "$paths" > "$manifest"

signature=$staging/manifest.sig
certificates=$staging/manifest.certs
inputs=$staging/six-boot-manifest.inputs
raw_signature=$scratch/manifest.sig.raw
openssl pkeyutl -sign -rawin -inkey "$signing_key" \
    -in "$manifest" -out "$raw_signature"
{
	printf '%s\n' '-----BEGIN SIGNATURE-----'
	openssl base64 -in "$raw_signature"
	printf '%s\n' '-----END SIGNATURE-----'
} > "$signature"
cp "$signer_certs" "$certificates"
openssl pkeyutl -verify -pubin -inkey "$cert_public_pem" \
    -rawin -in "$manifest" -sigfile "$raw_signature" >/dev/null

{
	printf 'boot_file_count=%s\n' "$(wc -l < "$paths" | awk '{ print $1 }')"
	printf 'manifest_sha256=%s\n' \
	    "$(sha256sum "$manifest" | awk '{ print $1 }')"
	printf 'signature_sha256=%s\n' \
	    "$(sha256sum "$signature" | awk '{ print $1 }')"
	printf 'signer_certs_sha256=%s\n' \
	    "$(sha256sum "$certificates" | awk '{ print $1 }')"
	printf 'signer_spki_sha256=%s\n' \
	    "$(sha256sum "$cert_public" | awk '{ print $1 }')"
} > "$inputs"

chmod 0444 "$manifest" "$signature" "$certificates" "$inputs"
mv "$staging" "$output_dir"
staging=
printf 'SIX boot manifest signed: %s/manifest\n' "$output_dir"

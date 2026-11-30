#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 4 ] && [ "$#" -ne 7 ]; then
	echo "usage: $0 boot-root signing-key signer-certs output-dir" \
	    "[sinty-root-image module-checksums module-links]" >&2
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
for command_name in awk basename chmod cmp cp dirname find grep head mkdir \
    mktemp mv openssl rm sed sha256sum sort tail wc; do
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
if [ "$#" -eq 7 ]; then
	python3 "$(dirname "$0")/atom-loops/verify-sinty-boot.py" \
	    "$boot_root" "$5" "$6" "$7"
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
    grep -q 'Public Key Algorithm: rsaEncryption' || {
	echo "the SIX boot manifest signer must use RSA" >&2
	exit 1
}

key_public=$scratch/key-public.der
cert_public=$scratch/cert-public.der
cert_public_pem=$scratch/cert-public.pem
openssl pkey -in "$signing_key" -pubout -outform DER \
    -out "$key_public"
openssl x509 -in "$signer_certs" -pubkey -noout |
    openssl pkey -pubin -outform DER -out "$cert_public"
cmp -s "$key_public" "$cert_public" || {
	echo "the SIX signing key does not match the boot signer certificate" >&2
	exit 1
}
openssl x509 -in "$signer_certs" -pubkey -noout > "$cert_public_pem"

# Refuse an already-expired signer at signing time.  With enforce_validity
# now on the boot path (Phase 1.0) such a manifest would fail to verify
# anyway; refusing here turns a silent future boot failure into an immediate,
# legible signing error.
if ! openssl x509 -in "$signer_certs" -checkend 0 -noout >/dev/null 2>&1; then
	echo "the SIX boot manifest signer certificate has expired" >&2
	exit 1
fi

# Record the signer's identity and retirement window.  signer_tbs_sha256 is
# the exact value revoke-signer.sh would place in dbx to revoke this signer,
# so a compromised signer can be tied back to every artifact it signed.
signer_serial=$(openssl x509 -in "$signer_certs" -serial -noout | sed 's/^serial=//')
signer_not_before=$(openssl x509 -in "$signer_certs" -startdate -noout | \
    sed 's/^notBefore=//')
signer_not_after=$(openssl x509 -in "$signer_certs" -enddate -noout | \
    sed 's/^notAfter=//')
signer_issuer_hash=$(openssl x509 -in "$signer_certs" -issuer_hash -noout)
signer_der=$scratch/signer.der
openssl x509 -in "$signer_certs" -outform DER -out "$signer_der"
tbs_line=$(openssl asn1parse -inform DER -in "$signer_der" | sed -n '2p')
tbs_off=$(printf '%s' "$tbs_line" | sed -n 's/^ *\([0-9][0-9]*\):.*/\1/p')
tbs_hl=$(printf '%s' "$tbs_line" | sed -n 's/.*hl=\([0-9][0-9]*\).*/\1/p')
tbs_l=$(printf '%s' "$tbs_line" | sed -n 's/.*l=[ ]*\([0-9][0-9]*\).*/\1/p')
signer_tbs_sha256=$(tail -c "+$((tbs_off + 1))" "$signer_der" | \
    head -c "$((tbs_hl + tbs_l))" | sha256sum | awk '{ print $1 }')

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
openssl dgst -sha256 -sign "$signing_key" -out "$raw_signature" \
    "$manifest"
{
	printf '%s\n' '-----BEGIN SIGNATURE-----'
	openssl base64 -in "$raw_signature"
	printf '%s\n' '-----END SIGNATURE-----'
} > "$signature"
cp "$signer_certs" "$certificates"
openssl dgst -sha256 -verify "$cert_public_pem" \
    -signature "$raw_signature" "$manifest" >/dev/null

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
	printf 'signer_tbs_sha256=%s\n' "$signer_tbs_sha256"
	printf 'signer_serial=%s\n' "$signer_serial"
	printf 'signer_not_before=%s\n' "$signer_not_before"
	printf 'signer_not_after=%s\n' "$signer_not_after"
	printf 'signer_issuer_hash=%s\n' "$signer_issuer_hash"
} > "$inputs"

chmod 0444 "$manifest" "$signature" "$certificates" "$inputs"
mv "$staging" "$output_dir"
staging=
printf 'SIX boot manifest signed: %s/manifest\n' "$output_dir"

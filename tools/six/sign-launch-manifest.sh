#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 6 ] && [ "$#" -ne 8 ]; then
	echo "usage: $0 native-root image-path signing-key signer-certs output-dir mode [compat-image compat-path]" >&2
	exit 2
fi

native_root=$1
image_path=$2
signing_key=$3
signer_certs=$4
output_dir=$5
mode=$6
compat_image=
compat_path=
if [ "$#" -eq 8 ]; then
	compat_image=$7
	compat_path=$8
fi

case "$mode" in
	launch-root)
		manifest_flags=' six_launch_root'
		;;
	compat-launch)
		manifest_flags=' six_launch_root'
		[ -n "$compat_image" ] && [ -n "$compat_path" ] || {
			echo "compat-launch mode requires a compatibility image and path" >&2
			exit 2
		}
		;;
	compat-image)
		manifest_flags=' six_compat_image'
		;;
	fingerprint-only)
		manifest_flags=
		;;
	lookalike)
		manifest_flags=' six_launch_root_suffix'
		;;
	*)
		echo "invalid SIX manifest mode" >&2
		exit 2
		;;
esac
if [ "$mode" != compat-launch ] && [ "$#" -ne 6 ]; then
	echo "extra compatibility image arguments require compat-launch mode" >&2
	exit 2
fi

case "$image_path" in
	/*)
		;;
	*)
		echo "the SIX launch-root path must be absolute" >&2
		exit 2
		;;
esac
case "$image_path" in
	*[!A-Za-z0-9_./-]*)
		echo "the SIX launch-root path contains unsupported characters" >&2
		exit 2
		;;
esac
if [ -n "$compat_path" ]; then
	case "$compat_path" in
	/*)
		;;
	*)
		echo "the SIX compatibility image path must be absolute" >&2
		exit 2
		;;
	esac
	case "$compat_path" in
	*[!A-Za-z0-9_./-]*)
		echo "the SIX compatibility image path contains unsupported characters" >&2
		exit 2
		;;
	esac
fi

for input in "$native_root" "$signing_key" "$signer_certs"; do
	if [ ! -f "$input" ]; then
		echo "missing SIX manifest input: $input" >&2
		exit 1
	fi
done
if [ -n "$compat_image" ] && [ ! -f "$compat_image" ]; then
	echo "missing SIX compatibility image: $compat_image" >&2
	exit 1
fi
for command_name in awk basename chmod cmp cp dirname grep mkdir mktemp mv \
    openssl rm sha256sum; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

if [ -e "$output_dir" ]; then
	echo "SIX manifest output already exists: $output_dir" >&2
	exit 1
fi
output_parent=$(dirname "$output_dir")
output_name=$(basename "$output_dir")
if [ ! -d "$output_parent" ]; then
	echo "SIX manifest output parent does not exist: $output_parent" >&2
	exit 1
fi
staging=$(mktemp -d "$output_parent/.${output_name}.XXXXXX")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/six-manifest-sign.XXXXXX")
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
	echo "the SIX signer chain does not start with an X.509 certificate" >&2
	exit 1
}
openssl x509 -in "$signer_certs" -text -noout |
    grep -q 'Public Key Algorithm: rsaEncryption' || {
	echo "the SIX manifest signer must use RSA" >&2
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
	echo "the SIX signing key does not match the signer certificate" >&2
	exit 1
}
openssl x509 -in "$signer_certs" -pubkey -noout > "$cert_public_pem"

native_sha256=$(sha256sum "$native_root" | awk '{ print $1 }')
compat_sha256=
if [ -n "$compat_image" ]; then
	compat_sha256=$(sha256sum "$compat_image" | awk '{ print $1 }')
fi
manifest=$staging/six.manifest
signature=$staging/six.manifest.sig
certificates=$staging/six.manifest.certs
inputs=$staging/six-launch-manifest.inputs
raw_signature=$scratch/six.manifest.sig.raw

printf '%s sha256=%s%s\n' "$image_path" "$native_sha256" \
    "$manifest_flags" > "$manifest"
if [ -n "$compat_image" ]; then
	printf '%s sha256=%s six_compat_image\n' "$compat_path" \
	    "$compat_sha256" >> "$manifest"
fi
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
	printf 'native_root_sha256=%s\n' "$native_sha256"
	printf 'image_path=%s\n' "$image_path"
	printf 'mode=%s\n' "$mode"
	if [ -n "$compat_image" ]; then
		printf 'compat_image_sha256=%s\n' "$compat_sha256"
		printf 'compat_image_path=%s\n' "$compat_path"
	fi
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
printf 'SIX launch-root manifest signed: %s/six.manifest\n' "$output_dir"

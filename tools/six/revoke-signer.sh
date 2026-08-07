#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

# Emit a UEFI dbx revocation for a SIX manifest signer.
#
# Two granularities, both already honoured by the loader
# (lib/libsecureboot/vets.c:606-729, verify_signer/check_forbidden_digests):
#
#   leaf (default): the SHA-256 of the signer's tbsCertificate, enrolled as
#     EFI_CERT_X509_SHA256.  This kills exactly that one leaf, retroactively:
#     an already-signed, byte-identical artifact stops verifying because the
#     loader hashes the same tbsCertificate and finds it on the forbidden
#     list.  It does not touch any other leaf under the same CA.
#
#   --ca: the CA certificate itself, enrolled as EFI_CERT_X509.  This kills
#     every leaf that chains to it.
#
# The tbsCertificate is the exact region the loader's X509_to_tbs() hashes:
# the whole DER SEQUENCE of tbsCertificate (tag + length + content), i.e. the
# bytes a certificate's own signature is computed over.  dbx is a KEK-signed,
# monotonic authenticated variable, so this revocation cannot be replayed or
# rolled back by an attacker with disk access.
#
# usage:
#   revoke-signer.sh --signer CERT.pem --out DIR [--ca] [--owner GUID]
#                    [--kek-key KEK.key --kek-cert KEK.crt]

for command_name in awk openssl sha256sum; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

fatal() { echo "$1" >&2; exit 1; }

# EFI_CERT_X509_SHA256_GUID = 3bd2a492-96c0-4079-b420-fcf98ef103ed
# stored in EFI mixed-endian on-disk byte order.
CERT_X509_SHA256_GUID_HEX=92a4d23bc0967940b420fcf98ef103ed
# Default signature owner GUID for SIX-issued revocations.
DEFAULT_OWNER_GUID_HEX=51580000000040008000000000000006

signer=
out=
revoke_ca=0
owner_hex=$DEFAULT_OWNER_GUID_HEX
kek_key=
kek_cert=
while [ "$#" -gt 0 ]; do
	case "$1" in
		--signer) [ "$#" -ge 2 ] || fatal "--signer needs a value"; signer=$2; shift 2 ;;
		--out)    [ "$#" -ge 2 ] || fatal "--out needs a value"; out=$2; shift 2 ;;
		--ca)     revoke_ca=1; shift ;;
		--owner)  [ "$#" -ge 2 ] || fatal "--owner needs a value"
		          owner_hex=$(printf '%s' "$2" | tr -d '-' | tr 'A-F' 'a-f'); shift 2 ;;
		--kek-key)  [ "$#" -ge 2 ] || fatal "--kek-key needs a value"; kek_key=$2; shift 2 ;;
		--kek-cert) [ "$#" -ge 2 ] || fatal "--kek-cert needs a value"; kek_cert=$2; shift 2 ;;
		*) fatal "unknown argument: $1" ;;
	esac
done

[ -n "$signer" ] || fatal "a signer certificate is required (--signer CERT)"
[ -f "$signer" ] || fatal "missing signer certificate: $signer"
[ -n "$out" ] || fatal "an output directory is required (--out DIR)"
[ -e "$out" ] && fatal "revocation output already exists: $out"
case "$owner_hex" in
	*[!0-9a-f]* | '') fatal "owner GUID must be 32 hex digits" ;;
esac
[ "$(printf '%s' "$owner_hex" | wc -c)" -eq 32 ] || fatal "owner GUID must be 32 hex digits"

openssl x509 -in "$signer" -noout >/dev/null 2>&1 ||
    fatal "signer is not an X.509 certificate: $signer"

scratch=$(mktemp -d "${TMPDIR:-/tmp}/six-revoke.XXXXXX")
staging=$(mktemp -d "$(dirname "$out")/.$(basename "$out").XXXXXX")
cleanup() { rm -rf "$scratch" "$staging" 2>/dev/null || true; }
trap cleanup EXIT HUP INT TERM

der=$scratch/signer.der
openssl x509 -in "$signer" -outform DER -out "$der"

# Locate the tbsCertificate (second ASN.1 element) and slice it out whole.
tbs_line=$(openssl asn1parse -inform DER -in "$der" | sed -n '2p')
tbs_off=$(printf '%s' "$tbs_line" | sed -n 's/^ *\([0-9][0-9]*\):.*/\1/p')
tbs_hl=$(printf '%s' "$tbs_line" | sed -n 's/.*hl=\([0-9][0-9]*\).*/\1/p')
tbs_l=$(printf '%s' "$tbs_line" | sed -n 's/.*l=[ ]*\([0-9][0-9]*\).*/\1/p')
case "$tbs_off$tbs_hl$tbs_l" in
	*[!0-9]* | '') fatal "could not locate tbsCertificate in $signer" ;;
esac
tbs_len=$((tbs_hl + tbs_l))
tbs_bin=$scratch/signer.tbs.bin
tail -c "+$((tbs_off + 1))" "$der" | head -c "$tbs_len" > "$tbs_bin"
[ "$(wc -c < "$tbs_bin")" -eq "$tbs_len" ] || fatal "short tbsCertificate slice"
tbs_sha256=$(sha256sum "$tbs_bin" | awk '{ print $1 }')

# hex string -> raw bytes (portable: no xxd, no strtonum dependency)
hex2bin() {
	LC_ALL=C awk -v s="$1" 'BEGIN {
		h = "0123456789abcdef"
		for (i = 0; i < 16; i++)
			m[substr(h, i + 1, 1)] = i
		for (i = 1; i < length(s); i += 2)
			printf "%c", m[substr(s, i, 1)] * 16 + m[substr(s, i + 1, 1)]
	}'
}

mkdir -p "$staging"
cp "$tbs_bin" "$staging/signer.tbs.bin"
printf '%s\n' "$tbs_sha256" > "$staging/signer.tbs.sha256"
cp "$der" "$staging/signer.der"

# Build the EFI_SIGNATURE_LIST firmware stores in dbx.
if [ "$revoke_ca" -eq 1 ]; then
	# EFI_CERT_X509: the whole certificate.  ESL construction for a full
	# X.509 entry is delegated to efitools when a KEK is supplied.
	revocation_kind=ca-x509
	esl=
	if command -v cert-to-efi-sig-list >/dev/null 2>&1; then
		esl=$staging/dbx-ca.esl
		cert-to-efi-sig-list -g "$(printf '%s' "$owner_hex" | \
		    sed 's/\(........\)\(....\)\(....\)\(....\)\(............\)/\1-\2-\3-\4-\5/')" \
		    "$signer" "$esl" >/dev/null 2>&1 || esl=
	fi
else
	# EFI_CERT_X509_SHA256: 16-byte type GUID, three LE UINT32 sizes,
	# then (owner GUID + 32-byte tbs hash).
	revocation_kind=leaf-x509-sha256
	sig_size=$((16 + 32))                 # owner GUID + sha256
	list_size=$((16 + 4 + 4 + 4 + sig_size))
	le32() { printf '%08x' "$1" | sed 's/\(..\)\(..\)\(..\)\(..\)/\4\3\2\1/'; }
	esl_hex="$CERT_X509_SHA256_GUID_HEX$(le32 $list_size)$(le32 0)$(le32 $sig_size)$owner_hex$tbs_sha256"
	esl=$staging/dbx-x509-sha256.esl
	hex2bin "$esl_hex" > "$esl"
	[ "$(wc -c < "$esl")" -eq "$list_size" ] || fatal "malformed ESL"
fi

# Optionally sign the ESL into a dbx authenticated-variable update.
auth=
if [ -n "$esl" ] && [ -n "$kek_key" ] && [ -n "$kek_cert" ]; then
	command -v sign-efi-sig-list >/dev/null 2>&1 ||
	    fatal "sign-efi-sig-list (efitools) is required to emit a signed dbx update"
	auth=$staging/dbx-update.auth
	sign-efi-sig-list -a -k "$kek_key" -c "$kek_cert" dbx "$esl" "$auth" >/dev/null
fi

{
	printf 'revocation_kind=%s\n' "$revocation_kind"
	printf 'signer_tbs_sha256=%s\n' "$tbs_sha256"
	printf 'signer_cert_sha256=%s\n' "$(sha256sum "$der" | awk '{ print $1 }')"
	printf 'owner_guid=%s\n' "$owner_hex"
	[ -n "$esl" ] && printf 'esl=%s\n' "$(basename "$esl")"
	[ -n "$auth" ] && printf 'auth=%s\n' "$(basename "$auth")"
} > "$staging/dbx-update.inputs"

chmod 0444 "$staging"/* 2>/dev/null || true
mv "$staging" "$out"
staging=
printf 'dbx revocation staged: %s (%s)\n' "$out" "$revocation_kind"
printf 'signer tbsCertificate SHA-256: %s\n' "$tbs_sha256"

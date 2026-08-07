#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

# Generate a UEFI Secure Boot key hierarchy (PK/KEK/db/dbx) and the EFI
# Signature Lists and authenticated-variable updates used to drive SIX key
# rotation and revocation through firmware-authenticated channels:
#
#   * db  gains a new trust anchor at runtime, no world rebuild (Phase 1.2).
#   * dbx revokes a signer or a retired loader image (Phase 1.3 / 1.4).
#
# Every db/dbx update is signed by KEK, exactly the trust root UEFI requires
# for those variables, and is time-stamped so firmware refuses a replay.
#
# The ESL construction here is self-contained (no efitools needed) and is
# what the gate parses; producing the *signed* .auth update requires
# efitools' sign-efi-sig-list (as loader signing already requires sbsign).
#
# usage:
#   efi-secureboot-keys.sh genkeys --out DIR
#   efi-secureboot-keys.sh esl --type x509 --owner GUID --out E.esl CERT.pem
#   efi-secureboot-keys.sh esl --type x509sha256 --owner GUID --out E.esl HEX
#   efi-secureboot-keys.sh sign --var db|dbx|KEK|PK --kek-key K --kek-cert C \
#                               --esl E.esl --out U.auth [--append]
#   efi-secureboot-keys.sh db-add --anchor A.pem --owner GUID --out DIR \
#                               [--kek-key K --kek-cert C]

for command_name in awk openssl sha256sum; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

fatal() { echo "$1" >&2; exit 1; }

# On-disk (mixed-endian) EFI GUIDs.
CERT_X509_GUID=a159c0a5e494a74a87b5ab155c2bf072
CERT_X509_SHA256_GUID=92a4d23bc0967940b420fcf98ef103ed
DEFAULT_OWNER=51580000000040008000000000000006

norm_guid() { printf '%s' "$1" | tr -d '-' | tr 'A-F' 'a-f'; }
check_guid() {
	case "$1" in *[!0-9a-f]*|'') fatal "GUID must be 32 hex digits: $1" ;; esac
	[ "$(printf '%s' "$1" | wc -c)" -eq 32 ] || fatal "GUID must be 32 hex digits: $1"
}

le32() { printf '%08x' "$1" | sed 's/\(..\)\(..\)\(..\)\(..\)/\4\3\2\1/'; }

hex2bin() {
	LC_ALL=C awk -v s="$1" 'BEGIN {
		h = "0123456789abcdef"
		for (i = 0; i < 16; i++)
			m[substr(h, i + 1, 1)] = i
		for (i = 1; i < length(s); i += 2)
			printf "%c", m[substr(s, i, 1)] * 16 + m[substr(s, i + 1, 1)]
	}'
}

# Build an EFI_SIGNATURE_LIST holding exactly one signature.
# Helper-locals are underscore-prefixed: sh has no lexical scope, so they
# must not collide with a caller's variables (e.g. out).
# esl_x509 OWNER CERT.pem OUT
esl_x509() {
	_owner=$1; _cert=$2; _out=$3
	_der=$(mktemp)
	openssl x509 -in "$_cert" -outform DER -out "$_der"
	_der_hex=$(od -An -tx1 -v "$_der" | tr -d ' \n')
	_der_len=$(( ${#_der_hex} / 2 ))
	rm -f "$_der"
	_sig=$((16 + _der_len))
	_list=$((16 + 12 + _sig))
	hex2bin "$CERT_X509_GUID$(le32 $_list)$(le32 0)$(le32 $_sig)$_owner$_der_hex" > "$_out"
	[ "$(wc -c < "$_out")" -eq "$_list" ] || fatal "malformed x509 ESL"
}
# esl_x509sha256 OWNER HASHHEX OUT
esl_x509sha256() {
	_owner=$1; _hash=$2; _out=$3
	case "$_hash" in *[!0-9a-f]*|'') fatal "sha256 must be 64 hex digits" ;; esac
	[ "$(printf '%s' "$_hash" | wc -c)" -eq 64 ] || fatal "sha256 must be 64 hex digits"
	_sig=$((16 + 32))
	_list=$((16 + 12 + _sig))
	hex2bin "$CERT_X509_SHA256_GUID$(le32 $_list)$(le32 0)$(le32 $_sig)$_owner$_hash" > "$_out"
	[ "$(wc -c < "$_out")" -eq "$_list" ] || fatal "malformed x509sha256 ESL"
}

cmd_genkeys() {
	out=
	guid=$DEFAULT_OWNER
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--out) out=$2; shift 2 ;;
			--guid) guid=$(norm_guid "$2"); shift 2 ;;
			*) fatal "unknown genkeys argument: $1" ;;
		esac
	done
	[ -n "$out" ] || fatal "genkeys needs --out DIR"
	[ -e "$out" ] && fatal "output already exists: $out"
	check_guid "$guid"
	mkdir -p "$out"
	descriptor=$out/efi-keys.descriptor
	: > "$descriptor"
	printf 'owner_guid=%s\n' "$guid" >> "$descriptor"
	for var in PK KEK db dbx; do
		openssl req -x509 -newkey rsa:2048 -nodes \
		    -keyout "$out/$var.key" -out "$out/$var.crt" -days 3650 \
		    -subj "/CN=SIX Secure Boot $var" >/dev/null 2>&1
		chmod 0400 "$out/$var.key"
		chmod 0444 "$out/$var.crt"
		printf '%s_cert_sha256=%s\n' "$var" \
		    "$(sha256sum "$out/$var.crt" | awk '{ print $1 }')" >> "$descriptor"
	done
	chmod 0444 "$descriptor"
	printf 'UEFI key hierarchy generated: %s (PK, KEK, db, dbx)\n' "$out"
}

cmd_esl() {
	type=; owner=$DEFAULT_OWNER; out=
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--type) type=$2; shift 2 ;;
			--owner) owner=$(norm_guid "$2"); shift 2 ;;
			--out) out=$2; shift 2 ;;
			-*) fatal "unknown esl option: $1" ;;
			*) break ;;
		esac
	done
	[ -n "$type" ] && [ -n "$out" ] && [ "$#" -eq 1 ] ||
	    fatal "usage: esl --type x509|x509sha256 --out E.esl {CERT.pem|HEX}"
	check_guid "$owner"
	case "$type" in
		x509) esl_x509 "$owner" "$1" "$out" ;;
		x509sha256) esl_x509sha256 "$owner" "$1" "$out" ;;
		*) fatal "esl --type must be x509 or x509sha256" ;;
	esac
	printf 'ESL written: %s (%s bytes)\n' "$out" "$(wc -c < "$out")"
}

cmd_sign() {
	var=; kek_key=; kek_cert=; esl=; out=; append=
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--var) var=$2; shift 2 ;;
			--kek-key) kek_key=$2; shift 2 ;;
			--kek-cert) kek_cert=$2; shift 2 ;;
			--esl) esl=$2; shift 2 ;;
			--out) out=$2; shift 2 ;;
			--append) append=-a; shift ;;
			*) fatal "unknown sign argument: $1" ;;
		esac
	done
	[ -n "$var" ] && [ -n "$kek_key" ] && [ -n "$kek_cert" ] &&
	    [ -n "$esl" ] && [ -n "$out" ] ||
	    fatal "sign needs --var --kek-key --kek-cert --esl --out"
	command -v sign-efi-sig-list >/dev/null 2>&1 ||
	    fatal "sign-efi-sig-list (efitools) is required to emit a signed .auth update"
	# shellcheck disable=SC2086
	sign-efi-sig-list $append -k "$kek_key" -c "$kek_cert" "$var" "$esl" "$out"
	printf 'signed %s update: %s\n' "$var" "$out"
}

cmd_db_add() {
	anchor=; owner=$DEFAULT_OWNER; out=; kek_key=; kek_cert=
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--anchor) anchor=$2; shift 2 ;;
			--owner) owner=$(norm_guid "$2"); shift 2 ;;
			--out) out=$2; shift 2 ;;
			--kek-key) kek_key=$2; shift 2 ;;
			--kek-cert) kek_cert=$2; shift 2 ;;
			*) fatal "unknown db-add argument: $1" ;;
		esac
	done
	[ -n "$anchor" ] || fatal "db-add needs --anchor A.pem"
	[ -n "$out" ] || fatal "db-add needs --out DIR"
	[ -e "$out" ] && fatal "output already exists: $out"
	check_guid "$owner"
	openssl x509 -in "$anchor" -noout >/dev/null 2>&1 ||
	    fatal "anchor is not an X.509 certificate: $anchor"
	mkdir -p "$out"
	esl_x509 "$owner" "$anchor" "$out/db-add.esl"
	{
		printf 'variable=db\n'
		printf 'anchor_sha256=%s\n' "$(sha256sum "$anchor" | awk '{ print $1 }')"
		printf 'owner_guid=%s\n' "$owner"
		printf 'esl=db-add.esl\n'
	} > "$out/db-add.inputs"
	if [ -n "$kek_key" ] && [ -n "$kek_cert" ]; then
		command -v sign-efi-sig-list >/dev/null 2>&1 ||
		    fatal "sign-efi-sig-list (efitools) is required to sign the db update"
		sign-efi-sig-list -a -k "$kek_key" -c "$kek_cert" db \
		    "$out/db-add.esl" "$out/db-add.auth"
		printf 'auth=db-add.auth\n' >> "$out/db-add.inputs"
	fi
	printf 'db anchor enrollment staged: %s\n' "$out"
}

[ "$#" -ge 1 ] || fatal \
    "usage: efi-secureboot-keys.sh {genkeys|esl|sign|db-add} ..."
subcommand=$1
shift
case "$subcommand" in
	genkeys) cmd_genkeys "$@" ;;
	esl) cmd_esl "$@" ;;
	sign) cmd_sign "$@" ;;
	db-add) cmd_db_add "$@" ;;
	*) fatal "unknown subcommand: $subcommand" ;;
esac

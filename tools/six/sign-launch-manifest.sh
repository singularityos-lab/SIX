#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 6 ] && [ "$#" -ne 8 ] && [ "$#" -ne 10 ] &&
    [ "$#" -ne 12 ] && [ "$#" -ne 14 ]; then
	echo "usage: $0 native-root image-path signing-key signer-certs" \
	    "output-dir mode [compat-image compat-path | entry entry-path" \
	    "interpreter interpreter-path libc libc-path | entry entry-path" \
	    "runtime-inventory inventory-sha256 | sxi-admission" \
	    "admission-path sxi-entry entry-path sxi-manifest manifest-path" \
	    "sxi-publisher publisher-path | slot-list slot-dir]" >&2
	exit 2
fi

native_root=$1
image_path=$2
signing_key=$3
signer_certs=$4
output_dir=$5
mode=$6
compat_image=
compat_flags=six_compat_image
compat_path=
linux_interpreter=
linux_libc=
linux_interpreter_path=
linux_libc_path=
runtime_inventory=
runtime_inventory_sha256=
sxi_admission=
sxi_admission_path=
sxi_entry=
sxi_entry_path=
sxi_manifest=
sxi_manifest_path=
sxi_publisher=
sxi_publisher_path=
slot_list=
slot_dir=
if [ "$#" -eq 8 ] && [ "$mode" = sxi-update ]; then
	slot_list=$7
	slot_dir=$8
elif [ "$#" -eq 8 ] || [ "$#" -eq 10 ] || [ "$#" -eq 12 ]; then
	compat_image=$7
	compat_path=$8
fi
if [ "$#" -eq 10 ]; then
	test "$mode" = developer-runtime-launch
	test "$image_path" = /usr/local/libexec/six-native-root
	test "$compat_path" = /usr/local/libexec/six-developer-target
	runtime_inventory=$9
	runtime_inventory_sha256=${10}
	case "$runtime_inventory_sha256" in
	*[!0-9a-f]*) exit 2 ;;
	esac
	test "${#runtime_inventory_sha256}" = 64
elif [ "$mode" = developer-runtime-launch ]; then
	echo "runtime launch requires entry and a pinned ELF inventory" >&2
	exit 2
fi
if [ "$#" -eq 12 ]; then
	test "$mode" = developer-dynamic-launch
	test "$image_path" = /usr/local/libexec/six-native-root
	test "$compat_path" = /usr/local/libexec/six-developer-target
	case "${10}:${12}" in
	/compat/linux/lib64/ld-linux-x86-64.so.2:/compat/linux/lib64/libc.so.6|\
	/compat/linux/lib/ld-linux.so.2:/compat/linux/lib/libc.so.6)
		;;
	*)
		echo "dynamic launch requires matching Linux runtime paths" >&2
		exit 2
		;;
	esac
	linux_interpreter=$9
	linux_libc=${11}
	linux_interpreter_path=${10}
	linux_libc_path=${12}
elif [ "$mode" = developer-dynamic-launch ]; then
	echo "dynamic launch requires entry, interpreter and libc" >&2
	exit 2
fi
if [ "$#" -eq 14 ]; then
	sxi_admission=$7
	sxi_admission_path=$8
	sxi_entry=$9
	sxi_entry_path=${10}
	sxi_manifest=${11}
	sxi_manifest_path=${12}
	sxi_publisher=${13}
	sxi_publisher_path=${14}
fi

case "$mode" in
	launch-root)
		manifest_flags=' six_launch_root'
		;;
	compat-launch|developer-launch|developer-dynamic-launch|developer-runtime-launch)
		manifest_flags=' six_launch_root'
		[ -n "$compat_image" ] && [ -n "$compat_path" ] || {
		echo "$mode mode requires an entry image and path" >&2
			exit 2
		}
		if [ "$mode" != compat-launch ]; then
			compat_flags=six_developer_image
		fi
		;;
	compat-image)
		manifest_flags=' six_compat_image'
		;;
	sxi-launch)
		manifest_flags=' six_launch_root'
		[ -n "$sxi_admission" ] && [ -n "$sxi_admission_path" ] &&
		    [ -n "$sxi_entry" ] && [ -n "$sxi_entry_path" ] &&
		    [ -n "$sxi_manifest" ] && [ -n "$sxi_manifest_path" ] &&
		    [ -n "$sxi_publisher" ] && [ -n "$sxi_publisher_path" ] || {
			echo "sxi-launch mode requires admission, entry, manifest" \
			    "and publisher inputs" >&2
			exit 2
		}
		;;
	sxi-update)
		manifest_flags=' six_launch_root'
		[ -n "$slot_list" ] && [ -f "$slot_list" ] &&
		    [ -n "$slot_dir" ] && [ -d "$slot_dir" ] || {
			echo "sxi-update mode requires a slot list and directory" >&2
			exit 2
		}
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
if [ "$mode" != compat-launch ] && [ "$mode" != developer-launch ] &&
    [ "$mode" != developer-dynamic-launch ] &&
    [ "$mode" != developer-runtime-launch ] &&
    [ "$mode" != sxi-launch ] && [ "$mode" != sxi-update ] &&
    [ "$#" -ne 6 ]; then
	echo "extra image arguments require a launch mode" >&2
	exit 2
fi
for sxi_path in "$sxi_admission_path" "$sxi_entry_path" "$sxi_manifest_path" \
    "$sxi_publisher_path"; do
	[ -z "$sxi_path" ] && continue
	case "$sxi_path" in
		/*)
			;;
		*)
			echo "the SIX SXI path must be absolute" >&2
			exit 2
			;;
	esac
	case "$sxi_path" in
		*[!A-Za-z0-9_./-]*)
			echo "the SIX SXI path contains unsupported characters" >&2
			exit 2
			;;
	esac
done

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
for input in "$linux_interpreter" "$linux_libc" \
    "$sxi_admission" "$sxi_entry" "$sxi_manifest" \
    "$sxi_publisher"; do
	[ -z "$input" ] && continue
	if [ ! -f "$input" ]; then
		echo "missing SIX extra manifest input: $input" >&2
		exit 1
	fi
done
if [ -n "$compat_image" ] && [ ! -f "$compat_image" ]; then
	echo "missing SIX compatibility image: $compat_image" >&2
	exit 1
fi
for command_name in awk basename cat chmod cmp cp dirname grep head mkdir mktemp \
    mv openssl rm sed sha256sum tail tr wc; do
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

if [ -n "$runtime_inventory" ]; then
	test -f "$runtime_inventory" && test ! -L "$runtime_inventory"
	test "$(wc -c < "$runtime_inventory")" -le 8388608
	cp "$runtime_inventory" "$staging/runtime-code.inventory"
	test "$(sha256sum "$staging/runtime-code.inventory" | awk '{ print $1 }')" = \
	    "$runtime_inventory_sha256"
	LC_ALL=C awk -v entry="$compat_path" -v root="$image_path" \
	    -f "$(dirname "$0")/developer-runtime-inventory.awk" \
	    "$staging/runtime-code.inventory" > "$scratch/runtime-entries"
fi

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

# Refuse an already-expired signer at signing time.  With enforce_validity
# now on the boot path (Phase 1.0) such a manifest would fail to verify
# anyway; refusing here turns a silent future boot failure into an immediate,
# legible signing error.
if ! openssl x509 -in "$signer_certs" -checkend 0 -noout >/dev/null 2>&1; then
	echo "the SIX launch-root signer certificate has expired" >&2
	exit 1
fi

# Record the signer's identity and retirement window.  signer_tbs_sha256 is
# the exact value revoke-signer.sh would place in dbx to revoke this signer.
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

native_sha256=$(sha256sum "$native_root" | awk '{ print $1 }')
compat_sha256=
if [ -n "$compat_image" ]; then
	compat_sha256=$(sha256sum "$compat_image" | awk '{ print $1 }')
fi
if [ -n "$linux_interpreter" ]; then
	linux_interpreter_sha256=$(sha256sum "$linux_interpreter" | awk '{ print $1 }')
	linux_libc_sha256=$(sha256sum "$linux_libc" | awk '{ print $1 }')
fi
sxi_admission_sha256=
sxi_entry_sha256=
sxi_manifest_sha256=
sxi_publisher_sha256=
if [ -n "$sxi_entry" ]; then
	sxi_admission_sha256=$(sha256sum "$sxi_admission" | awk '{ print $1 }')
	sxi_entry_sha256=$(sha256sum "$sxi_entry" | awk '{ print $1 }')
	sxi_manifest_sha256=$(sha256sum "$sxi_manifest" | awk '{ print $1 }')
	sxi_publisher_sha256=$(sha256sum "$sxi_publisher" | awk '{ print $1 }')
fi
manifest=$staging/six.manifest
signature=$staging/six.manifest.sig
certificates=$staging/six.manifest.certs
inputs=$staging/six-launch-manifest.inputs
raw_signature=$scratch/six.manifest.sig.raw

printf '%s sha256=%s%s\n' "$image_path" "$native_sha256" \
    "$manifest_flags" > "$manifest"
if [ -n "$compat_image" ]; then
	printf '%s sha256=%s %s\n' "$compat_path" \
	    "$compat_sha256" "$compat_flags" >> "$manifest"
fi
if [ -n "$linux_interpreter" ]; then
	printf '%s sha256=%s six_developer_image\n' \
	    "$linux_interpreter_path" "$linux_interpreter_sha256" >> "$manifest"
	printf '%s sha256=%s six_developer_image\n' \
	    "$linux_libc_path" "$linux_libc_sha256" >> "$manifest"
fi
if [ -n "$runtime_inventory" ]; then
	cat "$scratch/runtime-entries" >> "$manifest"
fi
if [ -n "$slot_list" ]; then
	slot_count=0
	while read -r slot_path slot_class slot_file slot_extra; do
		test -z "$slot_extra"
		case "$slot_path" in
		/usr/local/libexec/six-sxi-slot-*|/usr/local/share/six-sxi/*)
			;;
		*)
			echo "invalid SIX SXI slot path: $slot_path" >&2
			exit 2
			;;
		esac
		case "$slot_path$slot_file" in
		*[!A-Za-z0-9_./-]*|*..*)
			echo "invalid SIX SXI slot entry: $slot_path" >&2
			exit 2
			;;
		esac
		case "$slot_file" in
		*/*|'')
			exit 2
			;;
		esac
		test -f "$slot_dir/$slot_file"
		case "$slot_class" in
		six_sxi_admission|six_launch_sxi|six_sxi_manifest|six_sxi_publisher)
			printf '%s sha256=%s %s\n' "$slot_path" \
			    "$(sha256sum "$slot_dir/$slot_file" | awk '{ print $1 }')" \
			    "$slot_class" >> "$manifest"
			;;
		unlisted)
			;;
		*)
			echo "invalid SIX SXI slot class: $slot_class" >&2
			exit 2
			;;
		esac
		slot_count=$((slot_count + 1))
	done < "$slot_list"
	test "$slot_count" -gt 0
fi
if [ -n "$sxi_entry" ]; then
	{
		printf '%s sha256=%s six_sxi_admission\n' \
		    "$sxi_admission_path" "$sxi_admission_sha256"
		printf '%s sha256=%s six_launch_sxi\n' "$sxi_entry_path" \
		    "$sxi_entry_sha256"
		printf '%s sha256=%s six_sxi_manifest\n' \
		    "$sxi_manifest_path" "$sxi_manifest_sha256"
		printf '%s sha256=%s six_sxi_publisher\n' \
		    "$sxi_publisher_path" "$sxi_publisher_sha256"
	} >> "$manifest"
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
	if [ -n "$linux_interpreter" ]; then
		printf 'linux_interpreter_sha256=%s\n' "$linux_interpreter_sha256"
		printf 'linux_libc_sha256=%s\n' "$linux_libc_sha256"
		printf 'linux_interpreter_path=%s\n' "$linux_interpreter_path"
		printf 'linux_libc_path=%s\n' "$linux_libc_path"
	fi
	if [ -n "$runtime_inventory" ]; then
		printf 'runtime_inventory_sha256=%s\n' "$runtime_inventory_sha256"
		printf 'runtime_inventory_entries=%s\n' \
		    "$(wc -l < "$scratch/runtime-entries" | tr -d ' ')"
	fi
	if [ -n "$slot_list" ]; then
		printf 'sxi_slot_list_sha256=%s\n' \
		    "$(sha256sum "$slot_list" | awk '{ print $1 }')"
		printf 'sxi_slot_entries=%s\n' "$slot_count"
	fi
	if [ -n "$sxi_entry" ]; then
		printf 'sxi_admission_sha256=%s\n' "$sxi_admission_sha256"
		printf 'sxi_admission_path=%s\n' "$sxi_admission_path"
		printf 'sxi_entry_sha256=%s\n' "$sxi_entry_sha256"
		printf 'sxi_entry_path=%s\n' "$sxi_entry_path"
		printf 'sxi_manifest_sha256=%s\n' "$sxi_manifest_sha256"
		printf 'sxi_manifest_path=%s\n' "$sxi_manifest_path"
		printf 'sxi_publisher_sha256=%s\n' "$sxi_publisher_sha256"
		printf 'sxi_publisher_path=%s\n' "$sxi_publisher_path"
	fi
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
printf 'SIX launch-root manifest signed: %s/six.manifest\n' "$output_dir"

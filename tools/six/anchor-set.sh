#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

# Build, validate, and gate an ordered SIX loader trust-anchor set.
#
# A set is a directory holding one or more PEM X.509 anchors plus a
# descriptor recording a monotonic generation number and the SHA-256 of
# every member.  The first anchor is the primary and is always staged as
# ta_sig.pem so a single-anchor set stays byte-compatible with the legacy
# single-anchor world build; extra anchors are staged as ta_sig.NNN.pem.
#
# Overlap is what makes rotation non-breaking: while two anchors are both
# members, artifacts signed under either verify, so a new root can be
# introduced (and an old one later retired) without invalidating anything.
#
# usage:
#   anchor-set.sh build --generation N --out DIR primary.pem [next.pem ...]
#   anchor-set.sh verify DIR
#   anchor-set.sh generation DIR
#   anchor-set.sh floor DIR MIN      # exit 0 iff generation >= MIN
#   anchor-set.sh list DIR           # print staged member paths, sorted

descriptor_name=anchor-set.descriptor

for command_name in awk basename openssl sha256sum sort; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

fatal()
{
	echo "$1" >&2
	exit 1
}

member_sha256()
{
	sha256sum "$1" | awk '{ print $1 }'
}

# The set identity is order-independent: the sorted list of member digests
# hashed together.  Reordering the anchors does not change the set.
set_id_from_digests()
{
	printf '%s\n' "$@" | LC_ALL=C sort | sha256sum | awk '{ print $1 }'
}

descriptor_value()
{
	# descriptor_value FILE KEY
	awk -F= -v k="$2" '$1 == k { print substr($0, length(k) + 2); found = 1 }
	    END { exit found ? 0 : 1 }' "$1"
}

cmd_build()
{
	generation=
	out=
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--generation)
				[ "$#" -ge 2 ] || fatal "--generation needs a value"
				generation=$2
				shift 2
				;;
			--out)
				[ "$#" -ge 2 ] || fatal "--out needs a value"
				out=$2
				shift 2
				;;
			--)
				shift
				break
				;;
			-*)
				fatal "unknown option: $1"
				;;
			*)
				break
				;;
		esac
	done

	case "$generation" in
		''|*[!0-9]*)
			fatal "anchor-set generation must be a non-negative integer"
			;;
	esac
	[ -n "$out" ] || fatal "an output directory is required (--out DIR)"
	[ "$#" -ge 1 ] || fatal "at least one PEM anchor is required"

	if [ -e "$out" ]; then
		fatal "anchor-set output already exists: $out"
	fi

	# Validate every input up front, and reject duplicate anchors so a set
	# can never silently collapse to fewer distinct roots than intended.
	index=0
	seen_digests=
	for pem in "$@"; do
		[ -f "$pem" ] || fatal "missing anchor PEM: $pem"
		openssl x509 -in "$pem" -noout >/dev/null 2>&1 ||
		    fatal "anchor is not an X.509 certificate: $pem"
		digest=$(member_sha256 "$pem")
		case " $seen_digests " in
			*" $digest "*)
				fatal "duplicate anchor in set: $pem"
				;;
		esac
		seen_digests="$seen_digests $digest"
		index=$((index + 1))
	done
	count=$index

	mkdir -p "$out"
	descriptor=$out/$descriptor_name
	index=0
	digests=
	{
		printf 'anchor_set_generation=%s\n' "$generation"
		printf 'anchor_count=%s\n' "$count"
	} > "$descriptor"
	for pem in "$@"; do
		if [ "$index" -eq 0 ]; then
			name=ta_sig.pem
		else
			name=$(printf 'ta_sig.%03d.pem' "$index")
		fi
		cp "$pem" "$out/$name"
		chmod 0444 "$out/$name"
		digest=$(member_sha256 "$out/$name")
		digests="$digests $digest"
		{
			printf 'anchor_%s_name=%s\n' "$index" "$name"
			printf 'anchor_%s_sha256=%s\n' "$index" "$digest"
		} >> "$descriptor"
		index=$((index + 1))
	done
	# shellcheck disable=SC2086
	set_id=$(set_id_from_digests $digests)
	printf 'anchor_set_id=%s\n' "$set_id" >> "$descriptor"
	chmod 0444 "$descriptor"
	printf 'anchor set staged: %s (generation %s, %s anchor(s))\n' \
	    "$out" "$generation" "$count"
}

load_descriptor()
{
	dir=$1
	descriptor=$dir/$descriptor_name
	[ -f "$descriptor" ] || fatal "no anchor-set descriptor in: $dir"
}

cmd_verify()
{
	[ "$#" -eq 1 ] || fatal "usage: anchor-set.sh verify DIR"
	dir=$1
	load_descriptor "$dir"
	count=$(descriptor_value "$descriptor" anchor_count) ||
	    fatal "descriptor has no anchor_count"
	generation=$(descriptor_value "$descriptor" anchor_set_generation) ||
	    fatal "descriptor has no anchor_set_generation"
	case "$generation" in
		''|*[!0-9]*) fatal "descriptor generation is not an integer" ;;
	esac
	index=0
	digests=
	while [ "$index" -lt "$count" ]; do
		name=$(descriptor_value "$descriptor" "anchor_${index}_name") ||
		    fatal "descriptor missing anchor_${index}_name"
		want=$(descriptor_value "$descriptor" "anchor_${index}_sha256") ||
		    fatal "descriptor missing anchor_${index}_sha256"
		[ -f "$dir/$name" ] || fatal "descriptor references missing member: $name"
		openssl x509 -in "$dir/$name" -noout >/dev/null 2>&1 ||
		    fatal "staged member is not an X.509 certificate: $name"
		got=$(member_sha256 "$dir/$name")
		[ "$got" = "$want" ] ||
		    fatal "member digest mismatch for $name: $got != $want"
		digests="$digests $got"
		index=$((index + 1))
	done
	# shellcheck disable=SC2086
	got_id=$(set_id_from_digests $digests)
	want_id=$(descriptor_value "$descriptor" anchor_set_id) ||
	    fatal "descriptor has no anchor_set_id"
	[ "$got_id" = "$want_id" ] ||
	    fatal "anchor_set_id mismatch: $got_id != $want_id"
	printf 'anchor set verified: %s (generation %s, %s anchor(s))\n' \
	    "$dir" "$generation" "$count"
}

cmd_generation()
{
	[ "$#" -eq 1 ] || fatal "usage: anchor-set.sh generation DIR"
	load_descriptor "$1"
	descriptor_value "$descriptor" anchor_set_generation ||
	    fatal "descriptor has no anchor_set_generation"
}

cmd_floor()
{
	[ "$#" -eq 2 ] || fatal "usage: anchor-set.sh floor DIR MIN"
	load_descriptor "$1"
	min=$2
	case "$min" in
		''|*[!0-9]*) fatal "floor must be a non-negative integer" ;;
	esac
	generation=$(descriptor_value "$descriptor" anchor_set_generation) ||
	    fatal "descriptor has no anchor_set_generation"
	case "$generation" in
		''|*[!0-9]*) fatal "descriptor generation is not an integer" ;;
	esac
	if [ "$generation" -lt "$min" ]; then
		echo "anchor-set generation $generation is below the rollback floor $min" >&2
		exit 1
	fi
	printf 'anchor-set generation %s satisfies floor %s\n' "$generation" "$min"
}

cmd_list()
{
	[ "$#" -eq 1 ] || fatal "usage: anchor-set.sh list DIR"
	load_descriptor "$1"
	count=$(descriptor_value "$descriptor" anchor_count) ||
	    fatal "descriptor has no anchor_count"
	index=0
	names=
	while [ "$index" -lt "$count" ]; do
		name=$(descriptor_value "$descriptor" "anchor_${index}_name") ||
		    fatal "descriptor missing anchor_${index}_name"
		names="$names $1/$name"
		index=$((index + 1))
	done
	# match the bmake ${TA_PEM_LIST:O:u} order the loader embeds
	# shellcheck disable=SC2086
	printf '%s\n' $names | LC_ALL=C sort -u
}

[ "$#" -ge 1 ] || fatal \
    "usage: anchor-set.sh {build|verify|generation|floor|list} ..."
subcommand=$1
shift
case "$subcommand" in
	build) cmd_build "$@" ;;
	verify) cmd_verify "$@" ;;
	generation) cmd_generation "$@" ;;
	floor) cmd_floor "$@" ;;
	list) cmd_list "$@" ;;
	*) fatal "unknown subcommand: $subcommand" ;;
esac

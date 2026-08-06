#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# swtpm wiring for the SIX measured-boot harness.
#
# Emits the QEMU arguments that attach a software TPM 2.0 (CRB interface,
# matching the in-tree tpm_crb driver) backed by swtpm, and can start/stop
# the swtpm process.  Phase 2.0's control -- booting the SAME image with NO
# TPM -- is served by the 'noargs' subcommand, which emits nothing so the
# probe reports TPM-absent instead of silently passing.
#
# This script is a harness component; it is never run as part of a build.
#
# Subcommands:
#   start <statedir>   start swtpm on a unix socket under <statedir>
#   stop  <statedir>   stop the swtpm started for <statedir>
#   args  <statedir>   print QEMU args attaching that swtpm (CRB)
#   noargs             print nothing (the TPM-absent control)
#
set -eu

sock_path() { printf '%s/swtpm-sock' "$1"; }
pid_path() { printf '%s/swtpm.pid' "$1"; }

cmd_start() {
	dir=$1
	mkdir -p "$dir/state"
	# --tpm2 selects TPM 2.0; unixio control socket is what QEMU speaks.
	swtpm socket \
	    --tpmstate "dir=$dir/state" \
	    --ctrl "type=unixio,path=$(sock_path "$dir")" \
	    --tpm2 \
	    --flags startup-clear \
	    --pid "file=$(pid_path "$dir")" \
	    --daemon
	echo "swtpm started for $dir" >&2
}

cmd_stop() {
	dir=$1
	if [ -f "$(pid_path "$dir")" ]; then
		kill "$(cat "$(pid_path "$dir")")" 2>/dev/null || true
		rm -f "$(pid_path "$dir")"
	fi
}

cmd_args() {
	dir=$1
	# CRB device so FreeBSD's tpmcrb driver (MSFT0101) attaches.
	printf -- '-chardev socket,id=chrtpm,path=%s ' "$(sock_path "$dir")"
	printf -- '-tpmdev emulator,id=tpm0,chardev=chrtpm '
	printf -- '-device tpm-crb,tpmdev=tpm0\n'
}

cmd_noargs() {
	# Phase 2.0 control: no TPM at all.
	printf '\n'
}

case "${1:-}" in
start)  cmd_start "$2" ;;
stop)   cmd_stop "$2" ;;
args)   cmd_args "$2" ;;
noargs) cmd_noargs ;;
*)      echo "usage: $0 {start|stop|args <statedir>|noargs}" >&2; exit 2 ;;
esac

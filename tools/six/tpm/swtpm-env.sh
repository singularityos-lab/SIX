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
#   setup <statedir>   manufacture a TPM 2.0 state with SHA-256 PCRs
#   start <statedir>   start swtpm on a unix socket under <statedir>
#   start-tools <statedir>
#                      start swtpm for tpm2-tools provisioning
#   resume-tools <statedir>
#                      reopen saved state without TPM2_Startup
#   stop  <statedir>   stop the swtpm started for <statedir>
#   args  <statedir>   print QEMU args attaching that swtpm (CRB)
#   tcti  <statedir>   print the tpm2-tools TCTI setting
#   noargs             print nothing (the TPM-absent control)
#
set -eu

runtime_dir() {
	runtime_root=${SIX_SWTPM_RUNTIME_ROOT:-${XDG_RUNTIME_DIR:-/run/user/$(id -u)}}
	runtime_key=$(printf '%s' "$1" | sha256sum | cut -c1-16)
	printf '%s/six-swtpm/%s' "$runtime_root" "$runtime_key"
}
sock_path() { printf '%s/control.sock' "$(runtime_dir "$1")"; }
tools_path() { printf '%s/tools.sock' "$(runtime_dir "$1")"; }
pid_path() { printf '%s/swtpm.pid' "$1"; }

prepare_runtime() {
	runtime=$(runtime_dir "$1")
	umask 077
	mkdir -p "$runtime"
	chmod 0700 "$runtime"
}

cmd_setup() {
	dir=$1
	mkdir -p "$dir/state"
	if [ -f "$dir/state/tpm2-00.permall" ]; then
		return
	fi
	if find "$dir/state" -mindepth 1 -print -quit | grep -q .; then
		echo "refusing an unmanufactured non-empty TPM state: $dir/state" >&2
		exit 1
	fi
	swtpm_setup --tpm2 --tpmstate "dir://$dir/state" \
	    --pcr-banks sha256 --not-overwrite
}

cmd_start() {
	dir=$1
	cmd_setup "$dir"
	prepare_runtime "$dir"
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

cmd_start_tools() {
	dir=$1
	cmd_setup "$dir"
	prepare_runtime "$dir"
	swtpm socket \
	    --tpmstate "dir=$dir/state" \
	    --server "type=unixio,path=$(tools_path "$dir")" \
	    --ctrl "type=unixio,path=$(tools_path "$dir").ctrl" \
	    --tpm2 \
	    --flags not-need-init,startup-clear \
	    --pid "file=$(pid_path "$dir")" \
	    --daemon
	echo "swtpm tools endpoint started for $dir" >&2
}

cmd_resume_tools() {
	dir=$1
	prepare_runtime "$dir"
	swtpm socket \
	    --tpmstate "dir=$dir/state" \
	    --server "type=unixio,path=$(tools_path "$dir")" \
	    --ctrl "type=unixio,path=$(tools_path "$dir").ctrl" \
	    --tpm2 \
	    --flags not-need-init,startup-state \
	    --pid "file=$(pid_path "$dir")" \
	    --daemon
	echo "swtpm saved state endpoint started for $dir" >&2
}

cmd_stop() {
	dir=$1
	if [ -f "$(pid_path "$dir")" ]; then
		kill "$(cat "$(pid_path "$dir")")" 2>/dev/null || true
		rm -f "$(pid_path "$dir")"
	fi
	rm -f "$(sock_path "$dir")" "$(tools_path "$dir")" \
	    "$(tools_path "$dir").ctrl"
	rmdir "$(runtime_dir "$dir")" 2>/dev/null || true
}

cmd_args() {
	dir=$1
	# CRB device so FreeBSD's tpmcrb driver (MSFT0101) attaches.
	printf -- '-chardev socket,id=chrtpm,path=%s ' "$(sock_path "$dir")"
	printf -- '-tpmdev emulator,id=tpm0,chardev=chrtpm '
	printf -- '-device tpm-crb,tpmdev=tpm0\n'
}

cmd_tcti() {
	printf 'swtpm:path=%s\n' "$(tools_path "$1")"
}

cmd_noargs() {
	# Phase 2.0 control: no TPM at all.
	printf '\n'
}

case "${1:-}" in
setup)       cmd_setup "$2" ;;
start)       cmd_start "$2" ;;
start-tools) cmd_start_tools "$2" ;;
resume-tools) cmd_resume_tools "$2" ;;
stop)        cmd_stop "$2" ;;
args)        cmd_args "$2" ;;
tcti)        cmd_tcti "$2" ;;
noargs)      cmd_noargs ;;
*)
	echo "usage: $0 {setup|start|start-tools|resume-tools|stop|args|tcti <statedir>|noargs}" >&2
	exit 2
	;;
esac

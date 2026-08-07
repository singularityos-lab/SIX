#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Build the SIX Linux-personality deny-set probes and their confined launchers.
#
# For every row of probe-manifest this assembles linux-syscall-probe.S with the
# row's SYSNR/ARG* into a freestanding, statically linked Linux ELF, brands it
# ELFOSABI_LINUX, and compiles a matching confined launcher (linux-compat-
# launch.c with PROBE_PATH pointing at the installed probe).  The outputs are
# the artifacts run-tests.sh executes on the target: <name> (the probe, run
# unconfined) and launch-<name> (admits a ticket and runs it confined).
#
# Environment: CC, LD, BRANDELF and SYSROOT may override the defaults.  This is
# a cross build; it does not require a Linux toolchain, only clang's Linux
# target and a SIX sysroot providing sys/six_abi.h and sys/six_syscall.h.
set -eu

here=$(dirname "$0")
out=${OUT:-./six-linux-abi}
CC=${CC:-cc}
BRANDELF=${BRANDELF:-brandelf}
SYSROOT=${SYSROOT:-/usr/src/sys}
install_dir=${INSTALL_DIR:-/usr/local/libexec/six-linux-abi}

mkdir -p "$out"

build_probe()
{
	name=$1 sysnr=$2 arg0=$3 arg1=$4 arg2=$5
	"$CC" -target x86_64-unknown-linux-gnu -nostdlib -static \
	    -ffreestanding -fno-stack-protector -Wl,-e,_start \
	    -x assembler-with-cpp \
	    -DSYSNR="$sysnr" -DARG0="$arg0" -DARG1="$arg1" -DARG2="$arg2" \
	    "$here/linux-syscall-probe.S" -o "$out/$name"
	"$BRANDELF" -t Linux "$out/$name"
}

build_launcher()
{
	name=$1
	"$CC" -target x86_64-unknown-freebsd15.0 -nostdlib -static \
	    -ffreestanding -fno-stack-protector -Wl,-e,_start \
	    -nostdinc -I"$SYSROOT" \
	    -DPROBE_PATH="\"$install_dir/$name\"" \
	    "$here/linux-compat-launch.c" -o "$out/launch-$name"
}

grep -v '^#' "$here/probe-manifest" | while read -r name sysnr arg0 arg1 arg2 \
    class confined unconfined; do
	[ -n "${name:-}" ] || continue
	build_probe "$name" "$sysnr" "$arg0" "$arg1" "$arg2"
	build_launcher "$name"
	printf 'built %s (%s, sysnr=%s)\n' "$name" "$class" "$sysnr"
done

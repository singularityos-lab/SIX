# SPDX-License-Identifier: MPL-2.0
set -e
cd /work/six/harness-sinty/display
P=/work/src/labwc/subprojects/wlroots/protocol
O=/work/six/tmp/sd
mkdir -p "$O"
gen() {
	wayland-scanner client-header "$P/$1.xml" "$O/$2.h"
	wayland-scanner private-code "$P/$1.xml" "$O/$2.c"
}
gen wlr-screencopy-unstable-v1 screencopy
gen wlr-virtual-pointer-unstable-v1 vptr
gen virtual-keyboard-unstable-v1 vkbd
gen wlr-output-management-unstable-v1 outman
cc -O2 -I"$O" six-display.c "$O"/screencopy.c "$O"/vptr.c "$O"/vkbd.c "$O"/outman.c \
    -o six-display $(pkg-config --libs wayland-client xkbcommon) 2>&1 | grep -v 'warning\|note:' | head -30
ldd six-display | head
objdump -T six-display | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n 1

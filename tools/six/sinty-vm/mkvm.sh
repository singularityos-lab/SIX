#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
cd "$(dirname "$(readlink -f "$0")")/harness-sinty"
rm -rf run-vm1 ../vm
timeout 500 ../../buildenv/enter.sh env SIX_BUNDLE_ONLY=1 SIX_WAIT=31536000 SIX_ACCEL=kvm SIX_KERNEL_RUN=kd2 SIX_NATIVE_RUN=na17 SIX_LAUNCHER=native-developer-sinty-system chrt -i 0 ionice -c3 nice -n 19 sh /work/six/harness-sinty/run.sh vm1 > ../logs/vm1.out 2>&1
tail -1 ../logs/vm1.out | grep -q bundle-ready || { tail -3 ../logs/vm1.out; exit 1; }
mv run-vm1 ../vm
cd ../vm && rm -rf boot capture.* positive.* signed-* kernel.symbols secret.bin

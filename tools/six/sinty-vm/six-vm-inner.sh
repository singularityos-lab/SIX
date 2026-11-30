# SPDX-License-Identifier: MPL-2.0
set -u
R=/work/six/vm
E=/work/six/repo/tools/six/tpm/swtpm-env.sh
export SIX_SWTPM_RUNTIME_ROOT=/work/six/tmp/tpmrt
mkdir -p "$SIX_SWTPM_RUNTIME_ROOT"
ST=$R/tpm
TPMSOCK="$SIX_SWTPM_RUNTIME_ROOT/six-swtpm/$(printf %s "$ST" | sha256sum | cut -c1-16)/control.sock"
[ -f "$R/vm.vars.fd" ] || cp /usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd "$R/vm.vars.fd"
[ -f "$R/vm.qcow2" ] || qemu-img create -q -f qcow2 -F raw -b "$R/disk.img" "$R/vm.qcow2"
"$E" stop "$ST" 2>/dev/null
"$E" start "$ST"
if [ -z "${SIX_VM_AUDIO:-}" ] && [ "${SIX_VM_DISPLAY:-gtk}" != none ] && [ -S /tmp/pipewire-0 ]; then
  timeout 2 qemu-system-x86_64 -machine none -display none -S -audiodev pipewire,id=a0 >/dev/null 2>&1
  [ $? = 124 ] && SIX_VM_AUDIO=pipewire,id=a0
fi
qemu-system-x86_64 -machine q35 -accel kvm -cpu max -smp "${SIX_VM_CPUS:-4}" -m "${SIX_VM_MEM:-6144}" \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,file="$R/vm.vars.fd" \
  -drive if=none,id=disk0,format=qcow2,file="$R/vm.qcow2" -device virtio-blk-pci,drive=disk0 \
  -drive if=none,id=data0,format=qcow2,file="$R/data.qcow2" -device virtio-blk-pci,drive=data0 \
  -chardev socket,id=chrtpm,path="$TPMSOCK" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
  -serial file:"$R/serial.log" -serial file:"$R/session.log" -monitor none \
  -qmp unix:/work/six/tmp/q-vm.sock,server,nowait \
  -vnc 127.0.0.1:77 \
  -device qemu-xhci -device usb-tablet \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:2222 -device virtio-net-pci,netdev=n0 \
  -audiodev "${SIX_VM_AUDIO:-none,id=a0}" -device intel-hda -device hda-duplex,audiodev=a0 \
  ${SIX_VM_NOREBOOT:+-no-reboot} -display "${SIX_VM_DISPLAY:-gtk}"
rc=$?
"$E" stop "$ST" 2>/dev/null
exit $rc

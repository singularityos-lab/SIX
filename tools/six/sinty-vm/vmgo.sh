# SPDX-License-Identifier: MPL-2.0
Q=/work/six/tmp/q-vm.sock
cd ~/artifacts/singularity-desktop-claude-main/six
(SIX_VM_DISPLAY=none setsid nohup chrt -i 0 ionice -c3 nice -n 19 ./six-vm > logs/vm-run.out 2>&1 &)
timeout 150 sh vmwait.sh
python3 -c 'import time;time.sleep(15)'
cd harness-sinty
timeout 60 ../../buildenv/enter.sh env Q=/work/six/tmp/q-vm.sock SL=/work/six/vm/session.log python3 -I /work/six/harness-sinty/drive.py vm keys:1,2,3,4,ret sleep:25 abs:1041,71 sleep:1 click >/dev/null 2>&1
cd ..
(printf "cat > /tmp/asuser.py <<'PY'\n"; cat harness-sinty/asuser.py; echo PY) | ./vmx

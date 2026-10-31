# SPDX-License-Identifier: MPL-2.0
import os,subprocess,sys
env=None
for p in os.listdir('/proc'):
    if not p.isdigit(): continue
    try:
        if os.stat(f'/proc/{p}').st_uid==1000:
            e=dict(x.split('=',1) for x in open(f'/proc/{p}/environ',errors='replace').read().split('\0') if '=' in x)
            if 'WAYLAND_DISPLAY' in e and 'DBUS_SESSION_BUS_ADDRESS' in e: env=e; break
    except Exception: pass
if env is None:
    print('no session'); sys.exit(1)
env.setdefault('HOME','/home/sinty'); env.setdefault('USER','sinty'); env.setdefault('XDG_RUNTIME_DIR','/run/user/1000')
def drop():
    os.setgroups([500,28,111]); os.setgid(1000); os.setuid(1000)
log=open(sys.argv[1],'wb')
p=subprocess.Popen(sys.argv[2:],env=env,preexec_fn=drop,stdout=log,stderr=log,stdin=subprocess.DEVNULL,start_new_session=True,cwd='/home/sinty')
print('pid',p.pid,'WAYLAND',env.get('WAYLAND_DISPLAY'),'XDD',env.get('XDG_DATA_DIRS','')[:150])

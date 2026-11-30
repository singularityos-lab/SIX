# SPDX-License-Identifier: MPL-2.0
set -u
state=/tmp/sinty
mkdir -p "$state"
L=/compat/linux
export LC_ALL=C PATH=/usr/bin:/bin:/sbin:/usr/sbin
printf 'SIX_SYS uid=%s\n' "$(/usr/bin/id -u)"
$L/usr/bin/id 2>&1 | /usr/bin/sed 's/^/SIX_SYS /'

if ! /bin/df /tmp/sinty/data 2>/dev/null | /usr/bin/grep -q vtbd1; then
	/bin/mkdir -p /tmp/sinty/data
	/sbin/fsck_ffs -y /dev/vtbd1 2>&1 | /usr/bin/tail -n 1 | /usr/bin/cut -c1-80 | /usr/bin/sed "s/^/SIX_SYS fsck /"
	/sbin/fsck_ffs -y /dev/vtbd1 2>&1 | /usr/bin/tail -n 1 | /usr/bin/cut -c1-80 | /usr/bin/sed "s/^/SIX_SYS fsck /"
	/sbin/growfs -y /dev/vtbd1 2>&1 | /usr/bin/tail -n 1 | /usr/bin/cut -c1-80 | /usr/bin/sed 's/^/SIX_SYS growfs /'
	if ! /sbin/mount -t ufs /dev/vtbd1 /tmp/sinty/data 2>/dev/null; then
		/sbin/fsck_ffs -y /dev/vtbd1 2>&1 | /usr/bin/tail -n 2 | /usr/bin/cut -c1-100 | /usr/bin/sed 's/^/SIX_SYS fsck /'
		/sbin/mount -t ufs /dev/vtbd1 /tmp/sinty/data 2>/dev/null
	fi
	if ! /bin/df /tmp/sinty/data 2>/dev/null | /usr/bin/grep -q vtbd1; then
		/sbin/newfs -U /dev/vtbd1 2>&1 | /usr/bin/tail -n 1 | /usr/bin/cut -c1-80 | /usr/bin/sed 's/^/SIX_SYS newfs /'
		/sbin/mount -t ufs /dev/vtbd1 /tmp/sinty/data
	fi
fi
D=/tmp/sinty/data
/bin/mkdir -p $D/var $D/home/sinty
/usr/sbin/chown 1000:1000 $D/home/sinty
/sbin/mount -t nullfs $D/var $L/var
/sbin/mount -t nullfs $D/home $L/home
: > $L/var/.atom-var
/bin/mkdir -p $L/var/lib/NetworkManager/system-connections
printf 'SIX_SYS boots=%s\n' "$(/bin/cat $D/boots 2>/dev/null)"
/bin/cat $D/boots 2>/dev/null > /tmp/sinty/b; echo x >> /tmp/sinty/b; /usr/bin/wc -l < /tmp/sinty/b > $D/boots
/sbin/mount -t devfs devfs $L/dev 2>&1 | /usr/bin/sed 's/^/SIX_SYS devfs /'
/sbin/sysctl vfs.usermount=1 >/dev/null
/sbin/mount -t tmpfs -o mode=1777 tmpfs $L/dev/shm 2>&1 | /usr/bin/sed 's/^/SIX_SYS shm /'
/sbin/mount -t tmpfs -o mode=1777,nosuid tmpfs $L/tmp 2>&1 | /usr/bin/sed 's/^/SIX_SYS tmp /'
/sbin/mount -t cgroup2 cgroup2 $L/sys/fs/cgroup 2>&1 | /usr/bin/sed 's/^/SIX_SYS cgroup /'
/sbin/mount -t fdescfs -o linrdlnk null $L/proc/.sixfd 2>&1 | /usr/bin/sed 's/^/SIX_SYS fd2 /'
/sbin/mount -t fdescfs -o linrdlnk,sixpid null $L/proc/.sixpid 2>&1 | /usr/bin/sed 's/^/SIX_SYS fd3 /'
/sbin/mount -t fdescfs -o sixpid,fdinfo null $L/proc/.sixfdinfo 2>&1 | /usr/bin/sed 's/^/SIX_SYS fd4 /'
/sbin/mount -t fdescfs -o linrdlnk null $L/dev/fd 2>&1 | /usr/bin/sed 's/^/SIX_SYS fd /'
/bin/mkdir -p $L/var/lib/singularity $L/var/lib/greetd $L/var/log
echo 1234 | $L/usr/bin/sintykey verify-pin --uid 1000 >/dev/null 2>&1 || { echo 1234 | $L/usr/bin/sintykey provision --uid 1000 --home /home/sinty 2>&1 | /usr/bin/cut -c1-100 | /usr/bin/sed "s/^/SIX_SYS sintykey /"; }
/sbin/sysctl kern.coredump=0 >/dev/null
$L/usr/bin/ip link set lo up 2>&1 | /usr/bin/sed 's/^/SIX_SYS /'
$L/usr/bin/ip link show 2>&1 | /usr/bin/cut -c1-120 | /usr/bin/sed 's/^/SIX_SYS /'
$L/usr/bin/timeout -k 2 $((${SIX_WAIT:-480} + 2400)) $L/usr/lib/sinit/sinit init --force --debug --default-start-timeout 8s --target graphical.target > "$state/sinit.log" 2>&1 &
s=$!
i=0
while [ ! -e $L/run/singularity/greeter-ready ] && [ "$i" -lt 400 ]; do /bin/sleep 1; i=$((i + 1)); done
(while :; do $L/usr/bin/python3 -I /usr/local/share/six-sinty/agent.py > /dev/null 2>&1; /bin/sleep 1; done) &
(while :; do
	if [ -S $L/run/user/1000/pipewire-0 ]; then
		$L/usr/bin/python3 -I /usr/local/share/six-sinty/asuser.py /tmp/six-audio.log /usr/libexec/six-audio-session > /dev/null 2>&1
		while [ -S $L/run/user/1000/pipewire-0 ]; do /bin/sleep 5; done
	fi
	/bin/sleep 5
done) &
printf 'SIX_GREETER_UP %s\n' "$i"
/bin/sleep ${SIX_WAIT:-480}
[ -e /usr/local/share/six-sinty/sweep.py ] && $L/usr/bin/python3 -I /usr/local/share/six-sinty/sweep.py 2>&1 | /usr/bin/cut -c1-500
for r in /compat/linux/run/singularity /compat/linux/run/user/* /compat/linux/run /tmp/sinty/run; do
	[ -S "$r/wayland-0" ] || continue
	printf 'SIX_SYS wayland=%s\n' "$r"
	XDG_RUNTIME_DIR="$r" WAYLAND_DISPLAY=wayland-0 $L/usr/bin/six-grim "$state/g.png" 2>&1 | /usr/bin/sed 's/^/SIX_SYS grim /'
done
if [ -s "$state/g.png" ]; then $L/usr/bin/python3 -I -c 'import base64,sys; d=base64.b64encode(open(sys.argv[1],"rb").read()).decode(); [print("SIX_PN3",d[i:i+160]) for i in range(0,len(d),160)]' "$state/g.png"; fi
for u in singularity-compositor sinty-logind sinty-recoverd atom-recovery atom-boot-success updated-check sinty-writeback singularity-render-setup sinty-nm sinty-schedd sinty-computed iwd bluetooth; do
	$L/usr/lib/sinit/sinit ctl logs "$u" 2>&1 | /usr/bin/tail -n 25 | /usr/bin/cut -c1-170 | /usr/bin/sed "s|^|SIX_UNIT $u |"
done
for f in $L/run/six-*.log $L/run/singularity/*.log $L/var/log/*.log $L/tmp/*.log; do [ -f "$f" ] && /usr/bin/tail -n 40 "$f" | /usr/bin/cut -c1-170 | /usr/bin/sed "s|^|SIX_LOG ${f##*/} |"; done
/bin/ls -la $L/run/singularity $L/run/user 2>&1 | /usr/bin/sed 's/^/SIX_LS /'
/bin/ls -la $L/dev/shm/ $L/var/shm 2>&1 | /usr/bin/head -8 | /usr/bin/sed "s/^/SIX_LS /"
/bin/ps -axo pid,uid,comm 2>/dev/null | /usr/bin/cut -c1-60 | /usr/bin/sed 's/^/SIX_PS /'
/usr/bin/sed 's/^/SIX_ATOM /' "$state/sinit.log" | /usr/bin/cut -c1-170 | /usr/bin/tail -n 230
kill $s 2>/dev/null
printf 'SIX_SINTY_SESSION_END\n'

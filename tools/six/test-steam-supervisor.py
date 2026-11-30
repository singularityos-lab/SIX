#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import ast
import os
from pathlib import Path
import re
import subprocess
import tempfile


root = Path(__file__).resolve().parents[2]
header = (root / "tools/six/native-abi/developer-steam.h").read_text()
initializer = header.split("steam_strings[] =", 1)[1]
strings = re.findall(r'"(?:[^"\\]|\\.)*"', initializer)
packed = "".join(ast.literal_eval(value) for value in strings)
assert packed.endswith("\0")
argv = packed[:-1].split("\0")
assert len(argv) == 3 and argv[:2] == ["sh", "-c"]
assert len(packed.encode("ascii")) <= 16384
script = argv[2]
subprocess.run(["sh", "-n"], input=script.encode("ascii"), check=True)

for command in (
    "test ! -c /dev/cuau1 || out=/dev/cuau1",
    'exec </dev/null >"$out" 2>&1',
    'test "$(/usr/bin/id -u)" = 1002',
    'test "$(/usr/bin/id -g)" = 68',
    'runtime=$code/ubuntu12_32/steam-runtime',
    'test -d "$runtime"',
    'test ! -L "$runtime"',
    'test -f "$runtime/$name"',
    'test ! -L "$runtime/$name"',
    'test -x "$runtime/$name"',
    'export STEAM_RUNTIME_SCOUT=$runtime STEAM_RUNTIME=$runtime',
    'export STEAM_RUNTIME_LIBRARY_PATH="/compat/linux/usr/lib:/compat/linux/usr/lib64:',
    'LD_LIBRARY_PATH="$code/ubuntu12_32:$code/ubuntu12_32/panorama:$STEAM_RUNTIME_LIBRARY_PATH"',
    "export SSL_CERT_FILE=/etc/ssl/cert.pem",
    "linux_ca=/compat/linux/etc/ssl/certs/ca-certificates.crt",
    'test -f "$linux_ca" && test ! -L "$linux_ca"',
    'test "$(/sbin/sha256 -q "$linux_ca")" = "$(/sbin/sha256 -q "$SSL_CERT_FILE")"',
    'test "$(/usr/bin/readlink "$code/$name")" = "$state/$name"',
    'seed=$code/.six-installed-manifest',
    'installed=$state/package/steam_client_ubuntu12.installed',
    'test -f "$seed"',
    'test ! -L "$seed"',
    "test \"$(/usr/bin/stat -f '%u %g %Lp' \"$seed\")\" = '0 0 444'",
    'test "$bytes" -gt 0',
    'test "$bytes" -le 4194304',
    'test ! -e "$installed"',
    'test ! -L "$installed"',
    '/bin/cp "$seed" "$installed"',
    '/bin/chmod 0600 "$installed"',
    'test "$(/sbin/sha256 -q "$installed")" = "$(/sbin/sha256 -q "$seed")"',
    '"$state/package" "$state/tmp"',
    'test -f "$SSL_CERT_FILE" && test ! -L "$SSL_CERT_FILE"',
    "test \"$(/usr/bin/stat -f '%u %g %Lp' \"$SSL_CERT_FILE\")\" = '0 0 444'",
    "/usr/bin/grep -q '^-----BEGIN CERTIFICATE-----$' \"$SSL_CERT_FILE\"",
    '/usr/bin/head -c 131072 "$log"',
    'ulimit -H -f 262144',
    'ulimit -S -f 10240',
    'ulimit -S -f 262144',
    '/usr/bin/ktrace -i -t cnst -f "$state/logs/client.ktrace"',
    '/bin/sh -c \'ulimit -f 262144; exec "$1"\' six-steam-client',
    '/usr/bin/ktrace -c -f "$trace"',
    '/usr/bin/kdump -A -H -t cnst -f "$trace"',
    'SIX_STEAM_TRACE_BYTES bytes=%s limit=134217728',
    'test "$bytes" -le 134217728',
    'SIX_STEAM_TRACE_SELECTION errors=12,22,30,38 failure_bytes=131072 tail_bytes=1048576',
    '/usr/bin/awk',
    'SIX_STEAM_FAILURES_SUMMARY',
    'test -f "$trace" && test ! -L "$trace"',
    'exec /bin/timeout --verbose --kill-after=5 90 /usr/bin/ktrace',
    '/bin/timeout --verbose --kill-after=2 180 /usr/local/bin/Xvfb',
    '/bin/timeout --kill-after=2 20 /usr/bin/kdump',
    'SIX_STEAM_TRACE_DECODE status=%s',
    'SIX_STEAM_RUNNER_STARTED pid=%s',
    '/bin/sleep 60',
    'SIX_STEAM_STOP_BEGIN runner=%s',
    'SIX_STEAM_STOP_END status=%s',
    'wait "$steam"',
    'wait "$xvfb"',
    "-nolisten tcp -displayfd 3",
    'read display <"$state/display"',
    "export DISPLAY=:$display",
    'kill -0 "$steam"',
    '/sbin/ifconfig lo0',
    "SIX_STEAM_SHM mode=%Lp uid=%u gid=%g",
    "/compat/linux/usr/bin/bash -c 'set -euC;",
    'probe=/dev/shm/six-steam-runtime-probe;',
    'test "$(cat <(printf fd))" = fd;',
    'SIX_STEAM_LINUX_RUNTIME_OK shm=write-read fd=process-substitution',
    "/compat/linux/usr/bin/python3.9 -c '",
    'SIX_STEAM_PACKET_PIPE_OK bits=64',
    'SIX_STEAM_SHM_SIZE_OK bytes=67108904',
    "/usr/local/bin/xwininfo -root -tree",
    '/usr/local/bin/xwd -root -silent -out "$state/screen.xwd"',
    '/usr/bin/gzip -c "$state/screen.xwd" >"$state/screen.xwd.gz"',
    '/usr/bin/b64encode "$state/screen.xwd.gz" screen.xwd.gz',
    '>"$state/logs/xvfb-console.log" 2>&1 &',
    '>"$state/logs/client-console.log" 2>&1 &',
):
    assert command in script, command

assert script.count("chmod") == 1
packet_start = script.index("/compat/linux/usr/bin/python3.9 -c '\n")
packet_start += len("/compat/linux/usr/bin/python3.9 -c '\n")
packet_end = script.index("\n'\n", packet_start)
packet_probe = script[packet_start:packet_end]
assert "(\nulimit -S -f 262144\n/compat/linux/usr/bin/python3.9 -c '\n" in script
for fault in (None, "limit", "existing", "link"):
    with tempfile.TemporaryDirectory(prefix="six-steam-shm-") as temporary:
        work = Path(temporary)
        shm = work / "shm-size-probe"
        sentinel = work / "sentinel"
        sentinel.write_bytes(b"untouched")
        if fault == "existing":
            shm.write_bytes(b"untouched")
        elif fault == "link":
            shm.symlink_to(sentinel)
        portable = packet_probe.replace('"/dev/shm/six-steam-size-probe"', repr(str(shm)))
        limit = 5242880 if fault == "limit" else 134217728
        bounded = f"import resource\nresource.setrlimit(resource.RLIMIT_FSIZE,({limit},{limit}))\n"
        result = subprocess.run(["python3", "-c", bounded + portable], capture_output=True)
        assert (result.returncode == 0) == (fault is None), (fault, result.stderr)
        assert b"SIX_STEAM_PACKET_PIPE_OK bits=64" in result.stdout
        assert (b"SIX_STEAM_SHM_SIZE_OK bytes=67108904" in result.stdout) == (fault is None)
        if fault == "limit":
            assert b"[Errno 27]" in result.stderr, result.stderr
        elif fault in ("existing", "link"):
            assert b"[Errno 17]" in result.stderr, result.stderr
        if fault in (None, "limit"):
            assert not shm.exists()
        elif fault == "existing":
            assert shm.read_bytes() == b"untouched"
        else:
            assert shm.is_symlink()
        assert sentinel.read_bytes() == b"untouched"
print("Steam packet and sparse shm probe: real host Linux, 1 positive, 3 negatives; not a SIX guest")
assert script.index("ulimit -H -f 262144") < script.index("ulimit -S -f 10240")
trace_start = script.index("(\nulimit -S -f 262144\n", script.index('cd "$code"\n'))
assert trace_start < script.index("exec /bin/timeout", trace_start) < script.index(
    "/bin/sh -c 'ulimit -f 262144;", trace_start)
assert script.index("seed=$code/.six-installed-manifest") < script.index("xvfb= steam=")
assert script.index("runtime=$code/ubuntu12_32/steam-runtime") < script.index("xvfb= steam=")
dump_start = script.index("dump_logs()\n")
dump_end = script.index("trap 'exit_status=", dump_start)
dump = script[dump_start:dump_end]
assert 'test "$logs_dumped" = 0 || return 0\n  logs_dumped=1\n' in dump
assert 'test -z "$steam" || return 1\n' in dump
assert 'test "$trace_dumped" = 0 || return 0\n  trace_dumped=1\n' in dump
assert dump.count('SIX_STEAM_TRACE_BEGIN') == script.count('SIX_STEAM_TRACE_BEGIN') == 1
reap = dump[dump.index("reap_steam()\n"):dump.index("dump_trace()\n")]
assert reap.index('wait "$steam"') < reap.index('steam=\n')
trap = script[script.index("trap 'exit_status="):script.index("' EXIT\n")]
assert trap.index("dump_logs") < trap.index("reap_steam") < trap.index("dump_trace")
assert 'trap - EXIT' in trap and 'exit "$exit_status"' in trap
stop = script[script.index("printf 'SIX_STEAM_SCREEN_END"):]
assert stop.index("dump_logs\n") < stop.index("reap_steam\n") < stop.index("dump_trace\n")
assert 'case "$steam_status" in 0|143) ;; *) exit "$steam_status";; esac' in stop
assert 'case "$status" in 0|143) ;; *) exit "$status";; esac' in stop
assert "--foreground" not in script and "--preserve-status" not in script
assert "SIX_STEAM_CLIENT_STARTED" not in script
portable_dump = dump.replace('/usr/bin/ktrace', 'trace_stop')
portable_dump = portable_dump.replace("/usr/bin/stat -f '%z'", "/usr/bin/stat -c '%s'")
portable_dump = portable_dump.replace('/bin/timeout --kill-after=2 20 /usr/bin/kdump',
                                      'trace_decode')
for fault in (None, "trace-stop", "trace-size", "live-runner", "decode-failure"):
    with tempfile.TemporaryDirectory(prefix="six-steam-evidence-") as temporary:
        work = Path(temporary)
        logs = work / "logs"
        logs.mkdir()
        (logs / "client-console.log").write_bytes(b"A" * 131080)
        (logs / "bootstrap_log.txt").write_text("bootstrap evidence\n")
        (logs / "console_log.txt").symlink_to(logs / "bootstrap_log.txt")
        with (logs / "client.ktrace").open("wb") as stream:
            stream.truncate(134217729 if fault == "trace-size" else 100)
        stub = ('trace_stop() { printf "STOP_CALLED\\n"; return "$stop_status"; }\n'
                'trace_decode() { printf "DECODE_CALLED\\n"; return "$decode_result"; }\n')
        command = stub + portable_dump + (
            'logs_dumped=0 trace_dumped=0 status=0\n'
            'dump_logs || status=$?\ndump_logs\n'
            'dump_trace || status=$?\ndump_trace || :\nexit "$status"\n')
        result = subprocess.run(["sh", "-eu", "-c", command], capture_output=True,
                                env=dict(os.environ, state=str(work),
                                         steam="99" if fault == "live-runner" else "",
                                         decode_result="1" if fault == "decode-failure" else "0",
                                         stop_status="1" if fault == "trace-stop" else "0"))
        assert (result.returncode == 0) == (fault is None), (fault, result.stderr)
        assert result.stdout.count(b"STOP_CALLED\n") == (0 if fault == "live-runner" else 1)
        assert result.stdout.count(b"SIX_STEAM_LOG_BEGIN") == 2
        assert b"A" * 131072 in result.stdout and b"A" * 131073 not in result.stdout
        assert b"path=" + str(logs / "console_log.txt").encode() not in result.stdout
        decoded = fault in (None, "decode-failure")
        assert (b"DECODE_CALLED\n" in result.stdout) == decoded
        assert result.stdout.count(b"SIX_STEAM_TRACE_BEGIN") == int(decoded)
        assert result.stdout.count(b"SIX_STEAM_TRACE_END") == (1 if fault is None else 0)
print("SIX_STEAM_EVIDENCE_TEST_OK positive=1 negatives=4 "
      "scope=extracted-shell mocked-tracing reaper=not-tested")
for initial_status, wait_status, trace_status in (
        (0, 0, 0), (0, 143, 0), (37, 124, 1), (0, 124, 0), (0, 0, 1)):
    with tempfile.TemporaryDirectory(prefix="six-steam-exit-") as temporary:
        work = Path(temporary)
        (work / "logs").mkdir()
        (work / "logs/client-console.log").write_text("console evidence\n")
        (work / "logs/client.ktrace").write_bytes(b"trace")
        stub = ('kill() { printf "KILL_CALLED pid=%s\\n" "$1"; }\n'
                'wait() { printf "WAIT_CALLED pid=%s\\n" "$1"; return "$wait_status"; }\n'
                'trace_stop() { printf "STOP_CALLED\\n"; return "$stop_status"; }\n'
                'trace_decode() { printf "DECODE_CALLED\\n"; }\n')
        command = stub + portable_dump + 'steam=99 xvfb= logs_dumped=0 trace_dumped=0 steam_status=0\n'
        command += trap + "' EXIT\nexit \"$initial_status\"\n"
        result = subprocess.run(["sh", "-eu", "-c", command], capture_output=True,
                                env=dict(os.environ, state=str(work),
                                         initial_status=str(initial_status),
                                         wait_status=str(wait_status),
                                         stop_status=str(trace_status)))
        expected = initial_status or (1 if trace_status else
                                      wait_status if wait_status not in (0, 143) else 0)
        assert result.returncode == expected, (initial_status, wait_status, result.stderr)
        assert result.stdout.index(b"console evidence") < result.stdout.index(b"WAIT_CALLED")
        assert result.stdout.index(b"SIX_STEAM_STOP_END") < result.stdout.index(b"STOP_CALLED")
        assert result.stdout.count(b"SIX_STEAM_LOG_BEGIN") == 1
        assert result.stdout.count(b"WAIT_CALLED") == 1
print("SIX_STEAM_EXIT_TEST_OK cases=5 scope=extracted-shell mocked-wait-and-tracing")
filter_start = script.index("/usr/bin/awk '\n") + len("/usr/bin/awk '\n")
filter_end = script.index("\n' || return 1\n", filter_start)
trace_filter = script[filter_start:filter_end]
guest_records = (
    '    84 100148 Controller Work CALL  L32  linux_socketcall(0x1,0x3befb3d0)\n'
    '    84 100148 Controller Work RET   L32  linux_socketcall -1 errno -22 Invalid argument\n'
    '    84 100148 Controller Work CALL  L32  linux_openat(AT_FDCWD,0x287ae54f,0x88100)\n'
    '    84 100148 Controller Work NAMI  L32  "/dev/null"\n'
    '    84 100148 Controller Work RET   L32  linux_openat -1 errno -30 Read-only file system\n')
records = (
    '85 100143 IOCP Thread 0 CALL  L32  linux_mmap2(0,0x100000,3,0x22,-1,0)\n'
    '85 100144 CALL worker CALL  L32  linux_open(0x123,1,0)\n'
    '86 100143 other CALL  L64  linux_signalfd4()\n'
    '85 100144 CALL worker NAMI  L32  "/compat/linux/dev/null"\n'
    '85 100143 IOCP Thread 0 RET  L32  linux_mmap2 -1 errno -12 Cannot allocate memory\n'
    '86 100143 other RET  L64  linux_signalfd4 -1 errno -38 Function not implemented\n'
    '85 100144 CALL worker RET  L32  linux_open -1 errno -30 Read-only file system\n'
    '85 100143 IOCP Thread 0 CALL  L32  linux_poll(0x123,1,0)\n'
    '85 100143 IOCP Thread 0 RET  L32  linux_poll -1 errno -11 Resource temporarily unavailable\n'
    '85 100143 IOCP Thread 0 CALL  L32  linux_read(1,0x123,1)\n'
    '85 100143 IOCP Thread 0 RET  L32  linux_read 1\n')
cap_records = ''.join(
    f'85 100143 thread CALL  L32  linux_test_{i // 16}({i},0x100000,3,0x22,-1,0)\n'
    f'85 100143 thread RET  L32  linux_test_{i // 16} -1 errno -12 Cannot allocate memory\n'
    for i in range(2000))
noise = '85 100143 worker CALL  L32  linux_clock_gettime64(CLOCK_BOOTTIME,0x123)\n' * 20000
for fixture, expected_status, expected_matched in (
        (records, 0, 3), (guest_records, 0, 2), ('', 0, 0), (cap_records + noise, 0, 2000),
        ('85 100143 thread CALL  L32  read(1,0x123,1)\n'
         '85 100143 thread RET  L32  linux_mmap2 -1 errno -12 Cannot allocate memory\n', 0, 1),
        ('85 100143 thread CALL  L32  linux_open(' + 'x' * 8192 + ')\n', 0, 0)):
    result = subprocess.run(['/usr/bin/awk', trace_filter],
                            input=(fixture + 'SIX_STEAM_TRACE_DECODE status=0\n').encode(),
                            capture_output=True, timeout=10)
    assert result.returncode == expected_status, result.stderr
    output = result.stdout.decode()
    failures = output.split('SIX_STEAM_FAILURES_BEGIN\n', 1)[1].split(
        'SIX_STEAM_FAILURES_SUMMARY', 1)[0]
    tail = output.split('SIX_STEAM_TRACE_TAIL_BEGIN\n', 1)[1].split(
        'SIX_STEAM_TRACE_TAIL_END', 1)[0]
    assert len(failures.encode()) <= 131072 and len(tail.encode()) <= 1048576
    assert f'matched={expected_matched} ' in output
    if fixture == records:
        assert records.splitlines()[0] + '\n' + records.splitlines()[4] in failures
        assert records.splitlines()[1] + '\n' + records.splitlines()[3] + '\n' + records.splitlines()[6] in failures
        assert 'linux_poll' not in failures and 'linux_read' not in failures
        assert 'unpaired=0 ' in output
    elif fixture == guest_records:
        assert guest_records == failures and 'unpaired=0 ' in output
    elif fixture.startswith(cap_records):
        assert re.search(r' dropped=[1-9][0-9]* ', output) and 'linux_test_' not in tail
        assert tail.startswith('85 100143 worker CALL')
    elif expected_matched == 1:
        assert 'unpaired=1 ' in output and 'read(1' not in failures
    elif len(fixture) > 8192:
        assert 'overlong=1 ' in output
for marker in ('SIX_STEAM_TRACE_DECODE status=124\n', ''):
    result = subprocess.run(['/usr/bin/awk', trace_filter], input=marker.encode(), capture_output=True)
    assert result.returncode == 1
pending_records = ''.join(f'85 {tid} thread CALL  L32  linux_read(1,0x123,1)\n'
                          for tid in range(100000, 101050))
pending_records += '85 101049 thread RET  L32  linux_mmap2 -1 errno -12 Cannot allocate memory\n'
path_records = ('85 100143 thread CALL  L32  linux_open(0x123,1,0)\n' +
                ('85 100143 thread NAMI  L32  "' + 'x' * 1000 + '"\n') * 8 +
                '85 100143 thread RET  L32  linux_open -1 errno -30 Read-only file system\n')
for fixture, counter in ((pending_records, 'untracked=26 '), (path_records, 'path_dropped=5 ')):
    result = subprocess.run(['/usr/bin/awk', trace_filter],
                            input=(fixture + 'SIX_STEAM_TRACE_DECODE status=0\n').encode(),
                            capture_output=True, timeout=10)
    assert result.returncode == 0 and counter.encode() in result.stdout, result.stdout
repeated_records = (
    '85 100143 thread CALL  L32  linux_readlink(0x123,0x456,1024)\n'
    '85 100143 thread RET   L32  linux_readlink -1 errno -22 Invalid argument\n') * 2000
late_records = (
    '85 100143 thread CALL  L32  linux_mmap(0,4096,3,0x22,-1,0)\n'
    '85 100143 thread RET   L32  linux_mmap -1 errno -12 Cannot allocate memory\n'
    '86 100144 thread CALL  L64  linux_mmap(0,4096,3,0x22,-1,0)\n'
    '86 100144 thread RET   L64  linux_mmap -1 errno -12 Cannot allocate memory\n'
    '85 100143 thread CALL  L32  linux_mmap(0,4096,3,0x22,-1,0)\n'
    '85 100143 thread RET   L32  linux_mmap -1 errno -22 Invalid argument\n'
    '85 100143 thread CALL  L32  linux_signalfd4()\n'
    '85 100143 thread RET   L32  linux_signalfd4 -1 errno -38 Function not implemented\n'
    '85 100143 thread CALL  L32  linux_open(0x123,1,0)\n'
    '85 100143 thread NAMI  L32  "/dev/null"\n'
    '85 100143 thread RET   L32  linux_open -1 errno -30 Read-only file system\n')
category_records = ''.join(
    f'85 100143 thread CALL  L32  linux_test_{i}(0)\n'
    f'85 100143 thread RET   L32  linux_test_{i} -1 errno -22 Invalid argument\n'
    for i in range(1050))
for fixture in (repeated_records + late_records, category_records):
    result = subprocess.run(['/usr/bin/awk', trace_filter],
                            input=(fixture + 'SIX_STEAM_TRACE_DECODE status=0\n').encode(),
                            capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr
    output = result.stdout.decode()
    failures = output.split('SIX_STEAM_FAILURES_BEGIN\n', 1)[1].split(
        'SIX_STEAM_FAILURES_SUMMARY', 1)[0]
    summary = output.split('SIX_STEAM_FAILURES_SUMMARY ', 1)[1].splitlines()[0]
    counts = dict((key, int(value)) for key, value in
                  re.findall(r'([a-z_]+)=([0-9]+)', summary))
    assert counts['matched'] == sum(counts[key] for key in
                                   ('emitted', 'dropped', 'repeated', 'category_dropped'))
    assert counts['unpaired'] == 0 and len(failures.encode()) <= 131072
    if fixture == repeated_records + late_records:
        assert late_records in failures
        assert counts['repeated'] == 1984 and counts['emitted'] == 21
        assert counts['categories'] == 6 and counts['category_dropped'] == 0
    else:
        assert counts['categories'] == 512 and counts['category_dropped'] == 538
        assert counts['repeated'] == 0
print('SIX_STEAM_TRACE_FILTER_OK cases=12 scope=extracted-awk synthetic-records')
harness = (root / "tools/six/tpm/measured-boot-positive.sh").read_text()
assert '\tboot_timeout=120\n\tif [ "$second_serial" = 1 ]; then' in harness
assert '-net none -device e1000e\n\t\tboot_timeout=240\n\tfi' in harness
assert 'timeout --signal=TERM --kill-after=10 "$boot_timeout"' in harness
subprocess.run(["sh", "-n"], input=harness.encode("ascii"), check=True)
runtime_start = script.index("runtime=$code/ubuntu12_32/steam-runtime\n")
runtime_end = script.index("export SSL_CERT_FILE=", runtime_start)
runtime_script = script[runtime_start:runtime_end]
directories = ("lib", "lib/i386-linux-gnu", "lib/x86_64-linux-gnu",
               "usr", "usr/lib", "usr/lib/i386-linux-gnu", "usr/lib/x86_64-linux-gnu")
for fault in (None, "missing-runtime", "linked-runtime", "missing-script",
              "linked-script", "nonexecutable-script", "missing-library-dir",
              "linked-library-dir"):
    with tempfile.TemporaryDirectory(prefix="six-steam-scout-") as temporary:
        work = Path(temporary)
        code = work / "code"
        runtime = code / "ubuntu12_32/steam-runtime"
        runtime.mkdir(parents=True)
        for directory in directories:
            (runtime / directory).mkdir(parents=True, exist_ok=True)
        for name in ("run.sh", "setup.sh"):
            (runtime / name).write_text("exit 97\n")
            (runtime / name).chmod(0o755)
        if fault == "missing-runtime":
            runtime.rename(work / "outside")
        elif fault == "linked-runtime":
            runtime.rename(work / "outside")
            runtime.symlink_to(work / "outside", target_is_directory=True)
        elif fault == "missing-script":
            (runtime / "run.sh").unlink()
        elif fault == "linked-script":
            (runtime / "run.sh").rename(work / "outside-script")
            (runtime / "run.sh").symlink_to(work / "outside-script")
        elif fault == "nonexecutable-script":
            (runtime / "run.sh").chmod(0o644)
        elif fault == "missing-library-dir":
            (runtime / "usr/lib/i386-linux-gnu").rmdir()
        elif fault == "linked-library-dir":
            (runtime / "usr/lib/i386-linux-gnu").rmdir()
            (runtime / "usr/lib/i386-linux-gnu").symlink_to(work, target_is_directory=True)
        environment = dict(os.environ, code=str(code))
        result = subprocess.run(["sh", "-eu"], input=runtime_script.encode("ascii"),
                                env=environment, capture_output=True)
        assert (result.returncode == 0) == (fault is None), (fault, result.stderr)
        if fault is None:
            assert b"SIX_STEAM_SCOUT_READY" in result.stdout
            assert b"/compat/linux/usr/lib:/compat/linux/usr/lib64:" in result.stdout
print("Steam scout environment: 1 positive, 7 negatives")
for forbidden in ("--no-sandbox", "-noverifyfiles", ".writable", "mount ",
                  "sudo", "su ", "http://", "https://", "--insecure",
                  "SSL_VERIFY=0", "STEAM_RUNTIME=0", "ktrace -C", "-t cnsi", "-t cnsae"):
    assert forbidden not in script, forbidden

source = (root / "tools/six/native-abi/developer-spawn.c").read_text()
assert "#define DEVELOPER_ARGC 3" in source
assert "#define DEVELOPER_SCRIPT steam_strings" in source
assert ".sds_strings_size = sizeof(DEVELOPER_SCRIPT) - 1" in source
assert ".sdd_gid = 68" in source
assert "domain.sdi_used[SIX_DOMAIN_RESOURCE_TASK] != 0" in source
assert "domain.sdi_used[SIX_DOMAIN_RESOURCE_MEMORY] != 0" in source
assert source.count("SIX_DEVELOPER_STEAM") == 2

driver = root / "tools/six/run-native-root-image.sh"
driver_source = driver.read_text()
assert 'if [ "$developer_target" = steam ]; then' in driver_source
assert "'developer_steam_state=1'" in driver_source
provision = (root / "tools/six/native-root/provision-image.sh").read_text()
start = provision.index("prepare_steam_state()\n")
prepare = provision[start:provision.index("\n}\n", start) + 3]
for command in (
    'test "$gate_mode" = launch-root',
    'test "${boot_linux_prepare:-0}" = 1',
    'test -n "${runtime_inventory_sha256:-}"',
    'test ! -L "$root/$directory"',
    'for name in public/html resource/streaming_client; do',
    'test "$(/usr/bin/grep -Ec "^$name/,-1;[0-9]+;0$" "$seed")" = 1',
    'test -d "$code/${name%/*}"',
    'test ! -L "$code/${name%/*}"',
    'test -f "$bundle"',
    'test ! -L "$bundle"',
    "test \"$(/usr/bin/stat -f '%u %g %Lp' \"$bundle\")\" = '0 0 444'",
    'test ! -e "$directory"',
    'test ! -L "$directory"',
    '/bin/cp "$bundle" "$directory"',
    '/bin/chmod 0444 "$directory"',
    'test "$(/sbin/sha256 -q "$directory")" = "$digest"',
    'for name in logs package tmp; do',
    '/bin/rmdir "$directory"',
    '/bin/ln -s "/tmp/six-steam/$name" "$directory"',
):
    assert command in prepare, command
assert '1) prepare_steam_state ;;' in provision
assert provision.count("\tverify_runtime\n") == 2
for forbidden in ("/bin/rm ", "mount ", ".writable", ".crash", "|| :"):
    assert forbidden not in prepare, forbidden
subprocess.run(["sh", "-n"], input=provision.encode("ascii"), check=True)
start = prepare.index("\tfor directory in compat/linux/etc/ssl ")
containers = prepare[start:prepare.index("\n\tdone", start) + len("\n\tdone")]
assert '\t\t\t/usr/sbin/chown 0:0 "$root/$directory"\n' in containers
# Exercise pathname logic on the host; BSD ownership is checked in the guest.
portable = containers.replace('/usr/sbin/chown 0:0', 'true')
for fault in (None, "existing", "parent-file", "parent-link", "leaf-file", "leaf-link"):
    with tempfile.TemporaryDirectory(prefix="six-steam-containers-") as temporary:
        work = Path(temporary)
        etc = work / "compat/linux/etc"
        etc.mkdir(parents=True)
        outside = work / "outside"
        outside.mkdir()
        ssl = etc / "ssl"
        certs = ssl / "certs"
        if fault == "parent-file":
            ssl.write_bytes(b"sentinel")
        elif fault == "parent-link":
            ssl.symlink_to(outside, target_is_directory=True)
        elif fault in ("existing", "leaf-file", "leaf-link"):
            ssl.mkdir()
            if fault == "existing":
                certs.mkdir()
            elif fault == "leaf-file":
                certs.write_bytes(b"sentinel")
            else:
                certs.symlink_to(outside, target_is_directory=True)
        result = subprocess.run(["sh", "-eu", "-c", portable], capture_output=True,
                                env=dict(os.environ, root=str(work)))
        assert (result.returncode == 0) == (fault in (None, "existing")), fault
        assert not list(outside.iterdir()), fault
        if result.returncode == 0:
            assert certs.is_dir() and not certs.is_symlink()
        elif fault in ("parent-file", "leaf-file"):
            assert (ssl if fault == "parent-file" else certs).read_bytes() == b"sentinel"
print("SIX_STEAM_CA_CONTAINERS_OK positive=2 negatives=4 "
      "scope=host-pathnames ownership=not-tested")
start = prepare.index("\tcode=$root/home/steam/.steam/steam\n")
directories = prepare[start:prepare.index("\tfor directory in compat/linux/etc/ssl ", start)]
portable = directories.replace("/usr/bin/stat -f '%u %g %Lp'", "/usr/bin/stat -c '%u %g %a'")
portable = portable.replace("/usr/bin/stat -f '%z'", "/usr/bin/stat -c '%s'")
portable = portable.replace("'0 0 444'", f"'{os.getuid()} {os.getgid()} 444'")
portable = portable.replace('/usr/sbin/chown 0:0', 'true')
names = ("public/html", "resource/streaming_client")
for fault in (None, "existing", "seed-missing", "seed-link", "seed-mode",
              "seed-empty", "seed-large", "missing-record", "duplicate-record",
              "bad-record", "parent-file", "parent-link", "parent-missing",
              "leaf-file", "leaf-link"):
    with tempfile.TemporaryDirectory(prefix="six-steam-directories-") as temporary:
        work = Path(temporary)
        code = work / "home/steam/.steam/steam"
        code.mkdir(parents=True)
        outside = work / "outside"
        outside.mkdir()
        sentinel = outside / "sentinel"
        sentinel.write_bytes(b"untouched")
        for name in names:
            (code / name).parent.mkdir(exist_ok=True)
        seed = code / ".six-installed-manifest"
        records = "".join(f"{name}/,-1;1786566332;0\n" for name in names)
        if fault == "missing-record":
            records = records.splitlines(keepends=True)[0]
        elif fault == "duplicate-record":
            records += records.splitlines(keepends=True)[0]
        elif fault == "bad-record":
            records = records.replace(",-1;", ",0;")
        if fault == "seed-link":
            seed.symlink_to(sentinel)
        elif fault != "seed-missing":
            seed.write_text("" if fault == "seed-empty" else records)
            if fault == "seed-large":
                with seed.open("r+b") as stream:
                    stream.truncate(4194305)
            seed.chmod(0o600 if fault == "seed-mode" else 0o444)
        leaf = code / names[1]
        parent = leaf.parent
        if fault in ("parent-file", "parent-link", "parent-missing"):
            parent.rmdir()
            if fault == "parent-file":
                parent.write_bytes(b"untouched")
            elif fault == "parent-link":
                parent.symlink_to(outside, target_is_directory=True)
        elif fault == "leaf-file":
            leaf.write_bytes(b"untouched")
        elif fault == "leaf-link":
            leaf.symlink_to(outside, target_is_directory=True)
        elif fault == "existing":
            leaf.mkdir()
            (leaf / "sentinel").write_bytes(b"untouched")
        result = subprocess.run(["sh", "-eu", "-c", portable], capture_output=True,
                                env=dict(os.environ, root=str(work)))
        assert (result.returncode == 0) == (fault in (None, "existing")), fault
        assert sentinel.read_bytes() == b"untouched" and len(list(outside.iterdir())) == 1
        if result.returncode == 0:
            assert all((code / name).is_dir() for name in names)
            assert b"SIX_STEAM_INSTALL_DIRECTORIES_PREPARED count=2" in result.stdout
        if fault == "existing":
            assert (leaf / "sentinel").read_bytes() == b"untouched"
        elif fault in ("parent-file", "leaf-file"):
            assert (parent if fault == "parent-file" else leaf).read_bytes() == b"untouched"
        elif fault in ("parent-link", "leaf-link"):
            assert (parent if fault == "parent-link" else leaf).is_symlink()
print("SIX_STEAM_INSTALL_DIRECTORIES_OK positive=2 negatives=13 "
      "scope=host-pathnames-receipt ownership=not-tested")
start = script.index("seed=$code/.six-installed-manifest\n")
seed_script = script[start:script.index("xvfb= steam= logs_dumped=0", start)]
# Translate BSD utilities; the guest run must prove root ownership itself.
portable = seed_script.replace("/usr/bin/stat -f '%u %g %Lp'", "/usr/bin/stat -c '%u %g %a'")
portable = portable.replace("/usr/bin/stat -f '%z'", "/usr/bin/stat -c '%s'")
portable = portable.replace("'0 0 444'", f"'{os.getuid()} {os.getgid()} 444'")
for name in ("seed", "installed"):
    portable = portable.replace(f'/sbin/sha256 -q "${name}"',
                                f'sha256sum "${name}" | cut -d " " -f 1')
for fault in (None, "missing", "link", "empty", "large", "mode",
              "destination-file", "destination-link"):
    with tempfile.TemporaryDirectory(prefix="six-steam-seed-") as temporary:
        work = Path(temporary)
        code = work / "code"
        code.mkdir()
        state = work / "state"
        package = state / "package"
        package.mkdir(parents=True)
        seed = code / ".six-installed-manifest"
        installed = package / "steam_client_ubuntu12.installed"
        sentinel = work / "sentinel"
        sentinel.write_bytes(b"untouched")
        data = b"actual receipt bytes\n"
        if fault == "link":
            seed.symlink_to(sentinel)
        elif fault != "missing":
            seed.write_bytes(b"" if fault == "empty" else data)
            if fault == "large":
                with seed.open("r+b") as stream:
                    stream.truncate(4194305)
            seed.chmod(0o600 if fault == "mode" else 0o444)
        if fault == "destination-file":
            installed.write_bytes(b"untouched")
        elif fault == "destination-link":
            installed.symlink_to(sentinel)
        result = subprocess.run(["sh", "-eu", "-c", portable], capture_output=True,
                                env=dict(os.environ, code=str(code), state=str(state)))
        assert (result.returncode == 0) == (fault is None), fault
        assert sentinel.read_bytes() == b"untouched", fault
        if fault is None:
            assert installed.read_bytes() == data
            assert installed.stat().st_mode & 0o777 == 0o600
            assert b"SIX_STEAM_INSTALLED_SEED" in result.stdout
        elif fault == "destination-file":
            assert installed.read_bytes() == b"untouched"
        elif fault == "destination-link":
            assert installed.is_symlink()
        else:
            assert not installed.exists()
print("SIX_STEAM_INSTALLED_SEED_OK positive=1 negatives=7 "
      "scope=host-pathnames-copy ownership=not-tested")
for variables in (
    {"SIX_GATE_SCOPE": "full", "SIX_DEVELOPER_TARGET": "steam"},
    {"SIX_GATE_SCOPE": "developer", "SIX_DEVELOPER_TARGET": "steam",
     "SIX_DEVELOPER_BOOT_LINUX": "0"},
    {"SIX_GATE_SCOPE": "developer", "SIX_DEVELOPER_TARGET": "steam",
     "SIX_DEVELOPER_BOOT_LINUX": "1", "SIX_DEVELOPER_RUNTIME": "relative"},
):
    result = subprocess.run(["sh", str(driver), "steam-invalid-input"],
                            env=variables, capture_output=True)
    assert result.returncode != 0, variables

print("SIX_STEAM_SUPERVISOR_SOURCE_OK scope=packed-argv-and-shell-syntax "
      "runtime=not-tested")

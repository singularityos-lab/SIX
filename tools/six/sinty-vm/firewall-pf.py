#!/compat/linux/usr/bin/python3 -I
# SPDX-License-Identifier: MPL-2.0

import json
import re
import subprocess
import sys


PORT = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?/(tcp|udp)")
ANCHOR = "sinty/firewall"
PFCTL = "/sbin/pfctl"
PFILCTL = "/sbin/pfilctl"


def ruleset(enabled, public, ports):
    if type(enabled) is not bool or type(public) is not bool or len(ports) > 256:
        raise ValueError("invalid firewall settings")

    extra = []
    for entry in ports:
        spec, label = entry["spec"], entry["comment"]
        if not isinstance(label, str) or not 1 <= len(label.encode()) <= 64:
            raise ValueError("invalid firewall label")
        if any(ord(c) < 32 or ord(c) == 127 or c in {'"', "\\"} for c in label):
            raise ValueError("invalid firewall label")
        items = spec.split(",")
        if len(items) > 16:
            raise ValueError("invalid firewall port list")
        for item in items:
            match = PORT.fullmatch(item)
            if match is None:
                raise ValueError("invalid firewall port")
            first = int(match[1])
            last = int(match[2] or match[1])
            if not 1 <= first <= last <= 65535:
                raise ValueError("invalid firewall port range")
            if len(extra) == 256:
                raise ValueError("too many firewall ports")
            port = str(first) if first == last else f"{first}:{last}"
            # PF expands variables in labels. Keep display labels in the service.
            extra.append(
                f'pass in quick proto {match[3]} from any to any port {port}'
                f' keep state label "sinty-{len(extra) + 1}"'
            )

    if not enabled:
        return ""

    rules = [
        "pass out quick all keep state",
        "pass in quick on lo0 all",
        "pass in quick inet proto icmp all",
        "pass in quick inet6 proto icmp6 all",
        "pass in quick proto udp from any to any port { 68, 546 } keep state",
    ]
    if not public:
        rules.append('pass in quick proto udp from any to any port 5353 keep state label "mDNS"')
    return "\n".join(rules + extra + ["block in quick all"]) + "\n"


def check_host_hooks():
    required = {
        ("inet-local", "In", "pf:sinty-host4"),
        ("inet-host-out", "Out", "pf:sinty-host4"),
        ("inet6-local", "In", "pf:sinty-host6"),
        ("inet6-host-out", "Out", "pf:sinty-host6"),
    }
    heads = subprocess.run([PFILCTL, "heads"], capture_output=True,
                           text=True, check=True).stdout.splitlines()
    head = None
    for line in heads:
        fields = line.split()
        if len(fields) != 2:
            continue
        if fields[0] in ("In", "Out"):
            required.discard((head, *fields))
        else:
            head = fields[0]
    if required:
        raise ValueError("required PF host hooks are missing")


def pf_enabled():
    info = subprocess.run([PFCTL, "-s", "info"], capture_output=True,
                          text=True, check=True).stdout
    status = re.search(r"^Status: (Enabled|Disabled)\b", info, re.MULTILINE)
    if status is None:
        raise ValueError("unknown PF status")
    return status[1] == "Enabled"


def apply_rules(rules):
    started = False
    if rules and not pf_enabled():
        subprocess.run([PFCTL, "-n", "-a", ANCHOR, "-f", "-"], input=rules,
                       text=True, check=True)
        start = subprocess.run([PFCTL, "-e"], capture_output=True, text=True)
        started = start.returncode == 0
        if not started and not pf_enabled():
            start.check_returncode()

    try:
        if rules:
            check_host_hooks()
        subprocess.run([PFCTL, "-a", ANCHOR, "-f", "-"], input=rules,
                       text=True, check=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        if started:
            try:
                subprocess.run([PFCTL, "-d"], capture_output=True,
                               text=True, check=True)
            except (OSError, subprocess.CalledProcessError) as rollback:
                raise RuntimeError(
                    f"{error}. PF rollback failed: {rollback}"
                ) from rollback
        raise


def main():
    try:
        args = sys.argv[1:]
        if args == ["--summary"]:
            if not pf_enabled():
                print("0 0")
                return 0
            check_host_hooks()
            active = subprocess.run([PFCTL, "-a", ANCHOR, "-s", "rules"],
                                    capture_output=True, text=True,
                                    check=True).stdout.splitlines()
            drop = any(re.fullmatch(r"block (?:drop )?in quick all", rule)
                       for rule in active)
            print(len(active), int(drop))
            return 0
        if args and args[0] == "--apply":
            if len(args) < 3 or any(flag not in ("0", "1") for flag in args[1:3]):
                raise ValueError("invalid firewall settings")
            ports = [{"spec": spec, "comment": "Port"} for spec in args[3:]]
            rules = ruleset(args[1] == "1", args[2] == "1", ports)
        elif not args:
            request = json.load(sys.stdin)
            rules = ruleset(request["enabled"], request["public"], request["ports"])
        else:
            raise ValueError("invalid firewall command")
        apply_rules(rules)
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError,
            subprocess.CalledProcessError) as err:
        print(f"sinty firewall: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

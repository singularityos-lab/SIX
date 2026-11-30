/*-
 * SPDX-License-Identifier: MPL-2.0
 */

/*
 * The session script lives on the read-only developer root; this entry only
 * pins the console, the identity and the location it runs from.
 */
static const char sinty_strings[] =
    "sh\0-c\0"
    "set -eu\n"
    "out=/dev/console\n"
    "test ! -c /dev/cuau1 || out=/dev/cuau1\n"
    "exec </dev/null >\"$out\" 2>&1\n"
#ifdef SIX_DEVELOPER_SYSTEM_IDENTITY
    "test \"$(/usr/bin/id -u)\" = 0\n"
    "test \"$(/usr/bin/id -g)\" = 0\n"
    "umask 022\n"
    "session=/usr/local/share/six-sinty/system.sh\n"
#else
    "test \"$(/usr/bin/id -u)\" = 1002\n"
    "test \"$(/usr/bin/id -g)\" = 68\n"
    "umask 077\n"
    "session=/usr/local/share/six-sinty/session.sh\n"
#endif
    "test -f \"$session\" && test ! -L \"$session\"\n"
    "test \"$(/usr/bin/stat -f '%u %g %Lp' \"$session\")\" = '0 0 444'\n"
    "printf 'SIX_SINTY_SESSION_START sha256=%s\\n' "
    "\"$(/sbin/sha256 -q \"$session\")\"\n"
    "exec /bin/sh \"$session\"\n"
    "\0";
#define DEVELOPER_LIMITS { 65536, 1ULL << 44, 1ULL << 20, 65536, 4096 }

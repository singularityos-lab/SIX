/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifdef SIX_DEVELOPER_SYSTEM_IDENTITY
/*
 * The developer target is the native Sinty platform stage built from
 * sinty-platform.c. It pins the console and checks the identity itself.
 */
static const char sinty_strings[] = "six-platform\0";
#define DEVELOPER_SCRIPT_ARGC 1
#else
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
    "test \"$(/usr/bin/id -u)\" = 1002\n"
    "test \"$(/usr/bin/id -g)\" = 68\n"
    "umask 077\n"
    "session=/usr/local/share/six-sinty/session.sh\n"
    "test -f \"$session\" && test ! -L \"$session\"\n"
    "test \"$(/usr/bin/stat -f '%u %g %Lp' \"$session\")\" = '0 0 444'\n"
    "printf 'SIX_SINTY_SESSION_START sha256=%s\\n' "
    "\"$(/sbin/sha256 -q \"$session\")\"\n"
    "exec /bin/sh \"$session\"\n"
    "\0";
#endif
#define DEVELOPER_LIMITS { 65536, 1ULL << 44, 1ULL << 20, 65536, 4096 }

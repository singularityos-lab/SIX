# SPDX-License-Identifier: MPL-2.0
until grep -aq SIX_GREETER_UP ~/artifacts/singularity-desktop-claude-main/six/vm/session.log 2>/dev/null; do python3 -c 'import time;time.sleep(3)'; done

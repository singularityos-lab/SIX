# SPDX-License-Identifier: BSD-2-Clause

function reject() {
	failed = 1
	exit 1
}

{
	if (NF != 2 || $0 != $1 " " $2 || length($1) > 1023 ||
	    $2 !~ /^sha256=[0-9a-f]+$/ || length($2) != 71 ||
	    NR > 8192)
		reject()
	path = $1
	if (path !~ /^\/(compat\/linux|usr\/local|home\/steam|lib|libexec|usr\/lib|bin|sbin|usr\/bin|usr\/sbin)\// ||
	    path ~ /\/\// || path ~ /\/(\.|\.\.)(\/|$)/ || path ~ /\/$/ ||
	    (path ~ /[^A-Za-z0-9_.\/+-]/ &&
	    path != "/compat/linux/usr/bin/[" && path != "/usr/bin/[" &&
	    path != "/bin/["))
		reject()
	if (path == root || path == entry || seen[path]++)
		reject()
	print $0 " six_developer_image"
}

END {
	if (failed || NR == 0)
		exit 1
}

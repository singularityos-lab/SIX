# SIX build spike

This tree starts at FreeBSD `releng/15.1` commit
`aadd58dddcbc78f4d5594827b46b5633552b15ce`. The `upstream` fetch URL points to
the official FreeBSD repository and its push URL is disabled.

The amd64 and arm64 `SIX` configurations inherit their architecture's GENERIC
configuration. They set the kernel identity and release strings to SIX while
retaining the pinned FreeBSD module version during the first bootstrap stage.

Build an amd64 kernel on the Linux development host:

```sh
tools/six/build-kernel.sh amd64 run1
```

Build a second independent object tree:

```sh
tools/six/build-kernel.sh amd64 run2
```

Object files stay in the sibling `six-obj` directory. Set `SIX_OBJROOT` to use
another location and `SIX_JOBS` to limit parallel jobs. The script refuses to
start below 20 GiB of free space and uses the in-tree cross-build bootstrap, so
it does not install host packages.

This is an M1 engineering spike. It cannot satisfy the replacement contract
until M0 is frozen and signed.

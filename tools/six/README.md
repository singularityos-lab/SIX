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
tools/six/compare-kernel-builds.sh amd64 run1 run2
```

Object files stay in the sibling `six-obj` directory. Set `SIX_OBJROOT` to use
another location and `SIX_JOBS` to limit parallel jobs. `SIX_HOST_BINDIR`
selects the host Clang directory and defaults to `/usr/bin`; individual host
compiler tools can be overridden with `SIX_HOST_CC`, `SIX_HOST_CXX`, and
`SIX_HOST_CPP`. `SIX_HOST_LLVM_BINDIR` selects the matching LLVM tools directory,
while `SIX_HOST_AR` and `SIX_HOST_RANLIB` override `llvm-ar` and `llvm-ranlib`.
The script requires the 20 GiB free-space floor plus an 8 GiB build budget.
`SIX_BUILD_BUDGET_GIB` can raise, but not lower, that budget. A run directory
must be empty unless `SIX_INCREMENTAL=1` is set for an explicit resume. The
script uses the in-tree cross-build bootstrap and does not install host
packages. The bootstrap keeps the in-tree PE-capable `elfcopy` but disables its
unused archive-input path, avoiding a host `libarchive` development dependency.
The embedded kernel build identity is fixed to `six@six-builder`; the source
commit supplies the build timestamp. `compare-kernel-builds.sh` verifies the
kernel, debug artifacts, generated identity, complete module inventory, and
every stripped, full, and debug module artifact byte for byte.

Recorded build evidence:

- [arm64 kernel reproducibility](evidence/arm64-kernel-reproducibility.md)

This is an M1 engineering spike. It cannot satisfy the replacement contract
until M0 is frozen and signed.

## Source fixes

The kernel build imports these FreeBSD fixes without modification:

- `if_ovpn.c`: FreeBSD `main`
  `969be39fb3caf4272f128dbf3267ceba5966a6ce`, merged into `stable/15` as
  `4d8f612e5b26469732252b7f727acd9e0271f6a6`.
- `netmap_kloop.c`: FreeBSD `main`
  `2ed21f90906b230476d3f12ff9dce0e2c4642af2`, merged into `stable/15` as
  `3c3a20199ac9ef10f2bd90c0bd6e1c862578ab0d`.

The remaining changes in this build set are local Linux-host compatibility
work for Clang 21, glibc 2.43, and GNU `date`. They are not attributed to an
upstream FreeBSD commit.

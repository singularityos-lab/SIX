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

Build an amd64 world with matching host Clang and LLD tools:

```sh
tools/six/build-world.sh amd64 run1
```

Build and stage two clean worlds, then compare them:

```sh
SIX_STAGE=1 tools/six/build-world.sh amd64 run1
SIX_STAGE=1 tools/six/build-world.sh amd64 run2
tools/six/compare-world-builds.sh amd64 run1 run2
```

Build a fresh amd64 GPT/UEFI disk from the reproducible staged world and
kernel, install the static Atom artifact as PID 1, then boot it in QEMU:

```sh
tools/six/run-atom-boot-image.sh run1
```

The image harness first configures a stock FreeBSD builder through its NoCloud
seed. A second QEMU invocation attaches the blank target without the seed and
creates its GPT disk, EFI System Partition, and UFS root filesystem. The third
invocation detaches the builder and boots the new disk by itself. The run binds
the SIX kernel and Atom hashes plus the staged world manifest. Atom must remain
PID 1 and its control socket must respond. Shutdown must be controlled, and
`qemu-img` must accept the final qcow2. Generated images and raw evidence stay
under the sibling `six-obj/images` directory.

Object files stay in the sibling `six-obj` directory. Set `SIX_OBJROOT` to use
another location and `SIX_JOBS` to limit parallel jobs. `SIX_HOST_BINDIR`
selects the host Clang directory and defaults to `/usr/bin`; individual host
compiler tools can be overridden with `SIX_HOST_CC`, `SIX_HOST_CXX`, and
`SIX_HOST_CPP`. `SIX_HOST_LLVM_BINDIR` selects the matching LLVM tools directory,
while `SIX_HOST_LD`, `SIX_HOST_AR`, and `SIX_HOST_RANLIB` override `ld.lld`,
`llvm-ar`, and `llvm-ranlib`. World builds require Clang and LLD with matching
major versions because target programs can contain LLVM bitcode. Set
`SIX_OBJDIR` to resume a world tree at an exact path.

Both builders enforce a 20 GiB free-space floor. The kernel builder uses an
8 GiB budget; the world builder uses 16 GiB and rejects values below 12 GiB.
`SIX_BUILD_BUDGET_GIB` overrides the applicable default. A run directory must
be empty unless `SIX_INCREMENTAL=1` is set for an explicit resume. Both
builders use the in-tree cross-build bootstrap and do not install host
packages.

The kernel bootstrap keeps the in-tree PE-capable `elfcopy` but disables its
unused archive-input path, avoiding a host `libarchive` development dependency.
The embedded kernel build identity is fixed to `six@six-builder`; the source
commit supplies the build timestamp. `compare-kernel-builds.sh` verifies the
kernel, debug artifacts, generated identity, complete module inventory, and
every stripped, full, and debug module artifact byte for byte.

`build-world.sh` propagates the matching archive and linker tools into native
and lib32 sub-builds. `SIX_STAGE=1` installs the result into the run directory
with an ownership `METALOG`, without root privileges. World builds reject a
dirty source tree unless `SIX_ALLOW_DIRTY=1` marks a diagnostic run.
`compare-world-builds.sh` checks the build manifest, complete regular-file
contents, directory and link inventories, link targets, modes, hardlink
groups, and normalized ownership metadata.

Recorded build evidence:

- [arm64 kernel reproducibility](evidence/arm64-kernel-reproducibility.md)
- [amd64 world portability](evidence/amd64-world-portability.md)
- [amd64 world reproducibility](evidence/amd64-world-reproducibility.md)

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

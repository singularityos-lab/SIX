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

Add `SIX_STAGE=1` to install the kernel and modules under the run directory.
The builder records source state, tool hashes, kernel hashes, module counts,
and staged file and link inventories in the same run directory. Dirty source
is rejected unless `SIX_ALLOW_DIRTY=1` marks a diagnostic run.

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

Build a loader with EFI Secure Boot support, streaming kernel verification,
manifest passing, and one embedded RSA trust anchor:

```sh
SIX_STAGE=1 SIX_VERIEXEC=1 \
SIX_LOADER_TRUST_ANCHOR=/secure/public/ta_sig.pem \
tools/six/build-world.sh amd64 run1
```

The world manifest records both Secure Boot and streaming verification as
enabled. The private signing key is never a world-build input and must stay
outside the source tree and evidence directories.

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

Kernel validation does not need a second compiler installation in the guest.
Use `SIX_WORLD_PROFILE=kernel` to build the base, static libc and EFI loader
without guest LLVM tools, lib32, tests, manuals or profiled libraries. The
manifest records this profile; it is not a complete distribution build. The
default `full` profile is unchanged. Kernel builds use the selected external
Clang and matching LLD, and record their hashes. Set `SIX_HOST_LD` for the native
ABI builder when its kernel tree uses that external linker.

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
- [compatibility launch binding](evidence/compatibility-launch-binding.md)

This is an M1 engineering spike. It cannot satisfy the replacement contract
until M0 is frozen and signed.

## SIX Native Image

The native application format is named SIX Native Image, abbreviated SXI.
Raw native executables remain extensionless. The `.sxi` suffix identifies an
application bundle that the shell presents as one opaque object. The bundle
contract defines signed identity, placement installation, USH grants, MTS
isolation, external state, and atomic update slots in
[SXI.md](../../six/specs/SXI.md).

The kernel never grants native status because a filename ends in `.sxi`. It
selects the SIX syscall personality from the authenticated image format, ABI
note, policy, and content identity. Renaming a BSD, Linux, or malformed ELF file
cannot turn it into a native image. The M3 runtime uses a raw extensionless SXI;
bundle loading remains a later application-model milestone.

Native freestanding C programs link the static SDK in
`tools/six/native-sdk`. Its [v1 contract](../../six/specs/NATIVE-SDK.md)
defines the supported architectures, syscall wrappers, versioning, and status
handling. `build-native-abi-tests.sh` builds and checks the archive before it
links the migrated native utilities.

The Atom Loops file-slot checkpoint models signed two-slot update selection,
activation, commit, rollback, and interrupted-write recovery without a kernel
build:

```sh
tools/six/atom-loops/run-tests.sh
```

Its [contract](../../six/specs/ATOM-LOOPS-FILE-SLOTS.md) records the exact
durability order and the runtime boundaries that remain outside this host
model.

The M3 native launch-root gate authenticates each layer. Firmware Secure Boot
checks the signed EFI loader. The loader checks a signed strict manifest for
its configuration, kernel, and modules. The kernel then checks the signed
Veriexec manifest and exact `six_launch_root` token before it creates native
PID 1 authority.

The production root-trust gate creates a UFS data image, appends its complete
Merkle tree, compiles the resulting geometry, root hash and positive release
sequence into both production kernels, and boots the amd64 payload through
Secure Boot and the TPM policy. It also provisions an otherwise identical
payload with a corrupted tree block and requires rejection before native PID 1.
Existing kernel object trees are reused incrementally when their manifests are
present:

```sh
SIX_ROOT_SEQUENCE=1 \
SIX_LOADER_TRUST_ANCHOR=/secure/public/ta_sig.pem \
SIX_SIGNING_KEY=/secure/private/signing-key.pem \
SIX_EFI_SIGNING_KEY=/secure/private/efi-key.pem \
SIX_EFI_SIGNING_CERT=/secure/public/efi-cert.pem \
tools/six/run-root-trust-image.sh runtime-gate-v2
```

The gate boots a positive root plus signed negative images for a lookalike
policy token, a BSD compatibility ELF, and POWER authority that was restricted,
revoked, or closed before task replacement. A separate target uses the same
disk with an unsigned EFI loader and must remain outside the loader boundary.
The positive image must reach generation 2 and power off through `six_sysent`.
The negative images must fail at their named boundary. The certified run
requires KVM, Secure Boot OVMF state, and signing keys kept outside evidence:

```sh
SIX_LOADER_TRUST_ANCHOR=/secure/public/ta_sig.pem \
SIX_SIGNING_KEY=/secure/private/signing-key.pem \
SIX_EFI_SIGNING_KEY=/secure/private/efi-key.pem \
SIX_EFI_SIGNING_CERT=/secure/public/efi-cert.pem \
SIX_SECURE_OVMF_CODE=/secure/ovmf/OVMF_CODE_4M.secboot.fd \
SIX_SECURE_OVMF_VARS=/secure/ovmf/OVMF_VARS_4M.enrolled.fd \
tools/six/run-native-root-image.sh run1
```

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

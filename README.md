# SIX

SIX, Sinty Is not uniX, is the native kernel and platform under development for
Sinty OS. It starts from the FreeBSD 15.1 source lineage, but defines its own
application ABI, authority model, task identity, boot contract, and desktop
platform.

SIX is not a renamed FreeBSD system. FreeBSD ancestry supplies a mature kernel
base and maintained hardware work. Native SIX applications do not receive the
BSD syscall table or ambient Unix process authority. BSD/POSIX and Linux run as
explicit compatibility personalities under the same USH and MTS policy.

The project is not yet a certified replacement for the Linux kernel used by
Sinty OS. Current evidence covers reproducible amd64 and arm64 kernel builds,
native execution and authority handles, task replacement, Atom as PID 1 in the
existing image gate, and KVM runtime checks. Signed native launch-root work is
in progress.

## Architecture

- [SIX platform](six/README.md)
- [SXI application bundles](six/specs/SXI.md)
- [Native kernel subsystem](sys/six)
- [Build, test, and evidence tools](tools/six)
- [FreeBSD upstream README](README.FreeBSD.md)

## Source tree

| Path | Purpose |
| --- | --- |
| `six` | SIX architecture and platform contracts |
| `sys/six` | Native ABI, handles, grants, identity, and syscall table |
| `sys/amd64/conf/SIX` | amd64 SIX kernel configuration |
| `sys/arm64/conf/SIX` | arm64 SIX kernel configuration |
| `tools/six` | Reproducible builders, runtime gates, fixtures, and evidence |
| all other inherited paths | Pinned FreeBSD source base and local integration |

Build commands and current evidence are documented in
[tools/six/README.md](tools/six/README.md).

## Provenance and licensing

Original SIX files marked MPL-2.0 use the standard Mozilla Public License.
See [SIX licensing](LICENSE-SIX.md) for scope and contribution terms.

The upstream base is FreeBSD `releng/15.1` commit
`aadd58dddcbc78f4d5594827b46b5633552b15ce`. The `upstream` remote is read-only
for this project. Original copyright notices and licenses remain attached to
their files. See [COPYRIGHT](COPYRIGHT) and the license files in each source
subtree.

## Use of Generative AI

Maintainers may use generative AI tools as assistants while working on six. Non-trivial assisted commits disclose the tool, model, and scope of the work.

AI tools may assist with code comments, documentation, repetitive code, and issue triage. Maintainers make project decisions and review every assisted change before it is merged.

Use these trailers for non-trivial assisted commits:

```plain
Assisted-by: <tool>:<model-version>
AI-Scope: <what the tool generated and the prompt or a short prompt summary>
```

Single-line completions, renames, and formatting changes do not need trailers.

Coding agents must also follow [AGENTS.md](AGENTS.md) before changing files,
creating commits, or opening pull requests.

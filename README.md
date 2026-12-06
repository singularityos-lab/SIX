# SIX

SIX is the native kernel and platform for Sinty OS. It builds on FreeBSD 15.1
and provides a native application ABI alongside BSD and Linux compatibility
personalities.

- [Reproducible builds](tools/six/README.md)
- [Native ABI](docs/abi.md)
- [SXI bundles](docs/sxi.md)
- [Proposals](docs/proposals/README.md)
- [FreeBSD upstream README](README.FreeBSD.md)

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

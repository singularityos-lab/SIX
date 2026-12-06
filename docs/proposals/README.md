# SIX proposals

A proposal records a change to the native ABI, SXI format, compatibility
contract, authority model, or a public build interface. Add
`docs/proposals/NNNN-short-name.md` in the pull request that introduces the
design. Use the next unused four-digit number.

Use this structure:

```markdown
# NNNN: Title

Status: proposed

## User problem

Describe what users or integrators cannot do today.

## Design

Define the behavior and give short accepted and rejected examples where applicable.

## Compatibility

Describe the impact on existing binaries, bundles, data and build workflows.

## Diagnostics

List new or changed status codes, errors and their trigger conditions.

## Implementation

Identify the kernel, SDK, loader, tools and documentation affected.

## Tests

List the conformance cases and compatibility checks.

## Alternatives

Record the alternatives and the tradeoff behind the proposed design.
```

The maintainer changes the status to `accepted` after approving the design.
An accepted proposal and its implementation must agree before release. A
superseding proposal names the earlier proposal and records any compatibility
commitments it changes.

# SIX Native Image

SXI is the native image and application bundle format. The desktop discovers
application bundles by their `.sxi` suffix. Native executables can be
extensionless. The loader admits images by their authenticated contents and
declared ABI.

| Bundle path | Content |
| --- | --- |
| `SXI/Manifest.cbor` | Deterministic CBOR manifest with identity, version, entry points and payload inventory |
| `SXI/Signatures/Manifest.cose` | Detached signature over the manifest |
| `SXI/Signatures/Publisher.certs` | Publisher certificate chain |
| `Images/<arch>/` | At least one declared entry image for a supported architecture |
| `Helpers/`, `Resources/`, `Icons/` | Optional declared payload |

- Atom verifies the publisher and payload before admitting the image. Publisher
  identity and the application ID identify the application. The release digest
  identifies one immutable release.
- The manifest binds file paths, types, modes, sizes and digests. Entry points
  declare their architecture and execution personality.
- Application state lives outside the immutable release. Update slots support
  trial activation and rollback while retaining the application's identity.
- Launch authority depends on system policy and the grants supplied to the
  application.

See the [native ABI](abi.md) for the SDK and kernel interface.

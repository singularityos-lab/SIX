# SIX native ABI

| Item | Contract |
| --- | --- |
| Architectures | amd64 and arm64 |
| C SDK | Freestanding, static `libsix.a` |
| Public declarations | [six.h](../tools/six/native-sdk/include/six/six.h) |
| Kernel interface | [Native syscall table](../sys/six/syscalls.master) |
| Versioning | The SDK has its own major and minor version. A program queries the kernel ABI epoch and feature bits before using an optional facility. |

- A native image enters the SIX syscall personality after kernel admission.
  BSD and Linux images use their respective compatibility personalities.
- Native code uses typed handles with explicit rights for images, tasks and
  resources. Authority comes from the launch context and granted handles.
- SDK calls return a SIX status. Check it before reading call outputs. For
  nonblocking event reads, `SIX_STATUS_WOULD_BLOCK` means no event is ready.
- Native process and memory operations act within a task's assigned domain.
  Service and resource access follows the active USH policy.

See [SXI bundles](sxi.md) for application packaging.

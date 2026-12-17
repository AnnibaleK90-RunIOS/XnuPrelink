# XnuPrelink

XNU kernelcache and `MH_FILESET` prelink emitter and ABI inspection toolkit for UniXNU.

- Supports dynamic 16 KiB (`0x4000`) and 4 KiB (`0x1000`) page-size segment layout, `MH_FILESET` collection rebasing, interior symbol addend binding (including `FairPlayIOKit` and AMFI), and pruning of unprelinked `IOKitPersonalities`.

Build and interface details: [documentation](https://unixnu.com/drivers/xnu-prelink). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).

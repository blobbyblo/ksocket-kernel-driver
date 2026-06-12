# ksocket-kernel-driver

> **Archived.** Extracted from private repos for reference. No guarantee it compiles or runs on any current version of Windows. Detection status versus modern anti-cheats is unknown.

Kernel-mode TCP server used as the communication layer in xtc.ninja, a private game modification utility. Written December 2020 and used throughout the project's development until we moved to a different IPC approach.

### The communication method

The standard paths for kernel-usermode communication involve either IOCTL (requires a device object and dispatch routines, produces a named device that anti-cheat drivers can enumerate) or shared memory schemes that need some form of synchronization primitive. ksocket takes a different route: it brings the [Berkeley socket API](https://github.com/wbenny/ksocket) into kernel space, letting the driver act as a TCP server on localhost. The usermode client connects over a standard socket, sends a fixed-size request packet, and reads back the result.

The advantage is that nothing is exposed as a named device object or registry entry. The tradeoff is the initialization overhead of the ksocket stack and its associated detection surface. At the time, this was flagged by EAC but not BattlEye.

### Proof of concept operations

The included request types (read/write virtual memory, remote allocation, module base lookup) are illustrative of how this was used in xtc.ninja rather than the point of the repo. The structure of the dispatcher shows how you'd extend or replace them.

PiDDB cleanup and the MmUnloadedDrivers zeroing in `entry.cpp` are mapper-dependent extras. In modern times, (or so I believe) some manual mappers can now handle these for you.

### Structure

```
shared/
  handler_shared.h   request/response structs, packet magic, port
driver/
  entry.cpp          driver entry, optional PiDDB clean, communication setup
  comms.h            ksocket server thread, client handler, request dispatcher
  utils.h            PiDDB clean, thread hiding (DKOM), module lookup, pattern scan
```

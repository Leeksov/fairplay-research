# The FairPlay Core: FairPlayIOKit UserClient, fairplayd/fpsd RPC, LSKD and Transport (Mach/XPC)

This part of the system is the "central spine" of the FairPlay stack on macOS: the kernel extension `com.apple.driver.FairPlayIOKit` (hereafter "the kext") with its UserClient selectors; the user-space daemons `fairplayd` (services `com.apple.fpsd`, `com.apple.unfreed`, `com.apple.arcade.fpsd` and others), `lskdd` and `fairplaydeviceidentityd`; and the transport between them — IOKit `io_connect_method`, the MIG subsystems (`request1200/1201/1202`, and the reverse RPCs 502/700 from the kernel to the daemon), host special ports, and libxpc. The group's reports reconstruct the interfaces (request/reply ABIs, selector tables, the lifecycle of objects and Mach rights) at the level of the original machine code, but nearly everywhere they state explicitly that a successful native "daemon ↔ kext" transaction was never observed. This chapter describes architecture and interaction; specific cryptographic procedures, key material and check bypasses are intentionally out of scope.

---

## 1. Component map

```mermaid
flowchart TD
  subgraph US["User space"]
    App["Client (CoreFP.framework)"]
    FPD["fairplayd<br/>com.apple.fpsd / com.apple.unfreed / com.apple.arcade.fpsd"]
    LSKDD["lskdd"]
    FPAM["fpassetmanagerd<br/>FPAssetService"]
    FPDI["fairplaydeviceidentityd"]
    LD["launchd (PID 1)"]
    XPC["libxpc"]
  end
  subgraph KS["Kernel (XNU boot kernel collection)"]
    HSP["host special ports table"]
    KEXT["com.apple.driver.FairPlayIOKit<br/>UserClient + provider"]
    AES["IOAESAccelerator"]
    PAGER["Apple-protected pager"]
  end
  App -- "MIG request1200/1201/1202" --> FPD
  FPD -- "IOKit selectors 21/22/23" --> KEXT
  LSKDD -- "IOKit selectors 1/6/18/19" --> KEXT
  FPDI -- "IOKit selector 26" --> KEXT
  LSKDD -- "NSXPC" --> FPAM
  LD -- "host_set_special_port (MIG 413)" --> HSP
  KEXT -- "host_get_special_port" --> HSP
  KEXT -- "RPC 502 via slot 17" --> FPD
  KEXT -- "AES handoff" --> AES
  PAGER -- "page callback" --> KEXT
  XPC -. "audit token / reply context" .-> FPD
```

### 1.1 Binary images and services

| Component | Where it lives | Role (per the group's reports) |
| --- | --- | --- |
| `com.apple.driver.FairPlayIOKit` | Boot kernel collection | IOService provider + UserClient; 17 synchronous selectors; two protected (obfuscated) dispatchers, "core1" (LSKD) and "core2" (app/message/sample); AES handoff to `IOAESAccelerator`; VM pager callback for protected pages; initiates the reverse RPCs 502/700 into user space |
| `fairplayd` | `/usr/libexec`, arm64e | The main FairPlay daemon. Checks in five Mach services, MIG server for `request1200..1202` (fpsd) and RPC 502 (callback from the kernel). Client of IOKit selectors 21/22/23 |
| CoreFP (`CoreFP.framework`) | dyld shared cache / framework | Client side of fpsd: `request1200/1201/1202` serializers, reply parsing, client-side big-number arithmetic for 1201 |
| `lskdd` | daemon | Client of selectors 1, 6, 18, 19 (the kext's LSKD interface); NSXPC client of `com.apple.fpassetmanagerd` |
| `fpassetmanagerd` | daemon | NSXPC service `FPAssetService` (6 methods: fetch asset / bundle version / refresh) |
| `fairplaydeviceidentityd` | daemon | Client of selector 26 (`ucSendFPMessage`); nominally associated with selector 40 (FPDI) |
| `launchd` (PID 1) | `/sbin/launchd` | Publishes `HostSpecialPort` from a plist into the host special ports table (MIG 413) |
| XNU kernel | KC | `host_get_special_port`/`host_set_special_port`, IOKit MIG (2862/2865 …), VM copy/copyout, Apple-protected pager |
| libxpc | shared cache | Receiving XPC messages, reply context, audit token, transaction/dirty-process control |
| RAX | researcher's emulator | Runs `fairplayd` as a guest process with a Mach-message bridge to the host (not part of Apple's stack) |

### 1.2 Kernel classes and objects

| Class / type | Purpose |
| --- | --- |
| FairPlay UserClient (`initWithTask`, `clientDied`, `clientClose`) | IOKit entry point; stores the owner task (used for task-backed memory descriptors); a "client died" state byte at offset 244 |
| FairPlay provider (vtable with slots `+0x8a0..+0xa28`) | The actual operations; UserClient bodies call the provider through authenticated virtual slots |
| `site.FPAESParameters` | Typed AES parameter object for selectors 20/21 (104 B allocation) |
| `site.FPByteArrayStreamInternal` | 32 B "byte stream" object for selector 21 input/output |
| `site.LSKDDispatchStream` | 160 B LSKD request/response object (compact TLV stream) |
| `site.KDDecryptParamsArray_t` / `site.KDDecryptParams` | Cached vector (1024 slots of 512 B) of LSKD contexts |
| `site.LSKDSecureTime` | 64 B "secure time" object with an embedded RW lock |
| `IOGeneralMemoryDescriptor` / `_IOMemoryDescriptorMixedData` | Task buffer descriptors and metadata (40 B owner + 48 B backing) |
| Apple-protected pager + FairPlay callback record | Decrypts/fills pages of protected binaries on page fault |

---

## 2. The FairPlayIOKit IOKit surface

### 2.1 Request path

```mermaid
sequenceDiagram
  participant D as Daemon (fairplayd / lskdd / fairplaydeviceidentityd)
  participant F as IOKit.framework
  participant M as Kernel MIG stub is_io_connect_method
  participant R as FairPlay router
  participant U as UserClient body
  participant P as Provider
  participant C as Obfuscated core
  D->>F: IOConnectCallStructMethod(conn, selector, in, inSize, out, &outSize)
  F->>M: mach_msg2 MIG 2865 (COPY_SEND conn + MAKE_SEND_ONCE reply)
  M->>R: IOUserClient::externalMethod
  Note over R: bitmap of 40 entries, 48 B records<br/>(flags 3, fixed in/out counts)
  R->>U: direct call or thunk through the vtable
  U->>P: provider vtable slot (PAC IA)
  P->>C: core1/LSKD, core2/app, or versioned core
  C-->>P: status
  P-->>U: result
  M-->>D: MIG reply 2965 on the request reply right - inline result + RetCode
```

An important detail from `fairplay_sync_selector_map`: the selector is not echoed in the reply, and packet sizes are not unique (for example, 84/56 B is shared by selectors 1, 22 and 23; 116/84 B by 6, 20 and 40). Attributing a trace therefore requires the selector from the request, the provenance of the connection port, and pairing by reply right.

### 2.2 Synchronous selector table (build 26C5047e)

All 17 entries match between the reference and the installed collection (structure, symbols, slots, PAC discriminators).

| Sel | In/Out, B | UserClient method | Provider (obfusc.) | Role / known client |
| ---: | --- | --- | --- | --- |
| 1 | 0/4 | `uOxAg` (thunk) | `wT74ohNhs04Oy` | LSKD query (operation `0x1B5B`), client `lskdd` |
| 6 | 32/32 | `initKextSession` | `R2nPsUOYx6h` | LSKD session message (`0x1B5C`), `lskdd` |
| 16 | 608/608 | `DSSessionDongleProcessKey` | `KDDSSessionDongleProcessKey` | Provider returns a constant error |
| 18 | 3096/3096 | `ProcessEncryptedData` | `WkhY6wTBlbHrpaT0` | LSKD core `_zgcqcxw1qve0CY`, `lskdd` |
| 19 | 3088/3088 | `GetReEncryptionVault` | `KDGetReEncryptionVault` | LSKD vault, `lskdd` |
| 20 | 32/32 | `ucDecryptOneSample` | `yt8uPOVu` | core2 sample operation (`_RUD5XlDtQjk`) |
| 21 | 552/552 | `ucRunVersioned` | `qtQQt` | versioned core `_UeFdbi`, `fairplayd` |
| 22 | 0/4 | `ucGetVersion` | `uOxAg` | version, `fairplayd` |
| 23 | 0/4 | `ucGetProtocolCapabilities` | `Q5TC6` | capabilities, `fairplayd` |
| 26 | 16/16 | `ucSendFPMessage` | `uej58Beal` | FP message (map/copy in/out), `fairplaydeviceidentityd` |
| 30 | 1028/1028 | `ucGenerateSeed` | `Dqyxc6zf2Sv` | provisioning seed |
| 31 | var/var | `ucExchangeWithHoover` | `KLzN` | exchange with an external service (`AppleSTDP2700`) |
| 32 | 124/16 | `ucGetEncryptedSeedSegment` | `LDdKLPm0` | seed segment |
| 33 | 2052/2052 | `ucGenerateInFieldSeed` | `Fd7DxKaV3` | in-field seed |
| 34 | 2008/2008 | `ucEncryptSUInfo` | `fDkV4Su` | SU info |
| 35 | 140/140 | `ucEncryptWithWrappedKey` | `J8i0aN2gZ6hA3nG` | wrapped-key operation |
| 40 | 32/32 | `ucSendFPDIMessage` | `n4HesG39n` | FPDI; provider returns a constant error |

Observations:

- **The names are misleading.** The UserClient method for selector 1 is called `uOxAg`, but the provider with that same name serves selector 22. The providers for selectors 16 and 40 consist of 3 instructions and return constants (`0xffff58a1`, `0xffff5bd1`); even so, the UserClient wrapper for selector 40 still performs buffer map/copy. In total, 22 "stub" providers with a constant error were found — they must not be described as implemented algorithms.
- **Two-level status.** The method's external `RetCode` and the provider status embedded in the output structure are different channels (detailed for selector 21, see §5).

### 2.3 Opening a connection and access rights

`initWithTask` returns false if the task holds none of the three access entitlements (`com.apple.private.FairPlayIOKitUserClient.access` and related ones), and `IOService::newUserClient` turns that into `kIOReturnBadArgument` (`0xe00002c2`). This finding is central to the emulation experiments: when `fairplayd` runs under RAX, the emulator substitutes **its own host task** in `io_service_open_extended` (MIG 2862), and the kext logs the "missing entitlement" diagnostic specifically for the RAX process (`rax_fairplay_open_observation`, `zut_trace`). The transport itself succeeds (the trap returned 0), while the application-level result is a null connection.

```mermaid
flowchart LR
  A["io_service_open_extended (MIG 2862)"] --> B["IOService::newUserClient"]
  B --> C["UserClient initWithTask"]
  C --> D{"Task holds one of the three access entitlements?"}
  D -- yes --> E["Connection established"]
  D -- no --> F["initWithTask returns false"]
  F --> G["kIOReturnBadArgument 0xe00002c2<br/>null connection"]
```

Comparing the archived and installed `fairplayd` (`fairplayd_archive_installed_*`): `__TEXT,__text`, 27 file-backed sections and the chained fixups are byte-for-byte identical; only the signature size fields differ. The installed image adds the `adi-client` entitlement (link to ADID); the rest of the FairPlayIOKit access is the same.

### 2.4 UserClient lifecycle

```mermaid
stateDiagram-v2
  [*] --> Open: IOServiceOpen / initWithTask(entitlements)
  Open: client[244] = 0
  Open --> Open: normal operation - externalMethod dispatches selectors
  Open --> Died: task-owner teardown
  Open --> Died: no-senders on conn
  Died: FairPlay clientDied sets client[244] = 1
  Died --> Closed: inherited handler calls clientClose
  Closed --> [*]
```

Byte 244 is written, but no explicit read of it was found in the 55 named UserClient methods — its meaning is unknown (`fairplay_userclient_death_state`).

---

## 3. Protected kernel dispatchers (core1 / core2)

The `obfuscated_routines` report (a catalog of 4359 IDB functions, 4092 obfuscated candidates) establishes that the computation is hidden behind two "protected dispatch" mechanisms: frame-address-dependent encoding, mutable global state, byte-bank tables, and indexed PAC-authenticated branches. The authors stress that this is **not proof** of a bytecode VM, but rather protected control/data dispatch.

| Mechanism | Purpose | Conventions |
| --- | --- | --- |
| core1 (LSKD) | `lskdd` requests (selectors 1, 6, 18, 19) | The wrapper allocates a 16 KiB aligned workspace (`_IOMallocAligned`); statuses are encoded as an offset from "raw success" |
| core2 (app/message) | Selectors 20, 26 and others | Shared dispatcher; encoded operation at frame+0x10, result at +0x14, arguments at +0x28; status is often XOR-encoded |
| versioned core | Selector 21 (`_UeFdbi`) | Separate dispatch point |

```mermaid
flowchart LR
  subgraph Sel["Selectors"]
    S1["1 / 6 / 18 / 19"]
    S2["20 / 26 / others"]
    S3["21"]
  end
  S1 --> C1["core1 (LSKD)<br/>16 KiB aligned workspace"]
  S2 --> C2["core2 (app/message)<br/>op at frame+0x10"]
  S3 --> C3["versioned core _UeFdbi"]
```

The key methodological technique is algebraic normalization of operation tags. The wrapper writes `x XOR tag` and `K - x` into the frame, where `x` depends on the frame address; the dispatcher subtracts/XORs back and recovers `tag` and the constant independently of the address. This was proven with modular arithmetic (and checked on 100 005 values), which made it possible to match wrappers to tags without executing the protected code. Tags were recovered for provider start/stop, context construction, the sample operation, and a task-associated operation.

Other facts from the same report: 732 "orphan" executable ranges (~291 KB) that cannot be excluded from CFG analysis; ten internal bodies access `kern.monotonicclock`; NVRAM helpers work with `com.apple.System.fp-state` under `IODeviceTree:/options`.

---

## 4. LSKD: the kernel request/response subsystem for `lskdd`

### 4.1 Request model

LSKD is an internal "request/response" protocol inside the kext that serves `lskdd`. Its template has been fully reconstructed at the structural level:

```mermaid
flowchart TD
  W["Provider wrapper<br/>sel 1/6/18/19, start/stop, avd, vault, allowed"] --> CR["Create LSKDDispatchStream<br/>160 B: header=1, opcode, limits, inline 128 B"]
  CR --> AF["Append fields: tag 0x72 (u64 context), span fields, u32 fields<br/>field format: BE16 tag | BE16 length | payload"]
  AF --> EX["Execute: _TdtbU9WbbSyE1sdsj<br/>16 KiB workspace + 4 KiB typed alloc, 52 B partial header"]
  EX --> DSP["core1 dispatcher<br/>metadata getter: header@+0, opcode@+4"]
  DSP --> TREE{"signed-32 decision tree (14 nodes)"}
  TREE --> OPS["12 operations"]
  TREE --> DEF["default error"]
  OPS --> RS["Response stream: read u32/u64 fields by tag<br/>(0x65, 0x69, 0x88, 0x8C...)"]
  DEF --> RS
  RS --> REL["Release request/response"]
```

| Operation | Source |
| --- | --- |
| `0x1b59` / `0x1b5a` | provider start / stop |
| `0x1b5b` | selector 1 query (`wT74ohNhs04Oy`); reply: opcode check and u32 field `0x65` |
| `0x1b5c` | selector 6 session (`R2nPsUOYx6h`), span field `0x66` |
| `0x1b69` | scalar64 |
| `0x1b6a` | AVD permission |
| `0x1b6b` | re-encryption vault |
| `0x1b6c` | "allowed" |
| `0x1b67/68/6d/6e` | standalone fixtures only |

The completeness claim for the selector was proven for all 2^32 opcode values (SMT) under the declared assumptions; this does not imply successful processing.

### 4.2 Handlers and lookup

- Eight operations use a shared "access bridge" that looks up tag `0x72` in the packet; operation `0x1b5c` uses a "span bridge" for tag `0x66`. Both call a single compact-record lookup implementation that returns a pointer into the packet and a 16-bit length without copying.
- When the length is 8, the value bridge converts big-endian to native u64; on error it writes nothing (`lskd_values`).
- The vault and allowed providers use the same lookup table; a "zero-entry" rejection was found (`lskd_lookup`, `lskd_state`).

### 4.3 Start state: context vector, locks, SecureTime

```mermaid
flowchart TD
  ST["start (0x1b59)"] --> L["RW-lock construction<br/>(IORWLockAlloc via record adapter) -> published cell"]
  L --> SP["Seed publication"]
  SP --> V["Vector KDDecryptParamsArray_t (8 KiB)<br/>-> 1024 x KDDecryptParams (512 B)"]
  V --> VS["Each non-empty slot: 512 B overwrite, 64-word permutation,<br/>transformed (encoded) pointer stored in the vector"]
  VS --> CL["Cached-lock release, completion record"]
  CL --> Q{"SecureTime already exists?"}
  Q -- yes --> OK["raw success"]
  Q -- no --> A["Alloc LSKDSecureTime 64 B"]
  A --> PUB["Pointer published BEFORE the result is checked"]
  PUB --> RW["Embedded RW lock @+0x18"]
  RW --> CLK["kernel_sysctlbyname kern.monotonicclock -> 4 B clock"]
  CLK --> WR["Write encoded clock fields, unlock"]
  WR --> OK
```

Observations:

- **Context codec** (`lskd_context_codec`, `lskd_context_return`): the writer and reader implement mutually inverse representations of the 512 B context and the slot pointer; after use, the context is re-encoded and the RW lock is released.
- **SecureTime** (`lskd_clock_*`, `lskd_context_compare`, `lskd_reader_lineage`): when the stored clock value is zero, the reader writes a fresh reading; otherwise it compares `fresh > stored`; the accumulator implements a "high-water mark" of elapsed time. The authors explicitly note that no branch has been proven to mean "accept/reject/expiry" — these are only local comparison contracts.
- "Raw success" does not mean full initialization: both the null branch of the SecureTime allocation and a non-zero constructor status lead to the same shared success return (`lskd_secure_time`).

### 4.4 Selector 18 and operations 1/2/4/5

`ProcessEncryptedData` (sel 18) → provider → core `_zgcqcxw1qve0CY` (6 arguments). Reconstructed: workspace initialization (136 frame-pointer saves, clearing of 1096 B), input shape validation, allocation of regions for input and output, an entropy request via `_kernel_read_random` (import → `read_random`; corecrypto PRNG registration via `_register_and_init_prng`), cleanup and status publication (`lskd_core_*`, `lskd_input_buffers`, `lskd_writers`).

A shared "operation preflight" for internal operations 1/2/4/5 first calls `initKernelAESHW()`; a non-zero result goes to the context re-encode/release path. Operations 1/5 have a threshold branch between short-copy and prefix-suffix, and staging of a 16 B context window into `performHWAESOnBuffer` (argument roles `IOAESIV*`/`IOAESKeyData*`) — here the chapter limits itself to the fact that "LSKD hands data off to the hardware AES provider".

```mermaid
flowchart LR
  S18["sel 18 ProcessEncryptedData"] --> PR["Provider WkhY6wTBlbHrpaT0"]
  PR --> CORE["core _zgcqcxw1qve0CY (6 args)"]
  CORE --> PF["Operation preflight (ops 1/2/4/5)<br/>initKernelAESHW()"]
  PF -- "non-zero" --> RE["Context re-encode / release"]
  PF -- "zero (ops 1/5)" --> HW["performHWAESOnBuffer<br/>16 B context window staging"]
  HW --> AESP["Hardware AES provider"]
```

### 4.5 `lskdd` ↔ `fpassetmanagerd`

`lskdd` opens an NSXPC connection to `com.apple.fpassetmanagerd` and sets up a 6-method `NSXPCInterface`; `fpassetmanagerd` exports these methods via `FPAssetService`:

| Method | Reply |
| --- | --- |
| `fetchAssetWithID:reply:`, `fetchAssetFromBundle:assetType:assetID:reply:` | `NSData` + `NSError` |
| `getCurrentBundleVersionWithReply:`, `getCurrentBundleVersionForBundle:reply:` | `uint32` |
| `forceRefreshWithReply:`, `forceRefreshForBundle:reply:` | `NSError` |

`lskdd` turns the asynchronous replies into time-bounded synchronous calls and publishes the buffer/length through caller-supplied pointers; three call sites select these wrappers. Any further handoff of the bytes to FairPlayIOKit has not been established.

```mermaid
sequenceDiagram
  participant L as lskdd
  participant A as fpassetmanagerd (FPAssetService)
  L->>A: NSXPC call, e.g. fetchAssetWithID:reply:
  Note over L: caller blocks with a time bound
  A-->>L: async reply (NSData + NSError / uint32 / NSError)
  Note over L: buffer and length published via caller pointers
```

---

## 5. Selectors 20 and 21: the sample and versioned paths with AES hardware

### 5.1 Selector 21 `ucRunVersioned` (client `fairplayd`)

```mermaid
flowchart LR
  C["fairplayd: encoded capability cache"] --> G["bit3/5/6 gates, mode 1/2/5/6"]
  G --> A["IOConnectCallStructMethod sel=21, 552 B in=out"]
  A --> U["UserClient: IN/OUT check, count #lt;= 512"]
  U --> P["provider qtQQt: 11 args, task from UserClient"]
  P --> K["_UeFdbi: 10 args"]
  K --> S["FPByteArrayStreamInternal input/output"]
  S --> L["lock adapter: IOLockLock / IORWLockWrite / none"]
  L --> H["FPAESParameters -> _initKernelAESHW"]
  K --> R["provider status -> OUT+0x224, count -> OUT+0x220, method RetCode 0"]
```

Key established contracts (`versioned_*`):

- **Capabilities** (selector 23) are cached by the daemon in encoded form; bits 3/5/6 select the preparation branches and the "operating mode". Modes 2 and 5 are admitted by the kernel (admission marker).
- **Three different counts**: the structure size of 552 B, the initial count value of 512, and the count returned by the provider. The wrapper does not upper-bound the returned count — shown with abstract counterexamples 256/513; the decompiled C wrongly shows a constant 512.
- **Status**: when the provider status is non-zero, it is written to `OUT+0x224`, the count is not updated, and the external RetCode = 0. A missing AES provider yields `0xffff5a5e`; the daemon re-encodes the IOKit result with its own XOR encoding.
- **Hardware readiness** (`versioned_hardware_admission`): `_initKernelAESHW` checks a readiness byte; the cold path performs service discovery with a timeout; a missing service → `0xffffffd8` → written as the status.
- Stream (`versioned_stream_*`): a backward scan of the input up to a marker byte, parsing of three u32 header words, preparation of a 512 B output buffer.

```mermaid
flowchart TD
  I["_initKernelAESHW"] --> RB{"Readiness byte set?"}
  RB -- yes --> RDY["Hardware ready"]
  RB -- no --> DISC["Cold path: service discovery with timeout"]
  DISC --> F{"Service found?"}
  F -- yes --> RDY
  F -- no --> E["0xffffffd8 -> written as status"]
```

### 5.2 Selector 20 `ucDecryptOneSample`

General shape of the path (`fairplay_selector20_*`, `sample_*`):

```mermaid
flowchart TD
  S["sel 20 (32 B) -> core2 sample-operation tag"] --> RH["Registry/context hit<br/>(look up a previously created context)"]
  RH --> AP["FPAESParameters (31 B initialized) + lock acquisition"]
  AP --> IH["_initKernelAESHW"]
  IH -- "initializer error" --> ER["Release lock, free FPAESParameters<br/>status 0xffff5bea"]
  IH --> TD["Task-backed descriptors: destination, source<br/>IOMemoryDescriptor::withAddressRange<br/>task saved by UserClient at open, null task -> kernel type"]
  TD --> CO["Coordinator: stream of u32 sample sizes"]
  CO --> BP["Buffered path: accumulate 16 B-aligned parts<br/>in an 8 KiB workspace"]
  CO --> DP["Direct path: pass the samples descriptor whole<br/>(if an element is larger than 8 KiB)"]
  BP --> SUB["AES accelerator submission"]
  DP --> SUB
  SUB --> WB["Writeback from kernel staging<br/>into the destination descriptor"]
  WB --> CMP["Complete/release descriptors<br/>embedded 0 or 0xffffffea"]
  CMP --> CONT["Continuation writes 1 into the shared state byte<br/>read by selector 21"]
```

Synchronization (`sample_lock`): the acquire/release adapters choose an explicit mutex, a cached RW lock, or "no primitive"; the exact symbols `IOLockLock`/`IOLockUnlock`/`IORWLockWrite`/`IORWLockUnlock` were matched. The application payload is not copied into the message — it stays in the task's address space and passes through the descriptors.

### 5.3 MixedData and descriptor memory

`_IOMemoryDescriptorMixedData` (an `OSObject` subclass, 40 B) is the metadata owner at descriptor+0x90: it holds data/used/capacity; the backing is a 48 B element from a typed zone (startup creates a table of 22 size classes). Release: last `release` → CAS → private `free` → backing retirement → object deletion (`mixed_data_*`). This relates to the DMA constraints of descriptors on the sample path.

```mermaid
stateDiagram-v2
  [*] --> Live: allocated (40 B owner + 48 B backing)
  Live --> Releasing: last release
  Releasing --> Freeing: CAS
  Freeing --> Retired: private free, backing retirement
  Retired --> [*]: object deleted
```

### 5.4 VM pager for protected pages

The Apple-protected pager (`fairplay_vm_page_request`, `fairplay_vm_pager_cache`): on a page fault it takes the backing page and fills the UPL; each 16 KiB VM page is processed as four 4 KiB chunks — chunks outside the protected range are copied, chunks inside it are passed to the FairPlay page callback. A non-zero callback result → UPL abort; the retry path requests a 10 ms timeout. The pager cache separately reference-counts the callback record (which can be shared between pagers) and the pager itself (reused only when all eight fields match).

```mermaid
flowchart TD
  PF["Page fault"] --> BK["Take backing page, fill UPL"]
  BK --> SPLIT["Split 16 KiB VM page into four 4 KiB chunks"]
  SPLIT --> IN{"Chunk inside protected range?"}
  IN -- no --> CP["Copy chunk"]
  IN -- yes --> CB["FairPlay page callback"]
  CB --> RES{"Callback result non-zero?"}
  RES -- yes --> AB["Abort UPL<br/>retry path requests 10 ms timeout"]
  RES -- no --> DONE["Chunk filled"]
  CP --> DONE
```

---

## 6. fpsd: the CoreFP ↔ fairplayd MIG protocol (`request1200/1201/1202`)

### 6.1 Overall session flow

```mermaid
sequenceDiagram
  participant App as Client (CoreFP)
  participant D as fairplayd (com.apple.fpsd)
  App->>D: request1200 (64 B + OOL DER, audit trailer)
  Note over D: admission - audit token -> SecTask entitlements<br/>PID, FPDI dictionary, pool slot (50 x 896 B)
  D-->>App: reply 212 B - 128 B inline, OOL cert, 3 u32, send right (session port)
  App->>D: request1201 on the session port (164 B - scalar + 128 B)
  D-->>App: reply 1301, 36 B status
  App->>D: request1202 (OOL) on the control/session endpoint
  D-->>App: 36 B error or 72 B complex reply (OOL)
  Note over D: kevent(EVFILT_PROC) on the client PID -> slot retirement
```

### 6.2 request1200 — session creation (`fpsd1200_*`)

| Stage | What was established |
| --- | --- |
| MIG stub | Checks of the complex bit, a single OOL descriptor, a 64 B size, the trailer (≥32 B audit). Errors −304/−300/−309 |
| Application wrapper | 14 arguments → 104 B payload into the shared protected dispatcher; 7 output fields are copied into the reply |
| Admission | Exact copy of the 32 B audit token → `SecTaskCreateWithAuditToken`; key `fairplay-client` (number/text), then the Boolean `com.apple.private.fpsd.client`; failure → `0xffff5bbb` |
| Identity | libbsm PID extractor; entitlement dictionary `com.apple.private.fairplay.FPDI` (`client-identifier`, `capabilities`) |
| Pool | One-time (once/lock) allocation of 44 800 B = 50 slots × 896 B; slot state markers |
| Context | `arc4random` → 624-word MT-compatible state mixed with the clock; consumption of the client's 756 B DER certificate |
| Output | `vm_deallocate` + a new VM allocation, copy of the daemon's DER leaf (719 B) into the OOL output; fdpc prefix field |
| Port | `CFMachPortCreate` (shared callback), stored in the slot, run-loop source, one-shot `kevent` process-exit watch on the audit PID; publication of 7 fields; successful 212 B reply |
| Errors | NULL from CF → 36 B error; `kevent=-1` → invalidate/release CF port, restore marker, 36 B with status −1 |
| Retirement | Callback on the process event: PID matches the slot's encoded field → reset fields, invalidate/release CF, clear the reference |

```mermaid
flowchart TD
  R["request1200 arrives"] --> STUB{"MIG stub checks<br/>complex bit, 1 OOL, 64 B, audit trailer"}
  STUB -- fail --> E1["Error -304 / -300 / -309"]
  STUB -- ok --> ADM{"Admission: SecTaskCreateWithAuditToken<br/>fairplay-client, com.apple.private.fpsd.client"}
  ADM -- fail --> E2["0xffff5bbb"]
  ADM -- ok --> ID["Identity: PID + FPDI entitlement dictionary"]
  ID --> POOL["Pool slot (50 x 896 B)"]
  POOL --> CTX["Context + client DER certificate"]
  CTX --> OUT["OOL output: daemon DER leaf (719 B)"]
  OUT --> PORT{"CFMachPortCreate + kevent process-exit watch"}
  PORT -- "CF NULL" --> E3["36 B error"]
  PORT -- "kevent = -1" --> E4["Invalidate/release CF port, restore marker<br/>36 B status -1"]
  PORT -- ok --> OK["212 B success reply with session send right"]
```

The "CoreFP serializer ↔ daemon stub/wrapper ↔ CoreFP parser" contract is closed locally (`fpsd1200_contract`), but the result of the protected operation is replaced by fixtures.

### 6.3 request1201 — an in-session operation

- The daemon selects the session by comparing the received local port name with `CFMachPortGetPort` of the stored CF reference and with the slot state marker; failure → `0xffff5b37`, the marker is rolled back, and the CF reference is kept (`fpsd1201_session`). An end-to-end replay "client serialization → daemon → client parser" yields the same status (`fpsd1201_client`).
- The client side (CoreFP) prepares the 128-byte input using its own big-number library with an encoded limb representation. The reports `fpsd1201_import/export/comparison/shift/subtraction/operand/reduction/product/auxiliary/consumer` reconstruct its primitives one by one (big-endian import/export, signed comparison, shifts, subtraction, Montgomery precomputation, multiplication and exponentiation) and check them against an independent integer oracle. `fpsd1201_caller/handoff` show that the result is passed to the `request1201` builder unchanged; the call is skipped if the control scalar is < 2.
- Also involved are a seed generator (MT-compatible expansion + time, `fpsd1201_seed`) and a shared 9-byte context prefix that matches between client and daemon (`fpsd1201_workspace`).

### 6.4 request1202 — control endpoint and OOL

First, the port name is compared with the port extracted from the CF object of the `com.apple.fpsd` service (the control endpoint); otherwise the session markers are scanned and a slot in the state following 1201 is selected. The stub accepts one OOL descriptor, frees the input after the application returns, and builds a 36 B error or a 72 B complex reply. Within the selected session, for some operation words, a "digest + block transform" path with an OOL reply is observed (`fpsd1202_*`).

```mermaid
flowchart TD
  R["request1202 (1 OOL descriptor)"] --> C{"Port name == port of the com.apple.fpsd CF object?"}
  C -- yes --> CE["Control endpoint path"]
  C -- no --> SC["Scan session markers"]
  SC --> SL["Select slot in post-1201 state"]
  SL --> SP["Session path<br/>(some op words: digest + block transform)"]
  CE --> FR["Free input after application returns"]
  SP --> FR
  FR --> REP{"Result"}
  REP --> E["36 B error"]
  REP --> OK["72 B complex reply (OOL)"]
```

### 6.5 Session slot states

```mermaid
stateDiagram-v2
  [*] --> Free
  Free --> MarkerA: 1200 ok (session created)
  MarkerA --> MarkerA: 1201 fail - marker rolled back to A, CF kept
  MarkerA --> MarkerB: 1201 ok (post-1201)
  MarkerB --> MarkerB: 1202 session path - OOL reply
  MarkerA --> Free: process-exit kevent (PID match) - invalidate CF, reset fields
  MarkerB --> Free: process-exit kevent (PID match) - invalidate CF, reset fields
  MarkerA --> Free: kevent failure - invalidate CF, reset fields
```

(The exact marker values are in the reports; what matters here is the state machine itself.)

---

## 7. Reverse RPCs from the kernel to the daemon: RPC 502 and RPC 700

### 7.1 Path selection and host special ports

The kext does not hold its own port to the daemon: it obtains it from the host special ports table via `host_get_special_port`. According to the reconstructed dispatcher state: **mode 1 → slot 17 → RPC 502**, **any other mode → slot 34 → RPC 700**. All three direct callers found (text-pager clients) pass mode 1.

```mermaid
flowchart LR
  TP["Text-pager clients (3 callers)"] -- "mode 1" --> K["FairPlayIOKit"]
  K --> M{"Mode"}
  M -- "1" --> S17["host_get_special_port slot 17"]
  M -- "other" --> S34["host_get_special_port slot 34"]
  S17 --> R502["RPC 502 -> fairplayd (com.apple.unfreed)"]
  S34 --> R700["RPC 700 -> receiver unknown"]
```

| Slot | SDK name | Published by |
| --- | --- | --- |
| 17 | `HOST_UNFREED_PORT` | `fairplayd` plist: `com.apple.unfreed`, `HostSpecialPort=17` |
| 31 | `HOST_FAIRPLAYD_PORT` | `fairplayd` plist: `com.apple.arcade.fpsd`, `HostSpecialPort=31` |
| 34 | `HOST_MANAGEDAPPDISTD_PORT` | **Unknown** — no plist/job declares it |

Publication (`host_special_registration`, `host_special_publication_build`): launchd reads the integer `HostSpecialPort` (valid range 8..36) into a service field and calls `host_set_special_port` (MIG 413) → kernel: host-port conversion, range/task/port/caller/MAC-policy checks → slot replacement under a lock, releasing the old right. A subtlety: launchd updates its local cache **regardless** of the setter's return code, so the cache does not prove registration in the kernel.

```mermaid
sequenceDiagram
  participant P as fairplayd plist
  participant L as launchd (PID 1)
  participant K as XNU kernel
  participant F as FairPlayIOKit
  L->>P: read integer HostSpecialPort (valid 8..36)
  L->>K: host_set_special_port (MIG 413)
  Note over K: host-port conversion, range/task/port/caller/MAC-policy checks<br/>slot replaced under lock, old right released
  K-->>L: return code
  Note over L: local cache updated regardless of the return code
  F->>K: host_get_special_port (slot 17 or 34)
  K-->>F: send right (may be null)
```

Census (`host_slot34_setter_callers`, `host_special_getter_callers`, `host_table_references`): the boot collection has 7 direct setter calls (fixed slots 1, 2, 3, 10 and the variable MIG 413); 28 fixed getter calls — none for 17 or 34; FairPlayIOKit passes the index through protected dispatch. The IOKit main port is a separate global (MIG 205), used by `fairplayd` for discovery.

### 7.2 RPC 502: kernel → fairplayd (`com.apple.unfreed`)

```mermaid
sequenceDiagram
  participant K as kext (text pager, mode 1)
  participant H as host slot 17
  participant G as fairplayd MIG502 guard
  participant W as RPC502 worker
  Note over K: filename - strlen -> u32 len+NUL -> staging in ipc_kernel_map -> vm_map_copyin
  K->>H: request 88 B (kernel repr) / 80 B (user repr), OOL filename + audit trailer
  H->>G: delivered to com.apple.unfreed
  Note over G: checks of flags, extent, trailer
  G->>W: application call
  Note over W: startup prerequisite, environment, support runtime,<br/>sidecar files, certificate parser, issuer policy/chain,<br/>RSA public operation, cleanup
  W-->>G: status
  G-->>K: reply 384 B user / 392 B kernel - 2 OOL descriptors (16 B), records of 136 and 172 B
  G-->>K: or 36/44 B with an error
  Note over K: OOL copyin (vm copy object) -> copyout/discard -> kext parser
```

The RPC502 worker's internal stages:

```mermaid
flowchart TD
  W["RPC502 worker"] --> SU["Startup prerequisite: registered startup callback,<br/>90 000 B arena, built-in Apple certificates"]
  SU --> EN["Environment: csr_get_active_config,<br/>bootpolicy_get_security_mode"]
  EN --> RT["Support runtime: 2 rwlocks, sysctl kern.hv_vmm_present,<br/>dlopen CoreKE"]
  RT --> SC["Sidecar files: open/fstat/mmap/malloc/copy of the source file,<br/>parse .sinf (56 B record) -> .v5.supf (fallback .v4.supp)"]
  SC --> CP["Certificate parser (table-driven, 26-row X.509 schema, TLV, digests)"]
  CP --> IP["Issuer policy / chain: Root -> Apple FairPlay AAA CA / Apple Key Services CA"]
  IP --> RSA["RSA public operation (Montgomery square/multiply)<br/>+ PKCS#35;1-like block check"]
  RSA --> CL["Cleanup: unmap+close (main), close-only (supplemental)"]
```

What was established (`rpc502_*`):

- **Receive bridge** (`rpc502_receive_bridge`): 32 packets from the original kernel code reach the daemon's application-call boundary. An important finding about representation compatibility: 16 packets are rejected with `MIG_TYPE_ERROR` (−300) if entry-list validation increased the descriptor extent while the repeated extent stayed the same; the authors stress that this is a limitation of the model, not an observed native rejection.
- **Reply and copyin/copyout** (`rpc502_reply_bridge`, `rpc502_reply_copyin`, `rpc502_vm_handoff`): the reply's OOL descriptor flags select a direct VM copyin; the copy-object factory is connected to the original consuming-copyout and discard components through exact memory snapshots.
- **Resources** (`rpc502_ownership`, `rpc502_cleanup`, `rpc502_filename_custody`): per worker, 16 allocations, 6 frees, 2 open/mmap, 2 close, 1 unmap; the main mapping is released, while the supplemental one is still alive at return. The filename address is passed by reference; no release of the filename page was recorded on the error path (the MIG cleanup callback takes over from there).
- **Signature verification** (`rpc502_auth`, `rpc502_policy`, `rpc502_certificate`, `rpc502_late`, `rpc502_padding`, `rpc502_rsa`): the same code `0xffff5bdb` is produced by two causes — an early rejection on the issuer name and a late verification rejection; the issuer comparison uses the length of the supplied string (a prefix passes), but the subsequent verification still rejects. The authors explicitly record: **no authentication bypass was established**, and there is not a single accepted protected call; all runs end with `0xffff5bd9`/`0xffff5bdb`.
- **Environment** (`rpc502_environment`, `rpc502_runtime`): the CSR configuration is collapsed into a 0/1/2 indicator that is not the final decision; with `kern.hv_vmm_present=1` the CoreKE path is skipped, otherwise two obfuscated CoreKE exports are loaded.

### 7.3 RPC 700: the search for a receiver

No part of the group found a receiver for RPC 700:

- `rpc700_namespace`: the kernel accepts indices 1..36 (proven for all 32-bit values), but a successful return can yield null.
- `rpc700_publication`, `rpc700_endpoint_inventory`: `launchctl print` (880 queries, 2038 endpoints) — 18 host-special associations, none for 34; 931 plists — 19 `HostSpecialPort` declarations, none for 34.
- `rpc700_job_executables`: among 1689 slices, only `fskitd` has a MIG stub with ID 700, but it requires a simple message of ≥144 B, whereas the kext sends a complex 88 B message — incompatible.
- `rpc700_shared_cache_census`: 73 793 shared cache sections, 23 structural candidates — none has a verified RPC 700 ABI.

---

## 8. XPC and Mach transport in user space

### 8.1 libxpc (`xpc_*`)

```mermaid
flowchart TD
  subgraph RX["Receive"]
    H["recv Mach header"] --> N["name@H+8"]
    N --> T["temp 64 B record"]
    T --> RD["request dict +0x58"]
  end
  subgraph AU["Audit"]
    TR["trailer audit token"] --> D78["dict +0x78"]
    D78 --> GT["daemon getter"]
    GT --> AB["audit buffer"]
    AB --> EP["entitlement path"]
  end
  subgraph TX["Reply"]
    CN["connection"] --> RET["retain"]
    RET --> RC["reply ctx (24 B)"]
    RC --> CR["create_reply"]
    CR --> PK["pack reply: port name -> MOVE_SEND_ONCE (disp 18)<br/>msgid 0x20000000"]
    PK --> MM["mach_msg2 (trap -47)"]
  end
```

- Before unpacking, the connection type and the configured peer requirement are checked.
- Resources: request/reply dictionaries are disposed at different offsets; packing hands responsibility for the voucher and transaction to the serializer; the "sent" event marks descriptors as sent; `__xpc_transaction_end` was identified.
- Transaction controls: `xpc_transactions_enable`, `xpc_track_activity`, clean-exit flags; the dirty-process APIs are tied to BSD syscall 336 (`proc_info`, selector 8); the clean-exit control request is interface 2 / routine 715.

This matters for FairPlay because it is precisely the audit token from the XPC/MIG trailer that feeds the entitlement checks in `fairplayd` (see §6.2).

### 8.2 Idle exit and PID attribution

`fairplay_xpc_pid_reuse`: on idle exit of `fairplaydeviceidentityd`, 4 immediate XPC peer invalidations are observed; on idle exit of `lskdd`, 5 (one handled by `fpassetmanagerd`). Two records ~465 s later with the same PID belong to `git` → `cfprefsd`: this corrected an earlier interpretation of them as "deferred invalidations" (it was PID reuse).

### 8.3 `fairplayd` check-in and IOKit discovery (from the RAX trace)

`zut_trace` and `zut_capture_comparison`: the daemon obtains 5 service receive rights (`com.apple.unfreed`, `com.apple.fairplayd`, `com.apple.fpsd`, `com.apple.arcade.fpsd`, `com.apple.fpsd.sim`) and places them into a single port set; then `host_get_io_main` → `io_server_version` → `io_service_get_matching_services_bin` (`IOProviderClass = com_apple_driver_FairPlayIOKit`) → `io_iterator_next` → `io_service_open_extended` → `0xe00002c2`. The traces contain no MIG IDs 502/602/700/800 and no 2865 — not a single selector call.

```mermaid
sequenceDiagram
  participant D as fairplayd (under RAX)
  participant K as Kernel / IOKit (via RAX bridge)
  Note over D: check-in of 5 service receive rights into one port set
  D->>K: host_get_io_main
  K-->>D: IOKit main port
  D->>K: io_server_version
  D->>K: io_service_get_matching_services_bin (IOProviderClass = com_apple_driver_FairPlayIOKit)
  K-->>D: iterator
  D->>K: io_iterator_next
  K-->>D: service
  D->>K: io_service_open_extended (MIG 2862)
  K-->>D: 0xe00002c2 - no connection
  Note over D,K: no MIG 502/602/700/800 and no 2865 in the trace
```

### 8.4 The RAX bridge: rights and memory

| Report | Conclusion |
| --- | --- |
| `rax_iokit_host_port_lifecycle` | RAX registers host names of IOKit rights for `MACH_NOTIFY_DEAD_NAME` and receives `PORT_DELETED` when the last send reference is released — the lifecycle is verified |
| `rax_fairplay_receive_exit` | Five check-in receive rights; RAX can delete an imported receive name while a native observer holds a send right — the notification arrives when the runner exits |
| `rax_iokit_selector26_memory` | Selector 26 passes the buffer address inside a 16 B inline structure rather than via OOL; the bridge copies it without address translation, and the kext applies the address to the task saved at open (i.e. the emulator's host task) — a compatibility dependency |
| `rax_fairplay_open_observation` | The open failure is caused by the request carrying RAX's own task port, which lacks the required entitlements |

---

## 9. Selector 40 and FPDI

`ucSendFPDIMessage` (sel 40) is tied to the stub provider `n4HesG39n`. `fairplaydeviceidentityd` has a named structure-method import and two established call sites for selector 26; of 41 authenticated branches with the same discriminator, 13 are compatible with the import, but none is shown to be a selector 40 call (`fairplay_selector40_fpdi_provenance`). Since the 116/84 B sizes coincide with selectors 6 and 20, knowledge of the connection class is required.

---

## 10. Methodology (brief)

| Technique | How it was applied |
| --- | --- |
| IDA (read-only) | Source of addresses, calls, byte ranges; hashes of selected spans are checked against the original slice; the IDB is not modified |
| "Original-code private execution" | Original instructions execute in a private Unicorn guest with explicit fixtures for external APIs (Security, CF, allocators, VM, kevent, PAC); every external effect is a declared assumption |
| Composed replay | Chaining independent fragments (e.g. kernel packer → daemon MIG guard; CoreFP serializer → daemon → CoreFP parser) through exact memory snapshots |
| SMT (Z3) | UNSAT certificates for byte-bank selectors, operation tags, index ranges, completeness of decision trees (all 2^32 values) |
| Exhaustive checks | All 256 byte-bank values; arithmetic compared against an independent big-integer oracle |
| Assumption register | Each report begins with a table of assumptions with a "falsification probe" and an impact level |
| Live observation | `launchctl print`, the system log (kext diagnostics), `codesign` entitlements, plist and shared cache census, comparison of archived and installed images |
| Process emulation (RAX) | Running `fairplayd` with a Mach bridge to the host; analysis of `mach_msg2_trap` traces |

Evidence-level terminology: **native** (instructions/data), **interface** (consistent caller/signature/diagnostic), **inference**, **unknown**.

---

## 11. Key findings

1. **The kext surface is strictly table-driven**: 17 synchronous selectors with fixed sizes, 48-byte records and PAC-authenticated slots; the table is stable between the reference and installed build 26C5047e.
2. **Many "cryptographic" providers are stubs** (22 constant returns), while the real logic is concentrated in a few protected dispatchers (core1/LSKD, core2/app, versioned).
3. **Access control is two-layered**: entitlements on `IOServiceOpen` in the kernel, and SecTask/audit-token checks in `fairplayd` (fpsd). Emulation breaks at the first layer because of the task substitution.
4. **fpsd is a session protocol**: 1200 creates a slot and a separate Mach session port, 1201/1202 are addressed by port name and slot state marker, and client death is tracked via a `kevent` process-exit watch.
5. **The kernel → daemon back channel goes through host special ports**: slot 17 (`com.apple.unfreed`) for RPC 502; the receiver of the alternative slot 34 / RPC 700 was found neither in launchd nor in the shared cache.
6. **RPC 502 is a user-space verification of a protected application**: the worker reads sidecar files (`.sinf`, `.v5.supf`/`.v4.supp`), parses the Apple FairPlay X.509 chain, performs an RSA check, and takes CSR/BootPolicy and VMM into account; all runs end in rejection — an accepted path was never observed.
7. **Statuses are multi-channel**: Mach/IOKit RetCode, the embedded provider status, and encoded internal kernel and daemon statuses; "raw success" does not imply full initialization.

---

## 12. Open questions (from the reports)

- Not a single native successful "daemon ↔ kext" transaction (2865/2965, RPC 502/700) has been recorded; all chains are conditional contracts under declared fixtures.
- The receiver of RPC 700 and the publisher of slot 34; the kext caller in "non-1" mode.
- The actual contents of slot 17 in the kernel at runtime; whether `host_set_special_port` succeeds.
- The semantics of the `client[244]` byte after `clientDied`.
- The link between `lskdd` buffers from `fpassetmanagerd` and FairPlayIOKit.
- The meaning of the SecureTime comparison branches (accept/reject/expiry not proven).
- The native representation of OOL copies in RPC 502 (extent mismatch in the model).
- The source of selector 40 in `fairplaydeviceidentityd`.
- The full algorithms of the protected dispatchers; the 732 "orphan" executable ranges.
- Native effects of allocators, PAC, locks and VM; resource ownership after a successful return (leaks neither proven nor disproven).
- Determinacy of the fpsd1200 output fields (some cells reflect "poisoned" fixtures rather than a native leak).

---

## Sources

**IOKit surface, UserClient, selectors**
- fairplay_sync_selector_map_26C5047e_report.md
- fairplay_userclient_death_state_26C5047e_report.md
- fairplay_selector40_fpdi_provenance_26C5047e_report.md
- fairplayd_archive_installed_code_identity_report.md
- fairplayd_archive_installed_signing_delta_report.md
- obfuscated_routines_report.md

**Selector 20, sample path, descriptors, MixedData**
- fairplay_selector20_failure_reply_26C5047e_report.md, fairplay_selector20_hardware_handoff_26C5047e_report.md, fairplay_selector20_output_completion_26C5047e_report.md, fairplay_selector20_sample_descriptors_26C5047e_report.md
- sample_caller_report.md, sample_descriptor_report.md, sample_lock_report.md, sample_state_report.md, sample_transfer_report.md
- mixed_data_backing_report.md, mixed_data_lifecycle_report.md, mixed_data_release_report.md, mixed_data_retirement_report.md, mixed_data_zone_geometry_report.md

**Selector 21 (versioned)**
- versioned_aes_parameters_report.md, versioned_core_entry_report.md, versioned_core_preparation_report.md, versioned_dispatcher_frame_report.md, versioned_error_release_report.md, versioned_hardware_admission_report.md, versioned_inner_entry_report.md, versioned_lock_handoff_report.md, versioned_output_stream_report.md, versioned_request_abi_report.md, versioned_stream_initialization_report.md, versioned_stream_words_report.md, versioned_wrapper_error_return_report.md

**VM pager**
- fairplay_vm_page_request_26C5047e_report.md, fairplay_vm_pager_cache_26C5047e_report.md

**LSKD (kernel) and lskdd**
- lskd_request_report.md, lskd_fields_report.md, lskd_execute_report.md, lskd_response_report.md, lskd_consumer_report.md, lskd_handlers_report.md, lskd_values_report.md, lskd_lookup_report.md, lskd_state_report.md, lskd_readback_report.md
- lskd_start_lock_flow_report.md, lskd_lock_origin_report.md, lskd_continuations_report.md, lskd_vector_origin_report.md, lskd_element_population_report.md, lskd_objects_report.md, lskd_context_codec_report.md, lskd_context_return_report.md
- lskd_secure_time_report.md, lskd_clock_reader_report.md, lskd_clock_accumulator_report.md, lskd_clock_completion_report.md, lskd_context_compare_report.md, lskd_reader_lineage_report.md
- lskd_writers_report.md, lskd_core_workspace_report.md, lskd_core_input_report.md, lskd_input_buffers_report.md, lskd_operation_preflight_report.md, lskd_byte_spans_report.md, lskd_hardware_staging_report.md
- lskdd_fpassetmanager_xpc_26C5047e_report.md, lskdd_fpassetmanager_callers_26C5047e_report.md, lskdd_fpassetmanager_replies_26C5047e_report.md

**fpsd: request1200**
- fpsd1200_contract_report.md, fpsd1200_admission_report.md, fpsd1200_identity_report.md, fpsd1200_arena_report.md, fpsd1200_context_report.md, fpsd1200_certificate_report.md, fpsd1200_vm_report.md, fpsd1200_port_report.md, fpsd1200_lifetime_report.md, fpsd1200_process_report.md

**fpsd: request1201 / 1202**
- fpsd1201_client_report.md, fpsd1201_session_report.md, fpsd1201_caller_report.md, fpsd1201_handoff_report.md, fpsd1201_record_report.md, fpsd1201_workspace_report.md, fpsd1201_seed_report.md, fpsd1201_predicates_report.md, fpsd1201_key_routes_report.md
- fpsd1201_import_report.md, fpsd1201_export_report.md, fpsd1201_comparison_report.md, fpsd1201_shift_report.md, fpsd1201_subtraction_report.md, fpsd1201_operand_report.md, fpsd1201_reduction_report.md, fpsd1201_product_report.md, fpsd1201_auxiliary_report.md, fpsd1201_consumer_report.md
- fpsd1202_ool_report.md, fpsd1202_session_report.md

**Host special ports and RPC 700**
- host_special_registration_report.md, host_special_publication_build_26C5047e_report.md, host_slot34_setter_callers_26C5047e_report.md, host_special_getter_callers_26C5047e_report.md, host_table_references_26C5047e_report.md
- rpc700_namespace_report.md, rpc700_publication_report.md, rpc700_endpoint_inventory_report.md, rpc700_job_executables_26C5047e_report.md, rpc700_shared_cache_census_26C5047e_report.md

**RPC 502**
- rpc502_receive_bridge_report.md, rpc502_reply_bridge_report.md, rpc502_reply_copyin_report.md, rpc502_vm_handoff_report.md
- rpc502_startup_report.md, rpc502_environment_report.md, rpc502_runtime_report.md
- rpc502_sidecar_report.md, rpc502_mapping_report.md, rpc502_parser_report.md, rpc502_supplemental_report.md, rpc502_cleanup_report.md, rpc502_ownership_report.md, rpc502_filename_custody_report.md
- rpc502_certificate_report.md, rpc502_auth_report.md, rpc502_policy_report.md, rpc502_late_report.md, rpc502_padding_report.md, rpc502_rsa_report.md

**XPC and Mach transport, RAX emulation**
- xpc_receive_context_report.md, xpc_reply_transport_report.md, xpc_resource_lifecycle_report.md, xpc_transaction_controls_report.md, fairplay_xpc_pid_reuse_26C5047e_report.md
- zut_trace_report.md, zut_capture_comparison_report.md
- rax_fairplay_open_observation_report.md, rax_fairplay_receive_exit_report.md, rax_iokit_host_port_lifecycle_report.md, rax_iokit_selector26_memory_report.md

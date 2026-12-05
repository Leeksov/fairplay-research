# Kernel: AES Engine, FairPlayIOKit IOKit Transport, AppleKeyStore and Underlying XNU Mechanisms

This part of the research covers the kernel side of the FairPlay stack: the `FairPlayIOKit` kext and its user client, through which `fairplayd` (and several other creator processes) calls into kernel functions; the generic IOKit transport (Mach MIG in the 2800 range, opening/closing connections, sandbox filters); the hardware AES path `IOAESAccelerator` → `AppleS8000AESAccelerator`; and `AppleKeyStoreUserClient` notifications. Further down the stack sit the XNU mechanisms that all of this actually passes through: Mach message queues, port namespaces, VM copyin/copyout, the zone allocator and early kernel boot. Most results are static contracts of the "original" machine code of the kernelcache, partially executed in a private CPU emulation with explicitly declared assumptions; native behavior on a live system has been confirmed only in a handful of narrow control experiments.

---

## 1. Overview and Scope

The group's reports fall into six thematic blocks:

| Block | What it covers | Number of reports (≈) |
|---|---|---|
| A. AES provider and driver | `IOAESAccelerator::performAES`, command pool, command gate, queue, quantum, DMA, interrupt, completion, synchronous wait | 21 |
| B. Scheduler under the AES wait | hashed events, wait/wakeup, runqueue, Clutch-like scores/contexts | (part of A, 7 reports) |
| C. FairPlayIOKit IOKit transport | discovery, open/owner, methods (selectors 21/22/23/26), close/retirement, async, sandbox filter, port rights | 21 |
| D. IORPC (DriverKit-style remote calls) | object/port conversion, OOL serialization, binary parser, remote transport | 4 |
| E. AppleKeyStore notifications | port registration from CoreKE, emission of asynchronous messages, lifecycle | 2 |
| F. XNU substrate | Mach dispatch, kmsg/queues/receive/copyout, namespace, VM copyin/copyout, range allocator, zone/magazine, boot/startup, pmap/SPTM | ~50 |

The common goal across all blocks is to trace the path from a call in `fairplayd` through Mach/IOKit into `FairPlayIOKit` code, then from the kext down to the AES hardware and back to the reply, as well as the path of kext-initiated RPCs (RPC502/700) to a userland receiver.

```mermaid
flowchart TD
    subgraph User["Userland"]
        FPD["fairplayd"]
        IOK["IOKit.framework (MIG stubs)"]
        CKE["CoreKE"]
        RCV["RPC502/700 receiver (unknown)"]
    end
    subgraph Kernel["Kernel (kernelcache)"]
        MIG["Generic IOKit MIG 2800..2891"]
        SBX["Sandbox.kext filter callbacks"]
        FPUC["FairPlayIOKit user client"]
        FPP["FairPlayIOKit provider"]
        AKS["AppleKeyStoreUserClient"]
        AES["IOAESAccelerator"]
        S8K["AppleS8000AESAccelerator"]
        XNU["XNU substrate: Mach IPC, VM, zones, scheduler"]
    end
    HW["AES hardware (MMIO, DMA, IRQ)"]

    FPD --> IOK --> MIG
    CKE --> IOK
    MIG --> SBX
    MIG --> FPUC --> FPP
    MIG --> AKS
    FPP --> AES --> S8K --> HW
    FPP -- "RPC502/700" --> XNU --> RCV
    AKS -- "async events 42/43" --> CKE
```

---

## 2. Components, Binaries and Classes

### 2.1 Images

| Image | Role | Identification in reports |
|---|---|---|
| kernelcache (boot kernel collection, arm64e) | XNU kernel + all kexts as a fileset | several builds: the "original" collection (SHA-256 `d5f0…`) and the installed build `26C5047e` (separate hash/UUID); AppleKeyStore was analyzed on a third collection |
| `com.apple.driver.FairPlayIOKit` | FairPlay kext: provider + user client, obfuscated internal functions | version 72.19.0 on the live system; UUID matches the one extracted from the collection |
| `IOCryptoAcceleratorFamily` | generic `IOAESAccelerator` class | `performAES`, `_queueLocked`, `_startCommand`, `completeAESQuantum`, `_completeAES(cmd)` |
| `AppleS8000AES` | candidate hardware driver `AppleS8000AESAccelerator` | `performAESQuantum`, `_completeAES()`, `_interruptOccurred`, `getSupportedOptions` |
| `AppleARMPlatform` (AppleARMIODevice) | platform provider for AES: clock/power/PSD | `EnableDeviceClock/Power/PsdService` (IORPC interfaces) |
| `com.apple.driver.AppleSEPKeyStore` | `AppleKeyStoreUserClient` | `registerNotificationPort` override |
| Sandbox.kext | registers IOKit filter callbacks | `iofilter_resolver/applier/release` |
| IOKit.framework (dyld cache) | userland MIG stubs | `IOServiceOpen`, `io_service_open_extended`, `IOConnectCallStructMethod`, `IOConnectSetNotificationPort`, `IOObjectRelease` |
| `fairplayd` (arm64e slice) | main user client consumer | call sites for selectors 21/22/23, discovery/release |
| CoreKE | userland client of AppleKeyStore notifications | port registration wrapper |

### 2.2 Key Kernel Classes and Objects

| Class / object | Purpose | Important fields (per reports) |
|---|---|---|
| `IOAESAccelerator` (provider) | generic AES service: argument checks, command packing, queue, quanta | +0xb8 gate, +0xc0 workloop, +0xf0 explicit action, +0xf8 carrier pool, +0x100 queue, +0x110 busy |
| `IOAESAcceleratorCommand` (carrier, 144 B) | "outer" command: descriptors, length, operation, progress, status, callback | +0x20/+0x28 descriptors, +0x30 length, +0x60 per-quantum limit, +0x68 progress, +0x70 current quantum, +0x78 status |
| `IOCommandPool` ×2 | outer pool (32 carriers) and the driver's inner pool (32 hardware jobs) | each has its own `IOCommandGate` |
| `IOCommandGate` (3 instances) | serialization on the workloop: provider gate, pool gate, inner gate | owner at +0x18, default action = NULL |
| Hardware job (64 B) | the driver's "inner" command; two `IODMACommand`s (120 B each), backlink to the carrier at +0x30, tag at +0x38 | |
| `AppleS8000AESAccelerator` | configuration, MMIO command emission, software trace ring (2560 B object), IRQ | +0x138 provider device, +0x158 inner pool, +0x178 register base |
| FairPlay user client | `IOUserClient` subclass; sparse selector router, stores the provider (+0xd8) and task (+0xe0) | |
| FairPlay provider | method implementations (obfuscated names: `qtQQt`→`_UeFdbi`, etc.) | |
| `IOMachPort` | kernel object ↔ Mach port binding in a registry keyed by (object, type) | types 0x27 connect, 0x28 service, 0x29 IORPC object |
| owner record (48 B) | "task owning the connection" record | |
| filter cache record (24 B) | per-task sandbox policy cache on the client | |

```mermaid
flowchart LR
    subgraph Provider["IOAESAccelerator (provider)"]
        PG["Provider gate +0xb8"]
        OP["Outer IOCommandPool (32 carriers)"]
        Q["Active queue +0x100"]
    end
    subgraph Driver["AppleS8000AESAccelerator"]
        IP["Inner IOCommandPool (32 hardware jobs)"]
        TR["Software trace ring"]
        REG["Register base +0x178"]
    end
    C["Carrier IOAESAcceleratorCommand (144 B)"]
    J["Hardware job (64 B)"]
    DMA["2 x IODMACommand (120 B each)"]

    OP -- "getCommand" --> C
    C -- "link fields +0x10/+0x18" --> Q
    PG -. "serializes" .-> Q
    IP -- "getCommand" --> J
    J -- "backlink +0x30" --> C
    J --> DMA
    J --> TR --> REG
```

### 2.3 FairPlayIOKit Selectors Seen in This Group

| Selector | User client member | Argument shape | Caller |
|---|---|---|---|
| 21 | `ucRunVersioned` | struct in/out 552 B, nested counter ≤ 512 B | `fairplayd`, three call sites (initializer, post-block, startup/status) |
| 22 | `ucGetVersion` | 0 B in / 4 B out | `fairplayd` after a successful open |
| 23 | `ucGetProtocolCapabilities` | 0 B in / 4 B out | `fairplayd` |
| 26 | `ucSendFPMessage` | struct 16 B / 16 B (nested payload at an address in the task) | static only, no live transaction |

All four follow the same path: Mach 2865 → `externalMethod` → FairPlay sparse router (vtable+0x970) → legacy structure adapter with fixed-size checks → member → provider via a virtual slot.

```mermaid
flowchart LR
    M["Mach msg 2865"] --> F["Sandbox iofilter_applier"]
    F --> EM["externalMethod"]
    EM --> SR["FairPlay sparse router (vtable+0x970)"]
    SR --> LA["Legacy structure adapter (fixed sizes)"]
    LA --> S21["21 ucRunVersioned"]
    LA --> S22["22 ucGetVersion"]
    LA --> S23["23 ucGetProtocolCapabilities"]
    LA --> S26["26 ucSendFPMessage"]
    S21 --> PV["Provider (virtual slot)"]
    S22 --> PV
    S23 --> PV
    S26 --> PV
```

---

## 3. FairPlayIOKit IOKit Transport

### 3.1 Connection Lifecycle

```mermaid
sequenceDiagram
    participant D as fairplayd
    participant L as IOKit.framework
    participant K as kernel (MIG 2800..2891)
    D->>L: IOMainPort()
    Note over L: host / main port (cached)
    D->>L: IOServiceGetMatching...
    L->>K: req 2802 (iterator)
    K-->>L: iterator right
    D->>L: IOIteratorNext
    L->>K: iterator next
    K-->>L: service right (type 0x28)
    D->>L: IOServiceOpen
    L->>K: req 2862 (open)
    Note over K: import service + task, newUserClient, initWithTask, register owner (48 B), export client as 0x27
    K-->>L: reply 2962 (PORT_SEND descriptor + app status)
    D->>L: IOConnectCallStructMethod
    L->>K: req 2865 (method)
    Note over K: import 0x27, filter applier, externalMethod, sparse router
    K-->>L: reply 2965 (inline out + status)
    D->>L: IOServiceClose
    L->>K: req 2816 (close)
    Note over K: clientClose, terminate(0)
    K-->>L: reply 2916, then dealloc of the connection name
    D->>L: IOObjectRelease(service/iterator)
    L->>K: Mach trap 18 (fallback MIG 3206)
    Note over K: IPC space deallocator
```

Key observations:

- **Port typing.** The `IOMachPort` registry is looked up by the (object, type) pair; type 0x27 is a connection, 0x28 a service, 0x29 an IORPC object. The back-reference at port+80 is signed with a PAC modifier derived from the type (`type XOR 0x5a`). The same kernel object can have different ports for different roles, which is why the reports insist on tracking service, connection, registry entry and user client separately.
- **Open.** The kernel requires the imported task to match the current task; otherwise it fails early with status `0xe00002c2` (simple reply). The FairPlay provider inherits `IOService::newUserClient`; the legacy overload returns `0xe00002c7`, which selects the generic construction path. The five-argument `initWithTask` ANDs together the result of the base initialization and the FairPlay override (which performs entitlement checks and initializes client fields). An initialization failure is published as an *application status* in a complex reply with a null connection.
- **Historical failure.** The archived RAX trace (ZUT) contains exactly such a reply: transport succeeded, `0xe00002c2`, connection = 0. The `kernel_iokit_open` report shows that the reply shape is consistent with the second channel (generic UserClient init failure), but the exact cause has not been established. The trace contains no 2865/2816 messages at all.
- **Owners.** On the live system (build 26C5047e) the registry shows four processes that created FairPlayIOKit user clients, including `fairplayd`; one FairPlayIOKit service with a specific registry ID was found. All clients expose `IOUserClientDefaultLocking=true`.
- **Metadata.** Selectors 22/23 are simple provider getters (version and capability bitmask) with a fixed 4-byte output; the transport is an 84 B request / 56 B reply. The daemon accepts the result only with status 0 and a length of 4 B.
- **Selector 21.** Request is 636 B (packed) / 644 B (expanded), with no descriptors; selector and counters live inside the body. `ucRunVersioned` checks the nested u32 counter against 512 B, reads the provider and the client's saved task, and calls the provider (`qtQQt` → `_UeFdbi`). The provider's result is returned inside the structure, separately from the IOKit status.
- **Selector 26.** `IOExternalMethodArguments` has a real size of 248 B (checked against the Kernel SDK). The adapter requires exactly 16/16 B. The nested payload is addressed in the memory of the client task (saved at open), not taken from the message body — these are different "task sources". The handler publishes only 12 of the 16 output bytes (8 B address + 4 B length); the remaining 4 B are undefined. A non-zero selector 26 status is preserved in simple reply 2965 and returned unchanged from `IOConnectCallStructMethod`.

The open path and its two failure channels, as described above:

```mermaid
flowchart TD
    R["req 2862 (open)"] --> T{"Imported task == current task?"}
    T -- "no" --> E1["Early failure 0xe00002c2 (simple reply)"]
    T -- "yes" --> NU["IOService::newUserClient (legacy overload returns 0xe00002c7, generic path chosen)"]
    NU --> IW["initWithTask (5 args) = base init AND FairPlay override (entitlement checks)"]
    IW -- "fails" --> E2["Complex reply, application status set, connection = 0"]
    IW -- "succeeds" --> OW["Register owner record (48 B)"]
    OW --> EX["Export client as type 0x27"]
    EX --> OK["reply 2962 with PORT_SEND descriptor"]
```

### 3.2 Asynchrony and Notifications

For FairPlayIOKit the asynchronous paths are effectively disabled: the inherited async lookup returns NULL for every selector → `kIOReturnUnsupported`; both notification-port registration RPCs also reach the inherited "unsupported". The installed kext contains no direct calls to the generic-completion sender (Mach message 53 / type 150). Result: every daemon–kext interaction is a synchronous method call.

### 3.3 Sandbox Filter

During policy initialization (`_hook_policy_init`) Sandbox calls `IOUserClient::registerFilterCallbacks(table, 24)`; the global slot is written with a CAS only if it is empty (otherwise `kIOReturnBusy`). The table contains three callbacks:

| Callback | When it is invoked |
|---|---|
| `iofilter_resolver` | at open: computes the policy for (task, client, type) and caches it in a 24-byte record |
| `iofilter_applier` | on every method: (client, policy, kind, selector); a zero result lets the call through to the handler |
| `iofilter_release` | in `IOUserClient::free` |

Actual runtime registration and real policy decisions have not been observed.

```mermaid
sequenceDiagram
    participant SB as Sandbox.kext
    participant UC as IOUserClient
    participant FC as FairPlay client
    SB->>UC: registerFilterCallbacks(table, 24) from _hook_policy_init
    Note over UC: CAS into global slot only if empty, else kIOReturnBusy
    FC->>UC: open
    UC->>SB: iofilter_resolver(task, client, type)
    SB-->>UC: policy cached in 24-byte per-task record
    FC->>UC: method call
    UC->>SB: iofilter_applier(client, policy, kind, selector)
    SB-->>UC: zero result lets call reach the handler
    FC->>UC: IOUserClient::free
    UC->>SB: iofilter_release
```

### 3.4 Close and Retirement

Two paths converge on FairPlay's `clientClose`: an explicit close (2816) and no-senders — when the last send right dies, the callback registered for type 0x27 removes the port association, "drains" the owner records and calls `clientDied`. `clientClose` requests `terminate(0)` and returns 0 regardless of the result. Termination is two-phase: phase 1 drains the owners again; phase 2 reaches the FairPlay stop wrapper, which passes the client's context cell to an obfuscated provider function (`LasdMdn12cas` → `_kratpzs81h`).

```mermaid
stateDiagram-v2
    [*] --> Open: reply 2962, client exported as 0x27
    Open --> ClientClose: explicit close (2816)
    Open --> NoSenders: last send right dies
    NoSenders --> ClientDied: 0x27 callback removes port association, drains owners
    ClientDied --> ClientClose
    ClientClose --> Phase1: terminate(0), returns 0 regardless
    Phase1 --> Phase2: owners drained again
    Phase2 --> [*]: stop wrapper passes context cell to provider (LasdMdn12cas)
```

### 3.5 Userland Port Rights (Live Controls)

The `*_26C5047e` series of reports uses a native verifier and IOSurface control connections (since FairPlay connections are not accessible to an unprivileged observer):

- the connection name in the task, the registry entry ID and the owner record are three different identifiers of the same chain;
- decrementing send references from 2 to 1 keeps the name; an explicit close with two references leaves a dead name; the registry entry may still be visible in the first sample after return;
- releasing the last reference to a service/iterator produces Mach notification 65 (port-deleted) both in a native process and in the RAX guest environment (with a separate host bridge record);
- MIG reply ports are cached per thread; the first `IOMainPort` call advances the reply queue by 2, subsequent calls by 1; reply names become invalid when the thread exits (both via return from the start routine and via `pthread_exit`);
- the observer could not obtain task-name/inspect/read rights on the FairPlay creator processes, so mapping a specific `fairplayd` connection name to a registry ID was not possible.

---

## 4. Hardware AES Path

### 4.1 Overall Scheme

```mermaid
flowchart TD
    CALLER["Caller (kext / FairPlay provider)"] -- "performAES(input_md, output_md, len, iv, op, keydata, ..., callback?)" --> PA["IOAESAccelerator::performAES"]
    PA --> GSO["getSupportedOptions (virtual, before checks)"]
    GSO --> GRD["Guards: non-null descriptors and key argument, len in 16 B..8 MiB, multiple of 16"]
    GRD --> PREP["prepare(input), prepare(output), getPhysicalAddress + alignment check vs provider mask"]
    PREP --> GET["outer pool.getCommand(true) gives carrier C (of 32)"]
    GET --> PACK["Pack C: descriptors, length, IV, op, quantum limit 32 KiB, progress=0"]
    PACK --> RA["provider gate.runAction(_queueLocked, C)"]
    RA --> SC["Enqueue C, _startCommand: dequeue, quantum=min(rest, limit), busy=1"]
    subgraph S8K["AppleS8000AES"]
        PQ["performAESQuantum(provider, C)"]
        JOB["inner pool.getCommand(false) gives job J, J+0x30 = C"]
        DMA["IODMACommand::setMemoryDescriptor + prepare(0,0,...)"]
        CFG["_configureAES: selector/operation to FIFO/trace ring"]
        MMIO["MMIO command store"]
        IRQ["_interruptOccurred, bit 5, _completeAES()"]
        CMP["Poll tag register, walk pending jobs, save C, clear J+0x30, return J to inner pool"]
        PQ --> JOB --> DMA --> CFG --> MMIO
        MMIO -. "IRQ" .-> IRQ --> CMP
    end
    SC --> PQ
    CMP --> CQ["completeAESQuantum(provider, C): busy=0, progress += quantum"]
    CQ --> MORE{"progress < total and status == 0?"}
    MORE -- "yes: requeue C, next quantum" --> SC
    MORE -- "no" --> DC["descriptor.complete()"]
    DC --> CB{"callback present?"}
    CB -- "yes" --> ASY["Return C to pool, callback(ctx, status)"]
    CB -- "no" --> WK["commandWakeup(gate, C)"]
```

### 4.2 Pools, Gates and Carrier Ownership

- **Three command gates.** The provider gate is created with a NULL default action; the explicit action (`_queueLocked`) is stored at provider+0xf0 and re-signed under the generic action domain. Therefore `runCommand` (via the default action) would return `0xe00002c2`, and the normal path is only `runAction` with an explicit action. The gate's owner (+0x18) becomes X0 of the callback.
- **Carrier pool.** At start the provider creates 32 carriers of 144 B each via `_OSObject_typed_operator_new` (the allocation flag corresponds to `Z_ZERO`, which explains the initially zero status at +0x78); the list hands them out in reverse allocation order. An empty non-blocking get → NULL; a blocking get → `commandSleep`.
- **One and the same object.** The `aes_provider_queue` report shows that the pool, the active queue and `_startCommand` use the same carrier link fields (+0x10/+0x18) — these are not copies of records.
- **Two command levels.** The driver's inner job (64 B, two `IODMACommand`s) is separate from the outer carrier; a job can return to the inner pool before the carrier completes. The IRQ register, the hardware tag and the carrier status are three independent channels.
- **Cleanup.** A separate 512-byte `IOMallocData` allocation is freed by a hardened adapter after `cleanupKernelAESHW()`; its lifetime differs from that of the descriptor buffer.

Carrier lifecycle, as reflected in the text:

```mermaid
stateDiagram-v2
    [*] --> Pooled: allocated at start (32 x 144 B, Z_ZERO)
    Pooled --> Packed: getCommand(true)
    Packed --> Queued: runAction(_queueLocked)
    Queued --> InFlight: _startCommand (busy=1)
    InFlight --> Queued: completeAESQuantum, more to do, requeue
    InFlight --> Completed: last quantum or error status
    Completed --> Pooled: callback path, C returned before callback
    Completed --> Woken: no callback, commandWakeup(gate, C)
    Woken --> Pooled: caller reads status, returns C
```

### 4.3 Synchronous Wait

If callback = NULL, `performAES` sleeps on `commandSleep(gate, C, 0)` → `IOWorkLoop::sleepGate` → `_lck_mtx_sleep(mutex, 0x10, event=C, 0)`. The event is the carrier pointer itself. The workloop saves and clears the mutex owner/depth and restores them after wakeup. Completion calls `commandWakeup(gate, C, false)` → `_thread_wakeup_prim(C, …)`. If the sleep result is zero, the caller reads C's status, returns C to the pool and returns the status; if non-zero, it takes the assertion path. If the thread does not own the gate (`inGate` is false), an assertion fires before sleeping.

```mermaid
sequenceDiagram
    participant P as performAES (caller thread)
    participant G as IOCommandGate / IOWorkLoop
    participant S as XNU wait/wakeup
    participant I as Completion (IRQ path)
    Note over P: callback == NULL, inGate must be true else assertion
    P->>G: commandSleep(gate, C, 0)
    G->>G: save and clear mutex owner/depth
    G->>S: _lck_mtx_sleep(mutex, 0x10, event=C, 0)
    I->>G: commandWakeup(gate, C, false)
    G->>S: _thread_wakeup_prim(C, ...)
    S-->>G: thread resumes
    G->>G: restore mutex owner/depth
    G-->>P: sleep result
    alt result is zero
        P->>P: read C status, return C to pool, return status
    else non-zero
        P->>P: assertion path
    end
```

### 4.4 AppleS8000AES Driver: Platform, Configuration, DMA

| Aspect | What was established |
|---|---|
| Device provider | cast to `AppleARMIODevice`; the dispatch flag is derived from the `service-gates` OSData property |
| Clock/power/PSD | separate virtual controller interfaces; nominal `AppleARMIO` implementations return `0xe00002c7`, but the caller still proceeds to register access; optional kdebug events when `gIOKitDebug` is enabled |
| Configuration | full breakdown of scalar operations/selectors; generic selectors 2100..2999 may first select a different key-data pointer, so a direct comparison with the lower-level table is not possible |
| Command emission | the u32 payload is written into the software ring, the cursor advances, then the same address is re-read for a version-selected MMIO store (value equality requires a stable buffer) |
| Trace ring | 8 cursor-update sites; the 2560 B class object is exactly the size needed for the ring + cursor |
| DMA | `IODMACommand::setMemoryDescriptor(prepare=true)` → `prepare(0,0,true,true)`; zero length = the whole descriptor; descriptor operations 1 and 2 are barrier-only |
| IRQ | bit 0 — update/wakeup of the configuration wait; bit 5 — job completion |

### 4.5 Scheduler Under the AES Wait (Block B)

Seven reports go below `_lck_mtx_sleep`/`_thread_wakeup_prim` to understand how the woken thread gets back onto the runqueue:

```mermaid
flowchart TD
    AW["assert_wait(event=C)"] --> HT["Global event hash table, queue header bits 5..31 = OR-summary of waiter discriminators"]
    TW["thread_wakeup_prim(C)"] --> SUM{"Summary filter matches?"}
    SUM -- "no" --> SKIP["Fast skip"]
    SUM -- "yes" --> EXACT["Exact (queue, event) comparison"]
    HT -. "looked up by" .-> EXACT
    EXACT --> FIFO["Extract from FIFO, clear wait fields"]
    FIFO --> HO["Handoff to scheduler: immediate or via timed queue (per saved state)"]
    HO --> PL{"Placement"}
    PL --> BC["bound-context: compact priority ring"]
    PL --> CC["cached-class: 6+6 entries, 96 heads, deadline heap"]
    PL --> UC["uncached: 200 B context, 3 lane nodes, secondary heap"]
    BC --> PS["Post-switch"]
    CC --> PS
    UC --> PS
    PS --> B0{"Wait bit 0 still set?"}
    B0 -- "yes" --> CLR["Clear bit 2, decrement counter"]
    B0 -- "no" --> RQ["Requeue"]
```

The driver's configuration wait uses interruptibility 2, the carrier's synchronous wait uses 0; some configuration continuations retry without checking the sleep result. The context score includes aging by elapsed period, accounting normalization and a piecewise-defined shift; the configuration string and comparison with Apple sources allow a qualified attribution of this to the Clutch scheduler. These reports explicitly stress that they introduce no new Mach endpoints; this is a pure scheduling interface.

### 4.6 Link to FairPlay

- `kext_startup_hardware_bridge` (outside this group) takes the FairPlayIOKit constructor up to the call of the provider's AES method; this group establishes the "downward" registration/dispatch contract, but the continuation of the constructor past the hardware call was not executed.
- The `aes_provider_admission` report links AES to userland `lskd`: the "middle-span" caller limits the copy to 81920 B but passes the full saved counter — the discrepancy with the `performAES` input guard (up to 8 MiB) remains unresolved at the native descriptor level.
- The "key data" structure is passed to the provider as an opaque pointer; the reports identify one control word as the provider selector, but the algorithms, origin and semantics of key intake remain unknown (and are intentionally not detailed in this chapter).

---

## 5. FairPlayIOKit Kernel-Initiated RPC (RPC502/700)

In addition to incoming methods, the kext itself initiates Mach RPCs to userland:

```mermaid
sequenceDiagram
    participant FP as FairPlayIOKit (protected dispatcher)
    participant VM as XNU VM / IPC
    participant RX as Receiver (userland)
    FP->>VM: host_priv_self, host_get_special_port(slot 17 or 34 per request field)
    Note over VM: on the live system slot 17 is held by active launchd endpoint com.apple.unfreed
    FP->>VM: string (29 B incl. NUL) via adapter to _vm_map_copyin
    VM-->>FP: type3 VM-copy object (48 B)
    FP->>FP: pack OOL descriptor, prepare RPC502 / RPC700, right copyin
    FP->>VM: queue send to receiver port
    RX->>VM: receive frontend
    VM->>VM: namespace lookup, dequeue, receive-results
    VM->>VM: publish reply send-once right in receiver namespace
    VM->>VM: descriptor copyout (_vm_map_copyout), pack user header/trailer
    VM-->>RX: 80 B request + 8/68 B trailer + 29 B OOL
    Note over RX,VM: MACH_RCV_LARGE with buffer 1 byte short leaves message queued (0x10004004)
    RX->>VM: reply with OOL
    VM->>VM: _vm_map_copyout, consume copy object (zero / free)
```

Statically, 415 of the kext's 417 external pointers resolve to exact kernel symbols; the remaining two are `_kernel_map`/`_ipc_kernel_map` (with a 4 B offset). The identity of the kernel port object selected for the special port and the full alias chain remain unknown. The userland receiver (which daemon handles RPC502/700) is not established in this group — this is the seam with the daemon-side reports.

---

## 6. IORPC (Block D)

IORPC is DriverKit-style remote invocation of IOService methods, using the same generic kernel RPC transport as RPC502/700 but with a different caller policy.

| Stage | Essence |
|---|---|
| Association | Invoke recognizes the IOService ancestor → service expansion → link → server; the queue is chosen by (service, method ID), fallback — server+0xf8 |
| Object conversion | outgoing object → port of type 0x29 via the `IOMachPort` registry, send-reference count transition, signed port descriptor; reverse conversion can return the object and release the right separately |
| OOL serialization | `OSDictionary` → binary OOL stream with a VM-copy descriptor; back via `OSUnserializeXML` → binary parser → `SetProperties` with a type guard |
| Transport | synchronous (generic kernel RPC) or send-only; reply check, error extraction, release order depends on ownership |

```mermaid
flowchart LR
    INV["Invoke"] --> ANC["IOService ancestor"] --> EXP["Service expansion"] --> LNK["Link"] --> SRV["Server"]
    SRV --> QS{"Queue by (service, method ID)"}
    QS -- "fallback" --> F8["server+0xf8"]
    QS --> CONV["Object to port type 0x29 via IOMachPort"]
    F8 --> CONV
    CONV --> OOL["OSDictionary to binary OOL stream (VM-copy descriptor)"]
    OOL --> TX{"Transport"}
    TX --> SYNC["Synchronous (generic kernel RPC)"]
    TX --> SO["Send-only"]
    SYNC --> UNS["OSUnserializeXML, binary parser, SetProperties (type guard)"]
```

The platform `EnableDeviceClock/Power/PsdService` also exist as IORPC entry points, but the current AES driver bindings select the direct (lowercase) methods. No FairPlay caller of `SetProperties` was found.

---

## 7. AppleKeyStore Notifications (Block E)

```mermaid
sequenceDiagram
    participant CK as CoreKE
    participant K as Kernel MIG stub
    participant UC as IOUserClient
    participant AK as AppleKeyStoreUserClient
    Note over CK: registration wrapper, not exported, reached only via unwind / internal branches
    CK->>K: IOConnectSetNotificationPort(conn, type 0, name, ref)
    Note over CK,K: MIG 2867, dest = connection 0x27, MAKE_SEND descriptor with notification port, reply = MAKE_SEND_ONCE
    K->>K: check complex / 1 descriptor / 72 B, import 0x27, client write lock
    K->>UC: vtable +0x888 registerNotificationPort(port, type, ref64)
    UC->>AK: +0x938 registerNotificationPort(port, type, ref32)
    alt client flags bit 4 not set
        AK-->>K: 0xe00002c1
    else bit 4 set
        AK->>AK: store send right in one of two provider slots
    end
    K-->>CK: reply 2967 on the request reply right
    Note over AK: later, two independent async builders emit events (ID 42 / 43) to the saved send right
    Note over AK: close/stop, admitted close starts termination worker, stop override does owner-checked release of provider notification send rights
```

The producer of the Mach name passed into CoreKE and the consumer of asynchronous IDs 42/43 were not found (CoreKE has no imports of `mach_msg`, `mach_port_allocate`, CFMachPort, dispatch_mach or XPC). The archived trace contains no 2867/2967/42/43 messages at all.

```mermaid
stateDiagram-v2
    [*] --> Unregistered
    Unregistered --> Rejected: client flags bit 4 not set (0xe00002c1)
    Unregistered --> Registered: MIG 2867, send right stored in provider slot
    Registered --> Registered: async events ID 42 / 43 emitted
    Registered --> Closing: admitted close, termination worker
    Closing --> Released: stop override, owner-checked release of send rights
    Released --> [*]
    Rejected --> [*]
```

---

## 8. XNU Substrate (Block F)

These reports are not about FairPlay directly; their aim is to replace models with original kernel code at every step of the "daemon → kext → daemon" path. Below is a condensed map.

### 8.1 System Calls and Mach Messages

| Topic | Established |
|---|---|
| Dispatch | `SVC #0x80`, X16: non-negative → BSD `sysent` (558 entries × 24 B), negative → Mach trap table (128 × 24 B), parallel name tables; -3/-4/-5 are special |
| Mach2 (`mach_msg2`) | reconstruction of the packed header, scalar/vector framing check, send strictly before receive |
| kmsg | construction policy, 4 storage classes, zone-cache allocation with zeroing check, spare-cache promotion |
| Queue send | type-checked port locking, reservation, handoff to a waiting receiver, ring insertion, task accounting |
| Receive | receive selector, dequeue, reservation release, sequence publication, asynchronous continuation + trampoline, turnstile loan |
| Copyout | translation of destination send-once → receive name (u32 from port+0x34), packing of the 24-byte user header, kmsg zeroing |
| Namespace | encrypted name table, 24-byte entries, re-check of identity/rights/generation; the receive wrapper adds its own reference; wrong right → 17, changed generation → 15 |
| Reply | reply-name generation (free entry, generation, send-once); kernel generated-reply send: trailer + integrity tag; queue status and caller return value are separate channels |
| Notifications | no-senders (ID 70) via send-only preparation; port set: membership, ready ring, delivery by member name (key for the CF source dictionary) |
| Membership removal | CF source extraction: the fast path via Mach trap -23 and the fallback MIG 3227 converge on the same kernel code |

```mermaid
flowchart LR
    SVC["SVC 0x80"] --> X16{"X16 sign"}
    X16 -- "non-negative" --> BSD["BSD sysent (558 x 24 B)"]
    X16 -- "negative" --> MT["Mach trap table (128 x 24 B)"]
    MT --> M2["mach_msg2: header reconstruction, framing check"]
    M2 --> KM["kmsg allocation (zone cache)"]
    KM --> QS["Queue send: lock, reserve, handoff or ring insert"]
    QS --> RCV["Receive: dequeue, sequence, continuation, turnstile loan"]
    RCV --> NS["Namespace re-check (identity, rights, generation)"]
    NS --> CO["Copyout: send-once to receive name, 24 B user header, zero kmsg"]
```

### 8.2 VM and Allocators

| Topic | Established |
|---|---|
| `vm_map_copyin` | small-copy path when extent ≤ 32 KiB; copyin policy selector (boot-arg `vm_map_cow_defeatured_enforce`, file value 2) |
| `vm_map_copyout` | packed-store lookup/insertion, consuming and cloning copyout; range allocator with bitmap entries and tagged lookup; fallback to generic interval search; reservation rollback |
| Kext allocations | backend null results are preserved through `IOMallocData` and typed-allocation paths |
| Zone/magazine | magazine capacity (8, or 10/14 by policy), `zcc_magazine_zone`, per-CPU caches, drain/prefill, bulk return into the zone bitmap, "both-full" retirement helper |
| Retirement | small retirement: zone interval check, heap class; metadata query (u16 extent); diagnostics → `_panic` (`zalloc.c:732`) |
| Cache-fill gate | byte `page_free_count <= vm_page_free_reserved`, set through a PID-1-associated setup; adaptive zone quota |
| Permanent storage / refill | one logical 16 KiB capacity over N physical pages; zeroing, page list, mapping requests, publication of ready metadata |
| pmap / SPTM | `pmap_enter_options` → three SPTM wrappers (`_sptm_retype`, mapping request with X16=2); per-CPU request/result protocol; the CPU initializer stores the raw return of SPTM selector 0x32 |

### 8.3 Early Boot

A separate chain of reports executes the kernel's early `main` in a private CPU: collection entry (saving X1/X2, SPTM record, copy of 1152 B of boot args and an 856 B header), application of 1,036,413 chained fixups, publication of collection headers, signing of module pointers (including six FairPlay table entries, 821,831 walker visits), boot-args/environment, platform and clocks, CPU enumeration and topology (CPU class 0/1 from a device tree property), bootstrap thread, 1029 startup callbacks (392 + 10 + 627 in the locks phase), longterm timer, early logging (the `MRS DAIF` boundary). This also includes an observation from dyld: `KernelArgs` → `ProgramVars`, removal of environment variables with the `DYLD_` prefix while keeping the `XPC_` entries used by libxpc. For FairPlay, only the signing of FairPlay-class tables and the provenance of globals later read by the kext matter; a full native boot is not claimed.

```mermaid
flowchart TD
    E["Collection entry: save X1/X2, SPTM record, copy boot args (1152 B) and header (856 B)"] --> FX["Apply 1,036,413 chained fixups"]
    FX --> HP["Publish collection headers"]
    HP --> PS["Sign module pointers (incl. 6 FairPlay table entries)"]
    PS --> BA["boot-args / environment"]
    BA --> PC["Platform and clocks"]
    PC --> CPU["CPU enumeration and topology"]
    CPU --> BT["Bootstrap thread"]
    BT --> SU["1029 startup callbacks (392 + 10 + 627 locks phase)"]
    SU --> LT["Longterm timer"]
    LT --> LOG["Early logging (MRS DAIF boundary)"]
```

---

## 9. Methodology

| Method | How it is applied |
|---|---|
| Static analysis (IDA + custom extractors) | function boundaries from `LC_FUNCTION_STARTS`, exact nlist names, decoding of chained fixups (format 8, IA/DA key, discriminators), resolution of virtual slots; IDA labels are not treated as primary evidence |
| "Original source" components | execution of genuine kernelcache function bytes in a private CPU (RAX/Unicorn-like emulator) between explicitly declared boundaries; API models are replaced with original code incrementally ("model removal") |
| Assumption register | every claim is tied to an assumption ID (CG1…, SW1…) with an explicit "stress test / falsification probe" |
| Independent oracles and replay | re-execution, byte-level packet oracles, verification of artifact preservation (hashes of earlier evidence) |
| SMT (Z3) | UNSAT obligations for lifted fragments (e.g., 29 obligations over 91 instructions in the admission report), scalar proofs |
| Live checks | `sysctl kern.uuid`, `kmutil showloaded`, registry enumeration, native port-rights verifier, IOSurface control connections; strictly read-only |
| Archived trace (ZUT/RAX) | 44 decoded guest headers, 22 sends; contains the failed open and no methods |

Every report explicitly separates the "source contract" (what the code does for given inputs) from "native" (what actually happened on the device) — the latter almost always remains open.

---

## 10. Key Findings

1. **All `fairplayd` ↔ FairPlayIOKit communication is synchronous** and goes through generic IOKit MIG 2865; async and notification ports are inherited as unsupported for FairPlay.
2. **Known selectors** — 21 (`ucRunVersioned`, 552 B), 22/23 (version/capabilities, 4 B), 26 (`ucSendFPMessage`, 16 B with a nested payload in task memory); all go through the sparse router and the fixed-size legacy adapter.
3. **The archived emulation run did not get past open** (`0xe00002c2`, null connection); the most consistent explanation is a generic UserClient init failure (FairPlay's `initWithTask` contains entitlement checks), but the exact branch is not proven.
4. **The AES path is two-level**: the outer `IOAESAcceleratorCommand` carrier (32 instances, 144 B) and the driver's inner hardware job (32 instances, 64 B, two `IODMACommand`s); processing proceeds in 32 KiB quanta, completion via IRQ bit 5.
5. **Synchronous AES** sleeps on event = carrier pointer; wakeup goes through `commandWakeup` → `_thread_wakeup_prim`, then the hashed wait queue and Clutch-like placement.
6. **The kext itself initiates RPC502/700** to a host special port (17/34) with an OOL string via `vm_map_copyin`; delivery to the userland receiver is traced in the original kernel code up to copyout.
7. **Sandbox participates in every method** via IOKit filter callbacks (resolver/applier/release) with a per-task policy cache.
8. **AppleKeyStore** is the only example in the group of kernel→user asynchronous notifications (via a saved send right), with its own lifecycle.

---

## 11. Open Questions

- The exact cause of `0xe00002c2` at open in the archived run; whether the historical kernel bytes match the inspected ones.
- Which connection name in the `fairplayd` namespace corresponds to which registry ID (the observer cannot obtain task rights).
- The native value of the 4 uninitialized output bytes of selector 26.
- Actual sandbox filter registration and policy decisions for FairPlay clients.
- The identity of the RPC502/700 receiver (the link between special port slot 17 and `com.apple.unfreed` is established only as the current launchd state).
- Whether service matching actually returns `AppleS8000AESAccelerator` as the AES provider on a specific device; MMIO behavior, DMA mapping, caches; actual generation of statuses and interrupts.
- The discrepancy between 81920 B (copy limit in `lskd`) and the full length passed to `performAES`.
- The continuation of the FairPlayIOKit constructor after the hardware AES call.
- The producer of the notification name in CoreKE and the consumer of events 42/43.
- PAC authentication was checked only logically (modifiers, discriminators), not in hardware.
- For the boot chain: the DAIF value at the logging boundary, a full native boot, authenticity of the device tree and SPTM responses.
- For the scheduler: native lost-wakeup, actual class membership and progress.

---

## Sources

**AES: provider, pool, gate, queue**
aes_provider_admission_report.md, aes_provider_queue_report.md, aes_command_gate_report.md, aes_command_pool_report.md, aes_carrier_initialization_report.md, aes_cleanup_epoch_report.md

**AES: AppleS8000AES driver, DMA, completion, wait**
aes_platform_gate_report.md, aes_configuration_commands_report.md, aes_trace_wakeup_report.md, aes_hardware_job_report.md, aes_dma_preparation_report.md, aes_quantum_binding_report.md, aes_completion_contract_report.md, aes_synchronous_wait_report.md

**Scheduler under the AES wait**
aes_event_registration_report.md, aes_event_wake_selection_report.md, aes_block_wake_handshake_report.md, aes_runqueue_membership_report.md, aes_cached_class_queue_report.md, aes_uncached_context_queue_report.md, aes_context_score_policy_report.md

**IOKit: FairPlayIOKit connection and methods**
iokit_connection_lifecycle_report.md, kernel_iokit_open_report.md, iokit_open_owner_26C5047e_report.md, iokit_metadata_26C5047e_report.md, iokit_selector21_transport_26C5047e_report.md, iokit_structure_arguments_report.md, iokit_sync_error_reply_report.md, iokit_filter_policy_report.md, iokit_async_contract_report.md, iokit_async_paths_26C5047e_report.md, iokit_close_owner_26C5047e_report.md, iolib_group_report.md

**IOKit: discovery and port rights (live controls)**
iokit_discovery_26C5047e_report.md, iokit_discovery_release_26C5047e_report.md, iokit_discovery_port_deleted_report.md, iokit_main_task_reply_queues_26C5047e_report.md, iokit_mig_reply_thread_exit_26C5047e_report.md, iokit_connection_publication_26C5047e_report.md, iokit_connection_description_26C5047e_report.md, iokit_connection_right_lifetime_26C5047e_report.md

**IORPC**
iorpc_remote_report.md, iorpc_object_conversion_report.md, iorpc_ool_serialization_report.md, iorpc_binary_parser_report.md

**AppleKeyStore**
applekeystore_notification_kernel_report.md, applekeystore_notification_lifecycle_report.md

**Kext RPC502/700 and the Mach substrate**
kernel_port_resolution_report.md, kernel_request_copyin_report.md, kernel_request_receive_report.md, kernel_request_delivery_report.md, kernel_reply_copyout_report.md, kernel_dispatch_report.md, kernel_kmsg_allocation_report.md, kernel_kmsg_queue_report.md, kernel_queue_send_report.md, kernel_queue_receive_report.md, kernel_receive_continuation_report.md, kernel_receive_copyout_report.md, kernel_receive_delivery_report.md, kernel_reply_namespace_report.md, kernel_reply_send_report.md, kernel_namespace_report.md, kernel_notification_send_report.md, kernel_portset_delivery_report.md, kernel_membership_removal_report.md

**VM, allocators, zones**
kernel_allocator_boundary_report.md, kernel_copyin_policy_report.md, kernel_map_store_init_report.md, kernel_range_resolver_report.md, kernel_range_fallback_report.md, kernel_cache_gate_report.md, kernel_magazine_bootstrap_report.md, kernel_magazine_bulk_return_report.md, kernel_magazine_depot_drain_report.md, kernel_permanent_storage_report.md, kernel_physical_zero_report.md, kernel_refill_publication_report.md, kernel_retirement_dispatch_report.md, kernel_retirement_query_report.md, kernel_retirement_magazines_report.md, kernel_retirement_diagnostics_report.md, kernel_mapping_context_report.md, kernel_mapping_transport_report.md

**Early kernel boot**
kernel_boot_header_handoff_report.md, kernel_boot_fixup_projection_report.md, kernel_boot_initializer_execution_report.md, kernel_boot_environment_publication_report.md, kernel_boot_option_execution_report.md, kernel_boot_cpu_identity_report.md, kernel_boot_logging_handoff_report.md, kernel_bootstrap_state_composition_report.md, kernel_collection_header_publication_report.md, kernel_cpu_initialization_execution_report.md, kernel_cpu_topology_handoff_report.md, kernel_platform_environment_execution_report.md, kernel_lock_bootstrap_execution_report.md, kernel_longterm_bootstrap_execution_report.md, kernel_early_logging_contract_report.md, kernel_early_logging_execution_report.md, kernel_initializer_pointer_signing_report.md, kernel_main_pointer_signing_report.md, kernel_args_environment_report.md

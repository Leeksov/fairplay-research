# Live FairPlay Topology on macOS: FairPlayIOKit, Its Clients and IPC Boundaries

This chapter consolidates the `live_*` group of reports, which check the statically recovered FairPlay architecture against the **installed** binaries and the **live** system (macOS build `26C5035r`, partly `26C5047e`). The central object is the kext `com.apple.driver.FairPlayIOKit` and its user client `com_apple_driver_FairPlayIOKitUserClient`: four daemons (`fairplayd`, `adid`, `lskdd`, `fairplaydeviceidentityd`) connect to it through IOKit, and the kext in turn makes reverse Mach RPCs into `fairplayd` via host special ports. Neighbouring paths were investigated in parallel: the Arcade subscription triggered by the kernel at `exec`; the AppleAVD video decoder, which calls FairPlayIOKit synchronously inside the kernel; the `fairplayd` ↔ `adid` XPC channel; and the DeviceIdentity path `fairplaydeviceidentityd` → `mobileactivationd`.

The general nature of the conclusions: almost all links are established **statically** (disassembly of the installed boot fileset and of the daemons' arm64e slices, UUID/hash matching), plus **offline replays** of fragments of the original instructions and **read-only observations** of the live system (IORegistry, `launchctl print`, `sysctl`, unified log). Native correlation of "a specific daemon request ↔ a specific kext call" remains open almost everywhere — this is the recurring theme of all the reports.

```mermaid
flowchart LR
    subgraph User["User space"]
        FPD["fairplayd"]
        ADID["adid (CoreADI)"]
        LSKDD["lskdd"]
        FPDI["fairplaydeviceidentityd"]
        AKD["akd"]
        LD["launchd (PID 1)"]
        VTX["VTDecoderXPCService"]
        MA["mobileactivationd"]
    end
    subgraph Kernel["XNU kernel"]
        FPK["FairPlayIOKit kext"]
        AVD["AppleAVD"]
        TXT["IOTextEncryptionFamily"]
    end
    FPD -- "IOKit" --> FPK
    ADID -- "IOKit" --> FPK
    LSKDD -- "IOKit" --> FPK
    FPDI -- "IOKit" --> FPK
    FPK -- "RPC 502 via host slot 17" --> FPD
    FPD -- "XPC com.apple.adid" --> ADID
    AKD -- "XPC (adi-client)" --> ADID
    FPDI -- "DeviceIdentity NSXPC" --> MA
    LD -- "host slots 17 / 31, check-in" --> FPD
    VTX -- "IOKit" --> AVD
    AVD -- "synchronous in-kernel calls" --> FPK
    TXT -- "constructor triggers RPC" --> FPK
```

---

## 1. Components

### 1.1 Binaries and processes

| Component | Type | Role in this group |
| --- | --- | --- |
| `com.apple.driver.FairPlayIOKit` (class `com_apple_driver_FairPlayIOKit`) | kext in the boot fileset | IOService provider, published as a direct child of `IOResources` (`IOMatchedAtBoot = true`); implements the user client methods, the obfuscated "provider" layer, and the reverse RPCs 502/700 to the daemon |
| `com_apple_driver_FairPlayIOKitUserClient` | IOUserClient class | connection object; 248 B; holds task, provider, mode (+240), a "death byte", and the context cell |
| `fairplayd` | daemon (launchd job `com.apple.fairplayd`) | main FairPlayIOKit client; server for RPC 502→602 (via host slot 17, `com.apple.unfreed`); Arcade server (slot 31, `com.apple.arcade.fpsd`); XPC client of `com.apple.adid` |
| `adid` (CoreADI) | daemon | FairPlayIOKit client; XPC server `com.apple.adid`; publishes notify events |
| `lskdd` | daemon | FairPlayIOKit client (LSKD side), endpoints `com.apple.lskdd`, `com.apple.lskdd.xpc` |
| `fairplaydeviceidentityd` (FPDI) | daemon | client of FairPlayIOKit (and of `AvpFairPlayDriver`); calls DeviceIdentity → `mobileactivationd` |
| `akd` | daemon | observed XPC peer of `adid`, carrying the `adi-client` entitlement |
| `launchd` (PID 1) | init | registers endpoints, publishes host special ports 17/31, check-in of receive rights, return of rights (notification 69) |
| XNU kernel | kernel | IOKit MIG subsystem (IDs in the 2800s), Mach IPC, kernel RPC transport, Arcade handoff (`AST_ARCADE`) |
| `AppleAVD` + `AppleAVDUserClient` | video decoder kext | calls FairPlayIOKit synchronously (metadata, authorization, decrypt slots, IOSurface protection) |
| AppleVideoDecoder plug-in / `VTDecoderXPCService` (`com.apple.coremedia.videodecoder`) | user space | IOKit client of AppleAVD; obtains the FairPlay context from CoreMedia |
| CoreMedia / MediaToolbox | frameworks | sample buffer with an attached decryptor; factory for the FairPlay limited cryptor |
| `com.apple.IOTextEncryptionFamily` (`AppleFairplayTextCrypterSession`) | kext | text pager; calls the FairPlay constructor, which produces RPC 502 |
| IOSurface driver | kext | task-scoped surface lookup for protection checks |
| DeviceIdentity.framework, `mobileactivationd` | framework/daemon | issues the key and certificates for FPDI over NSXPC |

### 1.2 Live topology (IORegistry + launchd)

IORegistry snapshots showed **four** child user clients under the FairPlayIOKit provider (beneath `IOResources`) (some snapshots showed three; the set changed between snapshots because processes restarted). Attribution was confirmed by a three-way match: creator PID in the registry ↔ `kinfo_proc` (`p_comm`, start time) ↔ CodeDirectory hash + executable offset, which unambiguously select the installed arm64e slice.

```mermaid
flowchart TD
    IOR["IOResources"] --> SVC["com_apple_driver_FairPlayIOKit (service)"]
    SVC --> UC1["FairPlayIOKitUserClient"]
    SVC --> UC2["FairPlayIOKitUserClient"]
    SVC --> UC3["FairPlayIOKitUserClient"]
    SVC --> UC4["FairPlayIOKitUserClient"]
    UC1 -. creator .- P1["adid"]
    UC2 -. creator .- P2["fairplayd"]
    UC3 -. creator .- P3["lskdd"]
    UC4 -. creator .- P4["fairplaydeviceidentityd"]
```

Endpoints that `launchctl print` showed as active:

| Job | Endpoint | Host special slot |
| --- | --- | --- |
| `com.apple.fairplayd` | `com.apple.unfreed` | 17 |
| `com.apple.fairplayd` | `com.apple.arcade.fpsd` | 31 |
| `com.apple.fairplayd` | `com.apple.fairplayd`, `.xpc`, `com.apple.fpsd`, `com.apple.fpsd.sim` | — |
| `com.apple.adid` | `com.apple.adid` | — |
| `com.apple.lskdd` | `com.apple.lskdd`, `com.apple.lskdd.xpc` | — |
| `com.apple.fairplaydeviceidentityd` | `com.apple.fairplaydeviceidentityd` | — |

Slot 34 was not observed in these jobs (it is required by the alternative RPC 700, see §4). Launch reasons according to the launchd log: `adid` — `incomplete work`, FPDI/`fairplayd` — `ipc (mach)`, `lskdd` — `xpc event`.

---

## 2. Admission to FairPlayIOKit: entitlements, open, modes

### 2.1 Entitlements and the check path

The kernel exported the Boolean `com.apple.private.FairPlayIOKitUserClient.access = true` for all creator processes; the live DER blobs matched the signed entitlement slots in the loaded slices byte for byte. The kext performs the check via an AMFI lookup on the owning task.

The `initWithTask` initializer queries **three** keys before the first check:

| Label | Entitlement | Effect |
| --- | --- | --- |
| Ordinary | `com.apple.private.FairPlayIOKitUserClient.access` | admission, mode 0 |
| Provision-info | `com.apple.private.ProvInfoIOKitUserClient.access` | admission, mode 0 |
| Virtual | `com.apple.private.FairPlayIOKitUserClient.Virtual.access` | admission, mode 1 |

The comparison is by pointer identity with the `kOSBooleanTrue` singleton. Outcomes: all absent → "missing" diagnostic; present but not true → "invalid"; otherwise mode 0, and Virtual=true **always** switches the mode to 1 (Ordinary does not suppress Virtual). The model was checked on 64 profiles × 4 branches = 256 cases. For `fairplayd` the entitlement snapshot predicts mode 0.

```mermaid
flowchart TD
    A["initWithTask: query Ordinary, Provision-info, Virtual"] --> B{"Any key present?"}
    B -- "no" --> M["diagnostic: missing"]
    B -- "yes" --> C{"Values identical to kOSBooleanTrue?"}
    C -- "no" --> I["diagnostic: invalid"]
    C -- "yes" --> D["admitted, mode 0"]
    D --> E{"Virtual == true?"}
    E -- "yes" --> F["mode 1"]
    E -- "no" --> G["mode 0"]
```

The mode does **not** select an entry in the synchronous method table; it is normalized at `start` (only the value 1 is preserved), passed into the provider context and consumed inside the kernel by selector 26 (the `mode == 1` branch).

Separately: when handling an XPC peer, `adid` checks a **different** entitlement — `adi-client` (observed on `akd`, absent on `fairplayd`). In other words, admission to the kext and admission to the CoreADI service are distinct mandates.

### 2.2 Native verification of a rejection

A standalone verifier without entitlements called the public type-zero `IOServiceOpen`: the live log showed an "entitlement missing" diagnostic with the driver UUID, return offset and thread ID matching the installed `IOLog` site in `initWithTask`; the call returned `0xe00002c2` (`kIOReturnBadArgument`) and a null connection. This is the only fully native point where a kext event is matched to a specific call.

### 2.3 Construction and opening

```mermaid
flowchart TD
    S1["IOServiceOpen (MIG 2862, dest = service port type 0x28)"] --> S2["IOService::newUserClient, IOUserClientClass = ...FairPlayIOKitUserClient"]
    S2 --> S3["metaclass lookup, alloc (248 B typed), superclass-chain check"]
    S3 --> S4["initWithTask: generic IOKit init (A) AND FairPlay task init (B)<br/>B runs even when A == false"]
    S4 --> S5["attach / start, export client as port type 0x27"]
    S5 --> S6["reply 2962: send-right descriptor, or null + app status"]
```

Key observations:

- **Two status channels.** An early service/task failure yields `0xe00002c2` as a routine error; a failure in the inherited constructor yields routine success + application result `0xe00002c2` + null connection. The archived RAX trace of `fairplayd` (52 B complex reply, null descriptor) corresponds to the second channel, but the specific gate that failed is unknown.
- **Releasing an unpublished client.** When init fails, the constructor drops its reference before attach/start/export; the final release goes through IOKit cleanup into the kext's deleting destructor (same typed view, 248 B).
- **Port export.** The client is exported as an `IOMachPort` of type `0x27`; the port→object binding is PAC-signed with a type-dependent modifier (type XOR a constant), so importers of the service port (`0x28`) and the connection port (`0x27`) are not interchangeable. The connection name is published into the caller's IPC space during receive-side copyout (`MACH_MSG_TYPE_PORT_SEND`).
- **VMM context.** `fairplayd` (and FPDI inside `dispatch_once`) reads `kern.hv_vmm_present` (the kernel takes `vmm-present` from `/defaults` in the IODeviceTree) — the result influences the choice of the initial service class. On the live system it is 0.
- **FPDI matching.** For `fairplaydeviceidentityd` the first candidate is `AvpFairPlayDriver`; after an open error or a method rejection, the continuation may start a second lookup of `com_apple_driver_FairPlayIOKit`.

```mermaid
flowchart LR
    F0["FPDI start"] --> F1["lookup AvpFairPlayDriver"]
    F1 --> F2{"open and method OK?"}
    F2 -- "yes" --> F3["use AvpFairPlayDriver"]
    F2 -- "open error or method rejected" --> F4["second lookup com_apple_driver_FairPlayIOKit"]
```

### 2.4 Connection lifecycle and retirement

```mermaid
stateDiagram-v2
    [*] --> Allocated: newUserClient
    Allocated --> Released: init fails (before attach)
    Allocated --> Published: open OK, port 0x27 exported
    Published --> Closing: close 2816 → clientClose
    Published --> Died: no-senders on 0x27 → clientDied
    Published --> Died: task teardown (last owner removed)
    Closing --> Terminating: IOService terminate(0)
    Died --> Terminating
    Terminating --> Stopped: async termination worker → FairPlay stop
    Stopped --> [*]: provider cleanup (_kratpzs81h) frees the context
```

- The no-senders callback rechecks the send-right count and the make-send generation, then removes the `IOMachPort` association and calls `clientDied`.
- `stop` passes the obfuscated cleanup routine the address of the same context cell used by the startup adapter (`_lapsl183ah` creates a 24 B `site.IOUCCtx`; `_kratpzs81h` walks the list of 16 B `site.UIDList` nodes and frees them).

---

## 3. FairPlayIOKit's IOKit method surface

### 3.1 What is implemented and what is inherited "empty"

Most of the reports methodically close out all IOKit MIG routes (91 populated routines, 23 of which import the connection port), showing which of them actually do something for FairPlay.

| MIG / API | Behaviour for the FairPlay user client |
| --- | --- |
| 2865 `IOConnectCallMethod` (sync) | main path; selector lookup + size checks |
| 2822–2825 (legacy scalar/struct) | converge on the 2865 handler |
| 2866 / 2845–2848 (async) | with a non-null wake port → `kIOReturnUnsupported` before dispatch |
| 2872 (var-output, `kIOConnectMethodVarOutputSize`) | for selector 21 the fixed 552 B check rejects the request (`kIOReturnBadArgument`) |
| direct traps (`getTargetAndTrapForIndex`) | the leaf returns null → `kIOReturnNotFound`; the daemons do not import the trap API |
| `clientMemoryForType` (map/unmap, 5 routes) | inherited → `kIOReturnUnsupported`, no mapping is created |
| `registerNotificationPort`, `connectClient` | `kIOReturnUnsupported`; the send reference from the request is released |
| 2852 `getNotificationSemaphore` | `kIOReturnUnsupported`, no semaphore is published |
| 2821 `IOConnectSetCFProperties` | `IORegistryEntry::setProperties` → `kIOReturnUnsupported` |
| 2816 close | `clientClose` → terminate |

Conclusion: the only meaningful surface is the **synchronous struct methods via 2865**.

```mermaid
flowchart LR
    subgraph Live["Meaningful"]
        M2865["2865 IOConnectCallMethod"]
        L["2822-2825 legacy"]
        C2816["2816 close"]
    end
    subgraph Dead["Rejected or unsupported"]
        AS["2866 / 2845-2848 async"]
        V["2872 var-output"]
        T["direct traps"]
        MAP["clientMemoryForType"]
        NP["registerNotificationPort / connectClient"]
        SEM["2852 getNotificationSemaphore"]
        SP["2821 IOConnectSetCFProperties"]
    end
    L --> M2865
    M2865 --> SEL["selector table: 20, 21, 22, 23, 26, 30-35"]
    C2816 --> TERM["clientClose → terminate"]
```

### 3.2 Selectors

| Selector | Method / provider | What is known |
| --- | --- | --- |
| 20 | via the protected dispatcher | one of 8 entries into the shared dispatcher |
| 21 | inner routine with `site.KBCrypt` (1088 B) | builds a token, looks it up in the registry, may insert a node into a doubly linked list; serializes a 12 B record into the output stream; fixed size 552 B |
| 22 | version | 0 B in, 4 B out (on this build returns the provider version) |
| 23 | capability word | 0 B in, 4 B out |
| 26 | `ucSendFPMessage` → `_PRnut72j9` | main "message" channel: 16 B in / 16 B out (in-place descriptor pointing to a task buffer), TLV parser, mode-dependent branches |
| 30–35 | provisioning | from the diagnostic strings: `generateSeed`, `exchangeWithHoover` (via IOAV), `getEncryptedSeedSegment`, `generateInFieldSeed`, `encryptSUInfo`, `encryptWithWrappedKey` |

Methodology for 30–35: an inventory of all 52 direct `IOLog`/`IOLogv` calls in the kext (a scan of 421,797 instructions, 450 `LC_FUNCTION_STARTS`), binding format strings to the obfuscated provider symbols through authenticated chained fixups.

The values of selectors 22/23 recovered statically later matched the values that FPDI decodes from a modelled selector 26 reply (see §6) — an independent confirmation.

### 3.3 Protected dispatcher

Eight call sites in the kext enter the same obfuscated dispatcher through an authenticated table (index `0xf27`): the RPC constructor, selector 20 and six other wrappers with different operation words and argument record shapes. Example: the "token query" operation reads a u32 token, looks for a node carrying the registry marker and returns one of two fixed u64 values depending on a flag bit of the node. The producer of this operation and the meaning of the values are unknown.

---

## 4. Reverse channel: kernel → `fairplayd` RPC 502/602 (and 700/800)

### 4.1 Who initiates

```mermaid
flowchart TD
    T1["AppleFairplayTextCrypterSession::fairplayOpen<br/>(IOTextEncryptionFamily, text pager)"] --> T2["FairPlay provider vptr+0x8d8 (ycJai39mD8)"]
    X1["other direct callers: DCkic, xhU6d1"] --> T3
    T2 --> T3["constructor _fcHfFIGhsx (origin, mode=1)"]
    T3 --> T4["protected dispatcher"]
    T4 -- "mode 1" --> R1["host special slot 17 → RPC 502 (expects 602)"]
    T4 -- "otherwise" --> R2["host special slot 34 → RPC 700 (expects 800)"]
```

All three direct callers of the constructor pass mode = 1, so on this build only 502 via slot 17 (`com.apple.unfreed` → `fairplayd`) is actually reachable. The 700/slot 34 branch is implemented, but its producer and live peer were not found. The context is the opening of a FairPlay-protected executable image: RPC 502 carries the **file name** (OOL) and three scalar arguments; the constructor uses the reply to set up the "security record" of the page decryptor.

### 4.2 Transport and rights

| Step | Details |
| --- | --- |
| Destination | `host_get_special_port(host_priv, 17)` → send right to the `fairplayd` receive right |
| Reply | kernel-owned reply object bound to the thread (thread +0x3f0), kind `0x0b`; a **send-once** name appears in the daemon's namespace |
| Request | 88 B in the kernel, 80 B in user space; one OOL descriptor (copy object from `ipc_kernel_map` → mapped address in the daemon), the length is duplicated and checked for equality; three u64 scalars |
| Receipt in the daemon | CoreFoundation run loop: port set, AV trailer format 0 (68 B), the MIG stub reads the audit token beyond the inline size |
| Reply 602 | ID+100; destination = incoming remote name; success — 384 B complex (2 OOL + two fixed records of 136 B and 172 B), error — 36 B simple |
| Return to the kext | header conversion, copy into a 400 B buffer (8 B trailer path); first OOL `vm_map_copyout` into `kernel_map`, wired; the second is discarded; the close routine unwires and deallocates |

```mermaid
sequenceDiagram
    participant K as FairPlayIOKit
    participant RPC as Kernel RPC transport
    participant H as Host slot 17
    participant D as fairplayd RPC 502 stub
    participant APP as fairplayd app handler
    K->>RPC: build request (filename OOL, 3 u64 args)
    RPC->>H: host_get_special_port(host_priv, 17)
    H->>D: msg 502 (88 B kernel / 80 B user, send-once reply name)
    D->>APP: filename, args
    APP-->>D: result
    D-->>RPC: mach_msg 602 to send-once (384 B complex or 36 B simple)
    RPC-->>K: kernel copyback into 400 B buffer
    K->>K: reply parser, first OOL copyout to kernel_map and wire, second discarded
```

### 4.3 Audit token

The kernel RPC selects a trailer template with **zero** audit words. The daemon projects word 5 (PID) into its output — under normal delivery this is 0, i.e. "the sender is the kernel". A separate report shows how the kernel qualifies process identity: across `exec` the PID is preserved but the PID version (word 7) changes, and `csops_audittoken` rejects the pre-exec token with `ESRCH` — this was a controlled native experiment.

### 4.4 Errors

The 502/700 clients distinguish: a transport error, a delivered Mach notification (ID 71 when the send-once is released through the notification path → `MIG_SERVER_DIED`), a reply ID mismatch, and an application error. All branches converge on a shared error path (with an additional discard of the request copy for three transport codes); the constructor returns a negative status and a null handle, and the text pager treats this as a failed open. On generic destroy, the daemon's error branch frees the mapped filename buffer via `mach_msg_destroy`; the fate of the mapping on the success path is unknown.

```mermaid
flowchart LR
    E1["transport error"] --> EP["shared error path"]
    E2["Mach notification ID 71 → MIG_SERVER_DIED"] --> EP
    E3["reply ID mismatch"] --> EP
    E4["application error"] --> EP
    EP --> EC["constructor: negative status, null handle"]
    EC --> EF["text pager: open failed"]
```

---

## 5. launchd: publishing host slots and checking in rights

Several reports analyse how the receive right of the `com.apple.unfreed` service reaches `fairplayd` and comes back.

```mermaid
sequenceDiagram
    participant L as launchd (holds receive)
    participant K as Kernel
    participant F as fairplayd
    L->>K: host_set_special_port(17 / 31), publish for the kernel
    F->>L: check-in, XPC interface 5, routine 206
    L-->>F: reply with receive right under key port
    Note over L: launchd keeps a send right and requests notification 69
    F->>F: CFMachPort source, name-to-source dictionary, mach_port_insert_member into port set
    Note over F: later, destroy or exit of fairplayd
    K-->>L: receive right returned via backup destination, complex notification 69
    L->>L: find dispatch source by name, reset flag selects recovery branch
```

Established facts:

- Check-in through `launchd` routine 206 is confirmed by an archived RAX trace (the guest received a descriptor for `com.apple.unfreed` and inserted it into the port set).
- The `reset` flag is 0 for all six FairPlay endpoints → when rights are returned, launchd takes the guard assertion + temporary owner path rather than asynchronous destruction.
- The temporary-owner setter enables importance donation; when the right is put "in transit" the marker is cleared but the donation remains. Confirmed by a native test on private ports.
- Native control: when a receive right is passed between tasks and returned, the parent sees **the same numeric name** with the original send reference (thanks to the retained send right).
- `launchctl print` takes host slot data from its own record and description table; a non-zero setter result produces a separate diagnostic — i.e. "active" in launchd ≠ proven population of the host table.
- Service metadata queries (`mach_port_kobject`-like requests) for send rights from bootstrap return `KERN_INVALID_RIGHT` — they do not allow `com.apple.unfreed` to be linked to the slot 17 object.
- Mach trace (kdebug) is not called directly in the selected kernel paths; there are only entry/exit markers of the host-special setter MIG stub, without the slot number.

---

## 6. Selector 26 from the inside: TLV messages

The largest subgroup is a step-by-step offline replay of the selector 26 core (`_PRnut72j9`) on the installed instruction bytes, with aggregates reconstructed from `fairplayd`, `adid` and FPDI.

### 6.1 Data flow

```mermaid
flowchart TD
    D1["user buffer (in-place descriptor)"] --> D2["provider staging copy"]
    D2 --> D3["first parser: 10 B big-endian header (length, then tag/type), scalar or span"]
    D3 --> D4["site.FPTTLVNode (32 B) + data buffer (IOMallocData) → container (doubly linked)"]
    D4 --> D5["zero-tag trailer → success branch, container retired → fallback parser"]
    D5 --> D6["fallback: copy of the full staging, new 3-node container"]
    D6 --> R1["record 1 → command word (selects command branch)"]
    D6 --> R3["record 3 → 19 B string → djb2-like hash → UIDList discriminator"]
    D6 --> R2["record 2 → span 208/224 B"]
    R2 --> D7["FPMessageAttr (112 B) + kernel random → FPMessage (128 B) → second span parse"]
    D7 --> D8["4 nested records, 5 key lookups → private helper"]
    D8 --> D9["(mode == 1 branch) / tunnel tables"]
    D9 --> D10["cleanup, staging restored, non-zero status → MIG short reply"]
```

### 6.2 Kext objects and state

| Type (typed allocator "site.") | Size | Role |
| --- | --- | --- |
| `IOUCCtx` | 24 B | per-client provider context (mode, list head) |
| `UIDList` | 16 B | list node in the context: discriminator + tunnel marker |
| `FPTTLV` / `FPTTLVNode` | 16 / 32 B | TLV container and node |
| `FPMessageAttr` / `FPMessage` | 112 / 128 B | attributes and parsed message |
| `FPHashTable` | 16 B + 3072 B | global shared table (holder is a module-global cell), lazily initialized |
| `FPSecureTunnel` / `FPSecureTunnelAttr` | 120 / 8 B | "secure tunnel" object, stored as a payload in the shared table |
| `KBCrypt` / `KBCryptShared` | 1088 B / — | selector 21 context, token registry |

The link between insertion and cleanup is closed at the field level: `_PRnut72j9` creates a tunnel, copies its marker into a `UIDList` node and puts the tunnel into the shared table; at `stop`, `_kratpzs81h` finds the table entry by marker, removes it and requests a typed free of the same `FPSecureTunnel` type. Tunnels therefore live within the scope of a connection and are cleaned up when it is retired.

```mermaid
flowchart LR
    subgraph PerClient["Per-connection context"]
        CTX["IOUCCtx (24 B)"] --> UL["UIDList node (16 B)<br/>discriminator + tunnel marker"]
    end
    subgraph Shared["Global shared table"]
        HT["FPHashTable"] --> TUN["FPSecureTunnel (120 B) payload"]
    end
    P["_PRnut72j9 (selector 26)"] -- "create tunnel, copy marker" --> UL
    P -- "insert tunnel" --> HT
    K["_kratpzs81h (stop)"] -- "walk list" --> UL
    K -- "find by marker, remove, typed free" --> TUN
```

### 6.3 Observations on client compatibility

- The command from `fairplayd` selects the first entry of the command table; FPDI and the `adid` fixture select the second.
- The schema key requested by the parser appears in archived ADID Avp selector 100 packets — i.e. the common TLV format is also used by CoreADI.
- The three tags by which the kext looks up fields in a message were independently found at lookup sites in `fairplayd`: a shared record vocabulary on both sides.
- **Size mismatch in FPDI:** via the `AvpFairPlayDriver` path FPDI passes 96 B in / 96 B out, whereas FairPlayIOKit declares 16/16 for selector 26 — if such a call reached FairPlayIOKit, the input-count gate would return `kIOReturnBadArgument` before `ucSendFPMessage`. For the actual FairPlayIOKit route, FPDI uses the correct 16/16 with an in-place descriptor pointing to a 96 B buffer.

### 6.4 FPDI: reply handling

The FPDI replays carry a modelled selector 26 reply all the way through: output count check (exactly 96 B), reading six big-endian records, decoding five scalars (three of which match selector 22/23 and the third value), writing five 14 B record images, linking them into a list, cleanup, writing the result and comparison by the caller. A separate "mismatch" branch initializes a cache via `dispatch_once` (the same `kern.hv_vmm_present`). FPDI allocations go through the daemon's own arena allocator (`mmap`-backed size classes).

---

## 7. Neighbouring subsystems

### 7.1 `fairplayd` ↔ `adid` (XPC)

```mermaid
sequenceDiagram
    participant F as fairplayd
    participant A as adid listener / peer adapter
    participant N as notifyd
    F->>A: xpc_connection_create(com.apple.adid)
    F->>A: dict data bytes, send_with_reply_sync
    A->>A: read 32 B peer audit token, check adi-client
    A-->>F: dict data bytes, xpc_dictionary_send_reply
    Note over F,A: retried once on XPC_ERROR_CONNECTION_INTERRUPTED
    A->>N: notify_post(name)
    N-->>F: notification (cache invalidation)
```

- The transport is synchronous: the reply is a send-once derived from the client's **thread special reply port** (trap -50, bound to thread +0x450, kind `0x0b`); both send paths converge on the libdispatch Mach send (trap -47).
- `adid` reads the peer's 32 B audit token and checks `adi-client` via a Security task lookup (by the audit-token-qualified PID).
- The link between a specific XPC request and an IOKit call has not been established.

### 7.2 Arcade: subscription at process launch

```mermaid
sequenceDiagram
    participant P as New process (non-platform, Arcade entitlement)
    participant K as Kernel
    participant F as fairplayd
    P->>K: posix_spawn / execve
    K->>K: set AST_ARCADE (bit 11) on the new thread
    Note over K: return-to-user triggers handoff
    alt no endpoint yet
        K->>F: 41471 one-way via host slot 31 (send on kernel registration object)
        F->>K: 51471 register anonymous send right
        K-->>F: 51571 status
    else endpoint present
        K->>F: 61471 (4096 B OOL + executable file offset)
        F-->>K: 61571 (status, decision)
    end
    Note over K,P: decision 1 or other errors terminate the task, two errors retry endpoint acquisition
```

The kernel MIG table of the generic server dispatches 51471 and replies with 51571 to the reply port from the header. The executable offset (process +0x5a0) was confirmed via `_proc_getexecutableoffset`; in three runs of `fairplayd` with different offsets, the pre-send path did not read it and produced identical CoreFP XPC payloads. The archived RAX trace contains no Arcade messages.

```mermaid
stateDiagram-v2
    [*] --> Pending: exec sets AST_ARCADE
    Pending --> Registering: no endpoint (41471 / 51471 / 51571)
    Pending --> Querying: endpoint present (61471)
    Registering --> Querying: endpoint obtained
    Querying --> Running: 61571 other decision
    Querying --> Terminated: decision 1 or other errors
    Querying --> Registering: two error codes retry endpoint acquisition
    Running --> [*]
    Terminated --> [*]
```

### 7.3 AppleAVD and the video pipeline

```mermaid
flowchart TD
    APP["App"] --> VT["VideoToolbox"]
    VT -- "XPC" --> VTX["com.apple.coremedia.videodecoder (VTDecoderXPCService)<br/>memory-origin endpoint, XPC shm for sample storage"]
    VTX --> SB["CoreMedia sample buffer + decryptor<br/>(MediaToolbox factory → FairPlay limited cryptor)"]
    SB -- "decryptor method → opaque context" --> PL["AppleVideoDecoder plug-in"]
    PL -- "IOKit: selector 0 createDecoder, selector 6 setCryptSession, setCallback (2866)" --> UC["AppleAVDUserClient"]
    UC --> AVD["AppleAVD"]
    subgraph InKernel["Synchronous in-kernel calls, no Mach"]
        AVD -- "retained IOService (+0x268)" --> FPK["FairPlayIOKit"]
        FPK --> M1["getFPADSCryptInfo / getKDADSCryptInfo<br/>(metadata, KD branch builds an LSKD request)"]
        FPK --> M2["isAVDDecryptionAllowed (authorization)"]
        FPK --> M3["getRequiredIOSurfaceProtectionOptions<br/>(+ IOSurface task-scoped lookup)"]
        FPK --> M4["decryptFrame* slots (constant stubs on this build)"]
    end
    AVD -- "completions: sendAsyncResult64 → msg ID 53" --> PL
```

AppleAVD obtains FairPlayIOKit via `waitForMatchingService(UINT64_MAX)` + `safeMetaCast` and releases it in `stop`. 10 authenticated call sites; the 4 "frame" slots return constants on this build. Only `createDecoder` was natively confirmed (22 `VTDecoderXPCService` entries in the log), with no link to FairPlay.

### 7.4 FPDI ↔ DeviceIdentity ↔ mobileactivationd

`fairplaydeviceidentityd` wraps the asynchronous DeviceIdentity API in a synchronous call (completion: `SecKeyRef`, an `NSArray` of two certificates, `NSError`). When issuance is needed, the framework sends a synchronous NSXPC request to the privileged Mach service `com.apple.mobileactivationd` (the selector is exported by the server). The scheduled caller passes null outputs and consumes only the status; two protected sites, via an authenticated table, can request the key and certificates.

```mermaid
sequenceDiagram
    participant F as fairplaydeviceidentityd
    participant DI as DeviceIdentity.framework
    participant M as mobileactivationd
    F->>DI: asynchronous DeviceIdentity API, wrapped as a synchronous call
    opt issuance needed
        DI->>M: synchronous NSXPC request (com.apple.mobileactivationd)
        M-->>DI: reply
    end
    DI-->>F: completion (SecKeyRef, NSArray of 2 certificates, NSError)
    Note over F: scheduled caller passes null outputs and consumes only status
```

---

## 8. Methodology

| Method | How it was applied |
| --- | --- |
| Identity matching | kernel/kext UUIDs, SHA-256 of the boot fileset, CodeDirectory hash and executable offset of the live process → selection of the exact arm64e slice; comparison with a "pinned" reference (differences only in ADRP/ADD/LDR immediates or the CMS slot) |
| Static analysis (IDA) | resolution of authenticated chained fixups/vtable slots and PAC discriminators; scanning of all B/BL; `LC_FUNCTION_STARTS` for function boundaries |
| Offline replay | execution of the original instruction bytes (kext and daemons) with modelled allocations/returns; dozens of cases per hypothesis |
| Archived emulation (RAX) | running `fairplayd` under an emulator with a Mach bridge: 44 messages, open ended with a null connection; not a single RPC 502/602/700/800 or Arcade header |
| Read-only live observations | IORegistry, `kinfo_proc`, `launchctl print`, `sysctl`, unified log (26 h window — not a single `fairplayd`/FairPlayIOKit event) |
| Native control experiments | only on our own ports/processes: receive right transfer, port sets, temporary owner, audit token across exec, open without entitlement, namespace visibility (task-read/inspect rights for other processes are not granted to an ordinary observer) |
| Assumption register | every report contains a table of premises with falsification checks |

---

## 9. Open questions

1. **Not a single natively matched transaction** daemon → kext (a successful 2962 with a descriptor followed by a 2865 in the same namespace). Task-local connection names are not accessible to the observer.
2. **RPC 502/602 was not observed live**; the object in host slot 17 is not provably linked to the `fairplayd` receive right (`com.apple.unfreed`).
3. **RPC 700/800 and slot 34:** implemented, but the producer of mode ≠ 1 and the live peer were not found.
4. Which gate caused the open rejection in the archived RAX run (`0xe00002c2`), and on which historical kernel build.
5. Selector 26: the meaning of records and commands, native bytes; reachability of the full path from selector 26 to tunnel insertion; pointer correspondence between allocation and free.
6. Selector 21: the link between a populated `KBCrypt` node and its publication in the registry; whether the serialized token survives until the reply to the daemon.
7. The meaning of the two u64 results of the token query, and its producer.
8. Reasons for the restarts of `adid`/`lskdd`/FPDI between registry snapshots, and the lifetime of their connections.
9. AppleAVD: native execution of `setCryptSession`/metadata calls, which decryptor is actually attached to the sample buffer, and whether this produces traffic to `fairplayd`.
10. FPDI 96/96 vs 16/16: which route is actually used in production.
11. Arcade: the contents of slot 31, delivery of 41471/61471, actual decisions.
12. DeviceIdentity: the specific Mach IDs and libxpc sites of the request to `mobileactivationd`.

---

## Sources

**Topology, processes, entitlements**
live_fairplay_interface_topology_report.md, live_fairplay_additional_clients_report.md, live_fairplay_creator_process_report.md, live_fairplay_registry_lifecycle_report.md, live_fairplay_launch_reasons_report.md, live_fairplay_client_entitlements_report.md, live_fairplay_entitlement_modes_report.md, live_fairplay_open_admission_report.md, live_adid_peer_entitlement_report.md, live_audit_token_generation_report.md, live_fairplay_task_namespace_report.md, live_fairplay_class_identity_report.md, live_fairplay_service_personality_report.md, live_fairplay_vmm_context_report.md

**Open, connection, retirement**
live_fairplay_client_class_report.md, live_fairplay_iokit_open_report.md, live_fairplay_iokit_base_initialization_report.md, live_fairplay_constructor_release_report.md, live_fairplay_connection_report.md, live_fairplay_connection_retirement_report.md, live_fairplay_provider_stop_report.md, live_fairplay_context_lifecycle_report.md, live_fairplay_iokit_logs_report.md, live_fairplay_diagnostic_inventory_report.md

**IOKit method surface**
live_fairplay_connection_mig_inventory_report.md, live_fairplay_legacy_methods_report.md, live_fairplay_variable_output_report.md, live_fairplay_direct_trap_report.md, live_fairplay_mapping_report.md, live_fairplay_connection_aux_report.md, live_fairplay_notification_semaphore_report.md, live_fairplay_set_properties_report.md, live_fairplay_metadata_report.md, live_fairplay_dispatcher_ingress_report.md, live_fairplay_token_query_report.md

**Selector 21**
live_fairplay_selector21_token_source_report.md, live_fairplay_selector21_node_population_report.md, live_fairplay_selector21_token_serialization_report.md, live_fairplay_registry_insertion_report.md

**Selector 26 and TLV messages**
live_fairplay_core_entry_report.md, live_fairplay_early_header_report.md, live_fairplay_early_data_report.md, live_fairplay_early_writer_report.md, live_fairplay_early_publication_report.md, live_fairplay_early_schema_report.md, live_fairplay_schema_search_report.md, live_fairplay_schema_scalar_report.md, live_fairplay_schema_lookup_result_report.md, live_fairplay_schema_registry_report.md, live_fairplay_selector26_parse_report.md, live_fairplay_selector26_fallback_report.md, live_fairplay_selector26_consumer_report.md, live_fairplay_selector26_nested_report.md, live_fairplay_selector26_helper_report.md, live_fairplay_selector26_core_return_report.md, live_fairplay_selector26_handoff_report.md, live_fairplay_message_attributes_report.md, live_fairplay_message_initialization_report.md, live_fairplay_message_parser_report.md, live_fairplay_message_parse_completion_report.md, live_fairplay_message_modes_report.md

**Shared table, tunnels, UIDList**
live_fairplay_shared_table_report.md, live_fairplay_table_cleanup_report.md, live_fairplay_tunnel_report.md, live_fairplay_uidlist_report.md, live_fairplay_replacement_report.md

**Kernel RPC 502/602, 700/800**
live_fairplay_kernel_rpc_report.md, live_fairplay_constructor_mode_report.md, live_fairplay_rpc_abi_report.md, live_fairplay_reply_rights_report.md, live_fairplay_request_ool_report.md, live_fairplay_request_release_report.md, live_fairplay_reply_mapping_report.md, live_fairplay_rpc_caller_status_report.md, live_fairplay_rpc_constructor_return_report.md, live_fairplay_rpc_error_returns_report.md, live_fairplay_rpc_status_cleanup_report.md, live_fairplay_audit_token_report.md, live_fairplay_cf_receive_report.md, live_fairplay_mach_trace_coverage_report.md

**launchd, host slots, receive rights**
live_fairplay_checkin_report.md, live_fairplay_endpoint_activity_report.md, live_fairplay_endpoint_recovery_report.md, live_fairplay_publication_diagnostic_report.md, live_fairplay_receive_right_return_report.md, live_fairplay_port_reassignment_report.md, live_fairplay_cross_task_handoff_report.md, live_fairplay_port_set_report.md, live_fairplay_set_receive_report.md, live_fairplay_service_metadata_report.md, live_fairplay_daemon_log_sites_report.md

**fairplayd ↔ adid**
live_fairplay_adid_ipc_report.md, live_adid_xpc_sync_transport_report.md, live_adid_xpc_special_reply_kernel_report.md

**Arcade**
live_arcade_ast_report.md, live_arcade_registration_report.md, live_arcade_registration_reply_report.md, live_arcade_executable_offset_report.md, live_arcade_subscription_outcome_report.md

**AppleAVD / video**
live_appleavd_fairplay_report.md, live_appleavd_fairplay_metadata_report.md, live_appleavd_iosurface_report.md, live_appleavd_plugin_methods_report.md, live_appleavd_decoder_client_report.md, live_appleavd_callbacks_report.md, live_appleavd_cpe_context_report.md, live_appleavd_sample_decryptor_report.md, live_appleavd_vt_decoder_xpc_report.md, live_appleavd_vt_memory_report.md

**fairplaydeviceidentityd (FPDI)**
live_fpdi_iokit_open_report.md, live_fpdi_matching_continuation_report.md, live_fpdi_connection_frame_report.md, live_fpdi_primary_method_report.md, live_fpdi_primary_return_report.md, live_fpdi_method_transport_report.md, live_fpdi_method_reply_report.md, live_fpdi_method_continuation_report.md, live_fpdi_nested_records_report.md, live_fpdi_command_join_report.md, live_fpdi_metadata_consumer_report.md, live_fpdi_metadata_delivery_report.md, live_fpdi_metadata_dispatch_report.md, live_fpdi_metadata_result_report.md, live_fpdi_metadata_storage_report.md, live_fpdi_mismatch_next_report.md, live_fpdi_mismatch_once_report.md, live_fpdi_once_continuation_report.md, live_fpdi_once_environment_report.md, live_fpdi_allocation_report.md, live_fpdi_deviceidentity_callers_report.md, live_fpdi_deviceidentity_completion_report.md, live_deviceidentity_activation_report.md

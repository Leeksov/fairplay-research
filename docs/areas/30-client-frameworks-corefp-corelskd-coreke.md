# FairPlay Client Frameworks (CoreFP, CoreLSKD, CoreKE) and the fairplayd IPC Scaffolding: CoreFoundation Run Loop, launchd, FairPlayIOKit Selectors

This part of the research describes the "upper" user-space layer of the FairPlay stack on macOS: the private frameworks loaded into client processes (`CoreFP.framework`, `CoreLSKD.framework`, `CoreKE.framework`), and how their requests reach the daemons (`fairplayd`/`fpsd`, `lskdd`, `adid`, `fairplaydeviceidentityd`) and, further down, the `FairPlayIOKit` kext. A separate large block of reports dissects the CoreFoundation plumbing of `fairplayd` — the run loop, `CFMachPort`, source-0/source-1, the wake port — because this is exactly how the daemon receives Mach messages from the kernel (reverse RPC 502/700) and from the client frameworks. The third block (the `fairplay_*_26C5047e` reports) reconciles all of these interfaces against a specific installed macOS build, `26C5047e`: launchd check-in, host-special slots, entitlements via AMFI, the user-client lifecycle, kext selectors 20/31/40, the text pager and the `fairplaydeviceidentityd` subsystem.

Methodologically, all the reports share the same structure: the original image bytes are executed in "private" CPU emulators (Unicorn) with explicitly declared models of external APIs, the results are independently re-checked by a separate replay/auditor script, algebraic claims are proven with SMT queries, and some facts are confirmed with live system snapshots (launchctl, IORegistry, unified log, `csops`). Almost every report stresses that a **native** end-to-end transaction (client → daemon → kext with real ports) was not observed — what is established are local contracts and interface compatibility.

---

## 1. Components and binaries

| Component | Type / path | Role in the stack (per the reports) | Key interfaces |
| --- | --- | --- | --- |
| `CoreFP.framework` | private framework, `com.apple.CoreFP`, version 6.8.3 | FairPlay client library for AMS/StoreAgent and others; obfuscated exports; Mach client of `fpsd`/`fairplayd`; XPC/Mach client of `adid`; local "protected" processing (white-box-like transforms) | `bootstrap_look_up("com.apple.fpsd")` with fallback to `com.apple.fairplayd`; Mach requests 1200–1203; XPC `com.apple.adid` |
| `CoreLSKD.framework` | private framework, two arm64e slices (arm64e, arm64e.x1) | Client of the `lskdd` daemon; loaded by `MediaToolbox` via `dlopen`/`dlsym` | `bootstrap_look_up("com.apple.lskdd")`, Mach request 1200 → reply 1300 |
| `CoreKE.framework` | private framework, called from `fairplayd` | Set of operations the daemon invokes on RPC 502 (operation 10 and others); IOKit open of `AppleKeyStore` | two exports → a shared dispatcher; `IOServiceOpen` to `AppleKeyStore`/`AppleKeyStoreTest` |
| `CoreFoundation` (in `fairplayd`) | system framework from the dyld shared cache | The daemon's run loop: receiving Mach messages, routing by source, wake/stop, CFFileDescriptor | `___CFRunLoopRun`, `__CFRunLoopServiceMachPort`, `CFMachPort*`, `CFRunLoopSource*`, `CFRunLoopWakeUp` |
| `fairplayd` | daemon, job `com.apple.fairplayd` | `fpsd` server, receiver of kernel reverse-RPC 502/700, client of CoreKE and `adid` | Mach services `com.apple.fairplayd`, `.xpc`, `com.apple.fpsd`, `com.apple.fpsd.sim`, `com.apple.unfreed` (host slot 17), `com.apple.arcade.fpsd` (host slot 31) |
| `adid` | `CoreADI.framework/adid`, job `com.apple.adid`, user `_fpsd` | ADI provider; XPC server for CoreFP, `akd`, `fairplayd` | Mach/XPC `com.apple.adid`; checks the peer's `adi-client` entitlement |
| `lskdd` | daemon | Server for CoreLSKD; client of `fpassetmanagerd` | `com.apple.lskdd`, request 1200 / reply 1300 |
| `fairplaydeviceidentityd` (FPDI) | daemon | Device identity; internal queue/worker; client of FairPlayIOKit (selectors 26/40) | `IOConnectCallStructMethod` |
| `FairPlayIOKit.kext` | kext, `com_apple_driver_FairPlayIOKitUserClient` | FairPlay core: 17 synchronous selectors, reverse RPC to the daemon, text-pager hook | user-client selectors 20, 21, 26, 31, 40; host-special slot 17/34 |
| `AppleSEPKeyStore` | kext | Source of the `AppleKeyStore` user-clients used by CoreKE | `AppleKeyStoreUserClient` |
| `IOAESAccelerator` / `AppleS8000AESAccelerator` | kext family | Hardware AES used by selector 20 | `performAES` → `performAESQuantum` |
| IOAV/DPTX/DCP stack | display kexts | Source of the HDCP/AUP state for selector 31 | `IOAVService::createAUPPacket`, `getAUPState` |
| `launchd`, `libxpc` | system | Service check-in, transfer of receive rights, idle-exit | interface 5 routine 206; host-special slot publication |
| AMFI | kext | Entitlement checks for the user-client and Arcade registration | `copyClientEntitlement`, `matchBool` |

---

## 2. CoreFP — the FairPlay client library

### 2.1 Exports and overall structure

`CoreFP` exports obfuscated symbols (for example `lxpgvVMLd0S7uRl`, `WIn9UJ86JKdV4dM`). The exports report reconstructs:

- `lxpgvVMLd0S7uRl` — a **version query**: writes three u32 values `6,8,3` (matching bundle version 6.8.3); a NULL pointer → an error code in the `0xffff5xxx` range. As a side effect it mutates several protected global cells (i.e. it is not a "pure" query).
- `WIn9UJ86JKdV4dM` — constructor of a large address-encoded argument record (88 B of written fields: mode, length, pointer to a certificate, etc.); in the calling AMS code it receives mode 7 and the 891-byte StoreAgentStub certificate. The full payload semantics were not recovered.
- Initialization prologue: `___chkstk_darwin` (≈112 KiB of stack), `pthread_once`, an atomic `SWPAL` flag, `sysconf(_SC_PAGESIZE)`, `mmap` of anonymous 64 KiB arenas.

All calls inside CoreFP go through **authenticated (PAC IA) function pointers** in tables, and table indices are computed via "byte banks" of the form `x XOR B[A[x] XOR c]`, which turn out to be constant over the whole 0..255 domain — a standard obfuscation technique for indirect calls in this stack. Argument records are encoded with a key derived from the address of the record itself (`K(R) = (low32(R) XOR c1) * c2`), so the same operation has different byte representations in different stack frames. The reports prove these identities via SMT at full word width.

### 2.2 The CoreFP ↔ fpsd/fairplayd Mach protocol

Five request builders were found, all going through `_mach_msg` with `MACH_SEND_MSG|MACH_RCV_MSG` and a MIG reply port from `mig_get_reply_port`:

| Builder | Request ID | Send / recv, bytes | Expected reply | Body |
| --- | --- | --- | --- | --- |
| `0x8ae0` | 1200 | 64 / 220 | 1300 | 1 OOL descriptor (756 B certificate) + NDR + 3 words |
| `0x8d40` | 1201 | 164 / 44 | 1301 | NDR + 128 B inline |
| `0x8ed4` | 1202 | 84 / 80 | 1302 | OOL + 16 B inline + scalars |
| `0x90c8` | 1203 | 24 / 60 | 1303 | header only (metadata) |
| `0x1590824` | 1200 (second scheme) | 56 / 64 | 1300 | 28 B OOL — legacy Mach path to `adid` |

Key observations:

- **Service discovery** (routine `0x1cdb24`): `bootstrap_look_up("com.apple.fpsd")`; on status 1102 (`BOOTSTRAP_UNKNOWN_SERVICE`) it falls back to `com.apple.fairplayd`. The name is cached under a `pthread_rwlock`; a repeated call in the same process does not repeat the lookup.
- **Lookup flags drive branching**: the primary path yields flags `0x0a` and leads to request 1200; the fallback path yields flags 0 and **bypasses** 1200, going straight to the local constructor (entropy, clock, seed).
- **Metadata protocol mismatch**: CoreFP sends a simple 24-byte 1203 and expects 1303, while the examined `fairplayd` expects a complex 100-byte request under 1203 and replies `-304`; on the daemon side "metadata" is method 1204. CoreFP ignores this error and still publishes a lookup-success marker. The report interprets this as a difference between reference images, not as a proven incompatibility in the field.
- **Request 1200** carries an embedded `FPPineBoard.*` certificate (issuer "Apple FairPlay AAA Certification Authority", RSA-1024, sha1WithRSA, validity 2017–2022), stored in the image in lightly masked form; it is decoded into a temporary 760-byte buffer, then 756 bytes of DER are copied onto the stack and sent as an OOL descriptor (virtual-copy). The temporary copy is freed before sending.
- Replies 1300/1301 and beyond: request 1201 (164 B, reply 1301/36 B) and its computational preparation (importing big-endian bytes into big-integer "limbs", comparison, subtraction, shifts) are covered in a separate `fpsd1201_*` series — outside this group, but `corefp_client_paths_report` provides a table of contents for these continuations.

```mermaid
flowchart TD
  AMS["AMS / StoreAgent"] -->|"dlopen / dlsym"| EXP["CoreFP exports"]
  EXP --> ROOT["protected root 0x8e81c8 (op 0xc1f7)"]
  ROOT --> LK["lookup 0x1cdb24"]
  LK -->|"com.apple.fpsd (primary, flags 0x0a)"| PRI["primary path"]
  LK -->|"1102: com.apple.fairplayd (flags 0)"| LOC["local constructor: entropy, clock,<br/>seed (MT19937-like), predicates"]
  PRI --> R1203["1203 metadata (-304 at the daemon)"]
  PRI --> R1200["1200 + OOL cert"]
  PRI --> R1201["1201 (128 B inline)"]
  R1200 --> FPD["fairplayd"]
  R1201 --> FPD
  R1203 --> FPD
```

### 2.3 The ADID client (XPC + legacy Mach)

A separate constructor in CoreFP (`0x15cc6f4…`) takes a signed selector (only −8, −6…−2 are allowed; checked across all 64 bits) and:

1. allocates 24 B and 4096 B;
2. builds an XPC dictionary with the key `data` (28 bytes, big-endian fields: constants, the selector, a second 64-bit argument of unknown semantics);
3. creates the queue `com.apple.adid`, calls `xpc_connection_create_mach_service("com.apple.adid")`, installs an event handler (which only logs `xpc_copy_description` and frees the string) and performs a synchronous send;
4. on `XPC_ERROR_CONNECTION_INTERRUPTED` — up to five retries; on error — **fallback to legacy Mach**: request 1200 (56 B, the same 28-byte payload as OOL) to the cached name; on `MACH_SEND_INVALID_DEST` — a repeated `bootstrap_look_up("com.apple.adid")` and retry.

The responding side (`adid`) checks the peer's `adi-client` entitlement against a list of ~50 values; an unknown client gets `data = ff ff 4f f2`, and CoreFP returns exactly `0xffff4ff2`. The `fairplay_adid_otp_roundtrip` report shows the same for a 20-byte request from `fairplayd`: NULL `adi-client` → `ffff4ff2` before the request is even read; an `akd` peer model → passes through to the command dispatcher. Live snapshot: in the running `fairplayd`, `adi-client` was absent from the XML/DER entitlements (in the installed slice of another build it was present), while `akd` — 141 accepted XPC peers in the logs — is a normal `adid` client.

```mermaid
sequenceDiagram
  participant C as CoreFP ADID constructor
  participant X as XPC com.apple.adid
  participant B as bootstrap
  participant A as adid
  C->>C: validate selector (-8, -6..-2), allocate 24 B + 4096 B
  C->>C: build XPC dictionary key data (28 B big-endian)
  C->>X: xpc_connection_create_mach_service, synchronous send
  X->>A: data payload
  A->>A: check peer adi-client entitlement (~50 values)
  alt unknown client
    A-->>C: data = ff ff 4f f2 (CoreFP returns 0xffff4ff2)
  else accepted peer
    A-->>C: command dispatcher reply
  end
  opt XPC_ERROR_CONNECTION_INTERRUPTED
    C->>X: retry (up to five times)
  end
  opt XPC error
    C->>A: legacy Mach request 1200 (56 B, 28 B OOL) to cached name
    opt MACH_SEND_INVALID_DEST
      C->>B: bootstrap_look_up com.apple.adid
      B-->>C: send right
      C->>A: retry request 1200
    end
  end
```

### 2.4 Lifecycle and state inside CoreFP

A large array of reports (`corefp_*`) traces one "protected root" `0x8e81c8` and its surroundings. The essence, without the obfuscation details:

| Subtopic | What was established |
| --- | --- |
| Entry points (`ingress_callers`, `root_ingress`, `root_adapter`, `caller_cold`, `vm_lifecycle`) | Chain `0x2e4280` (caller) → 32 B metadata + `vm_allocate` 4096 B → ingress `0x5f4584` → adapter `0x8fcfa0` → root `0x8e81c8`. The adapter passes the root its own stack word and returns an "SP offset" to the caller — the result is used as a stack adjustment. Cleanup overwrites the buffer with an address-dependent pattern (not zeros), then calls `vm_deallocate` and `free`. |
| Lookup/lock (`lookup`, `lookup_initialization`, `lookup_release`, `cold_metadata`) | A `pthread_once` initializer builds two 200-byte rwlocks; if the heap allocation fails, a static fallback lock is used. The lock is released by the caller through a cleanup wrapper; the same pointer on all paths. |
| Cold path (`cold_seed`, `request1200_failure`) | On a "cold" start: certificate processing, three entropy calls, a clock sample, expansion of a 624-word seed state, two predicates, stopping before reading the optional input. It is noted that only 9 bytes of the 128-byte context are defined — the rest inherits stack garbage (a data-flow observation, not a proven leak). |
| Selector and slots (`optional_reset`, `reset_caller`, `pool_allocator`, `pool_caller`) | A global selector byte and an array of 88-byte slots under a shared "token". A writer that **resets** the selector was found (via an operation that reads `SystemVersion.plist`/`ProductVersion`), as well as a pool allocator (holder list, `malloc` backing, splitting), but **no writer that sets the selector to 1** and no valid initializer of the preparation object were found. |
| Network identifier (`network_identity`) | A `dispatch_once` getter enumerates `IONetworkController`, takes `IOMACAddress` from the parent and caches 6 bytes; this is an environmental input, not a FairPlay-specific IOKit service. |
| Transform (`pool_transform`, `workspace*`, `word_*`, `scan_entry`, `phase_parameters`, `preparation_scans`, `late_preparation`, `output_packing`, `input_lineage`) | Inside `0x1af6b8` there is an obfuscated table-driven block transform: two 256-word working tables (different encodings of one byte permutation and an affine expansion), 10 layers of 16-byte substitutions with intermediate mixing, final packing (a fixed permutation + a linear map + an XOR mask). It is preceded by "word passes" with hashing, recurrences and modulo-N partitioning selectors. The reports prove structural equivalences (SMT) and reconstruct the data flow; **the algorithm as a whole and its purpose were not identified**. Details (constants, masks) are intentionally omitted in this chapter. |

```mermaid
flowchart TD
  CALLER["caller 0x2e4280"] --> META["metadata (32 B) + vm_allocate (4096 B)"]
  META --> ING["ingress 0x5f4584"]
  ING --> ADP["adapter 0x8fcfa0"]
  ADP --> ROOT["ROOT 0x8e81c8"]
  ROOT --> LCK["lookup / lock (fpsd)"]
  ROOT --> CERT["cert: req 1200 / fallback"]
  ROOT --> ENT["entropy + clock + seed"]
  ROOT --> OPT["optional input"]
  OPT -.-> TR["transform 0x1af6b8"]
  META --> CLN["cleanup 0x653c70: overwrite, vm_deallocate, free"]
```

---

## 3. CoreLSKD — the lskdd client

`CoreLSKD` exports two symbols, both confirmed to be actually used: `MediaToolbox`, in its initializer, `dlopen`s the framework and `dlsym`s both names.

| Export | Behavior |
| --- | --- |
| `_BBdyFX9JObVXUh8aGhB0aD3` (first) | Under an image-level write lock, publishes a 128-byte "allocator readiness" pointer in `__common`, makes 38/64/200-byte requests, initializes an rwlock directly in the result of the 38-byte request, then, according to the selector (MediaToolbox passes W0=1 and a fixed W1), reads/updates a 192-byte record and returns 0. The allocator state **survives** the export's return. |
| `_Mym0f1araacCU5xeSFjr` (second) | Version query: three u32 values `21, 8, 3`; NULL → `0xffff5966`. Called by two MediaToolbox wrappers. |

The legacy Mach path to `lskdd`:

```mermaid
sequenceDiagram
  participant C as CoreLSKD (both slices)
  participant B as bootstrap
  participant L as lskdd
  C->>C: wrlock
  C->>B: bootstrap_look_up com.apple.lskdd
  B-->>C: send right
  C->>C: unlock, then rdlock
  Note over L: bootstrap_check_in + CFMachPort callback
  C->>L: req 1200 (56 B: complex hdr, 1 OOL, NDR, len), COPY_SEND + MAKE_SEND_ONCE
  L-->>C: reply 1300 (36 B simple) via mach_msg SEND+RCV on MIG reply port
  C->>C: unlock
  alt reply delivered
    C->>C: mach_msg_destroy
  else send error
    C->>C: mig_put_reply_port
  else receive error
    C->>C: mig_dealloc_reply_port
  end
```

Reconstructed: the transfer of the name from `bootstrap_look_up` into the request header (statically and by replay); writing an encoded status into the caller's 48-byte record (+20); a "cold" path in which the parent requests 53,948 and 4,488 bytes from the gate allocator, gets NULL (the gate is still empty) and returns an error marker; two-level cleanup of the container after the reply; unlocking through a wrapper → `pthread_rwlock_unlock`. An important coupling: **the gate allocator of the Mach request's parent is populated only by the first export**, i.e. the ordering "export 1 before request 1200" matters, but the native ordering has not been established. Also, `lskdd` is itself a client of `com.apple.fpassetmanagerd` (NSXPC, 6 methods) — covered in the PID-reuse report.

---

## 4. CoreKE — operations invoked by fairplayd

`fairplayd` resolves two CoreKE symbols (`_IWvA5fm4IwMS88oQXDANCS`, `_JY0DfiUyFiVcNw89R4t`) and caches the first on the kernel RPC 502 handling path. Both exports lead into **a single internal dispatcher** (`0x16615b8`) via a wrapper that reserves 16–256 bytes of stack depending on the input word (anti-analysis via SP).

| Path | What it does |
| --- | --- |
| Operation 10 (from RPC 502) | Bootstrap branching on global state: empty → a typed allocation of 515 B; existing + zero control byte → 275 B and several byte buffers. Common continuation: `arc4random` → MT19937 seed (624 words), filling 512 B, `mmap` of two anonymous 64 KiB arenas under an atomic lock, a custom arena allocator (arena chosen by the low bit of a counter), publication of a table of 16 PAC function pointers in a 128-byte object. On re-entry the init byte is 1 and the table is not rebuilt. |
| Results | CoreKE errors (`0xffff5933`, `0xffff58fe` …) are translated by the daemon into its own record codes (`0x2e3b…`). The scalar from the RPC 502 fixture yields a nonzero status even after successful initialization; scalar 0 → 0. |
| Second export | Version query: `9, 3, 0`; NULL → `0xffff5934`. |
| IOKit | A helper opens `AppleKeyStore` (fallback `AppleKeyStoreTest`) via `IORegistryEntryFromPath`/`IOServiceMatching` → `IOServiceOpen` type 0 → `IOConnectCallMethod` selector 0. The provider is `com.apple.driver.AppleSEPKeyStore`. A separate wrapper registers a notification port on the cached production connection (`IOConnectSetNotificationPort`, MIG 2867). |

Open: reachability of the IOKit helper from operation 10, calls through the published function table, and any CoreKE → FairPlayIOKit handoff.

```mermaid
stateDiagram-v2
  [*] --> CheckGlobal: operation 10 via RPC 502
  CheckGlobal --> AllocFresh: global state empty
  CheckGlobal --> AllocExisting: existing state, control byte 0
  CheckGlobal --> Initialized: init byte 1 (re-entry)
  AllocFresh --> Common: typed allocation 515 B
  AllocExisting --> Common: 275 B + byte buffers
  Common --> Seeded: arc4random, MT19937 seed (624 words), fill 512 B
  Seeded --> Arenas: mmap two 64 KiB arenas under atomic lock
  Arenas --> Published: table of 16 PAC function pointers in 128-byte object
  Published --> Initialized
  Initialized --> [*]: table not rebuilt
```

---

## 5. The CoreFoundation receive scaffolding in fairplayd

The daemon does not use libdispatch Mach channels for its main services: `bootstrap_check_in` → `CFMachPortCreateWithPort` → `CFMachPortCreateRunLoopSource` → `CFRunLoopAddSource` → `CFRunLoopRun`. The `cf_*` reports execute the original CF bodies from the dyld cache and trace the entire message path.

### 5.1 Run loop structure

```mermaid
flowchart TD
  SRC["kernel / clients"] --> PS
  subgraph PS["mode port set (mode+0x88)"]
    SVC["service ports (5 source1: fairplayd, fpsd, unfreed, ...)"]
    ROOTQ["dispatch root queue port"]
    TMR["kernel timer port"]
    WAKE["run-loop wake port (queue limit 1, guarded)"]
  end
  PS -->|"mach_msg RCV (AV trailer, 3072 B, grow)"| RUN["___CFRunLoopRun: select by local name"]
  RUN -->|"wake"| NOP["nothing"]
  RUN -->|"timer / root"| TH["timer handling"]
  RUN -->|"service"| DS1["__CFRunLoopDoSource1"]
  DS1 --> PERF["CFMachPort perform"]
  PERF --> CB["daemon callback (MIG demux)"]
  CB -->|"RPC 502"| APP["app / libbsm / pthread"]
  CB -->|"RPC 700"| NULLR["handled, null reply"]
```

| Aspect | Result |
| --- | --- |
| Mode construction (`cf_mode_construction`) | `___CFRunLoopCopyMode` creates a port set and adds the dispatch-root, kernel-timer and wake ports to it; service ports are added when a source is registered. |
| Wake port (`cf_runloop_wake_port`, `cf_wake_send_wrapper`) | Created with options `{flags, queue_limit=1}` and the run loop pointer as the guard context. `CFRunLoopWakeUp` sends a 24-byte message with ID 0 if the indexed suppression byte is 0. The lower libkernel `mach_msg` wrapper retries on interruption; with a non-empty voucher TLS it adds 40 B of auxiliary data (vector transport). |
| source1 registration (`cf_source_scheduling`) | The mode dictionary is updated first, then `mach_port_insert_member`; an insertion error **does not roll back** the CF bookkeeping. |
| CFMachPort cache (`cf_receive`) | `CFMachPortCreateWithPort` returns the existing object for the same name **without replacing the callback/context** — so the fact that a callback was passed at registration does not yet prove which callback is in effect. |
| Receive (`cf_receive`, `cf_receive_voucher`) | Options `0x07000806` (AV trailer), initial capacity 3072 B, growth on `MACH_RCV_TOO_LARGE`. All 11 of the daemon's MIG requests (24–164 B) + trailer fit into 3072 B. The receive options change the header's voucher bits (`0x80001112` → `0x80111112`); libkernel voucher hooks leave the packet unchanged. |
| Control ports (`cf_control_port_dispatch`) | Wake messages bypass source lookup; an empty root queue without the timer flag → another receive; a timer/root message with flag `mode+0xa8` set → timer processing. |
| Handoff (`cf_runloop_handoff`, `cf_daemon_request`) | The full `___CFRunLoopRun` allocates the buffer itself and passes (buffer, inline size without trailer) to `DoSource1` → CFMachPort perform → the daemon callback. RPC 700 returns handled=true and a NULL reply (this is **not** proof that the daemon recognized 700); RPC 502 reaches the MIG stub, app records and libbsm (audit token) up to `pthread_self`. |
| Source-0 and CFFileDescriptor (`cf_descriptor_source_factory`, `cf_source0_scheduler`, `cf_source_wake_callers`) | The daemon imports 5 CFFileDescriptor APIs. The descriptor is duplicated, dispatch handlers are copied, a version-0 source is created; a dispatch event **signals the source and wakes the run loop through the shared wake port**, not through a separate Mach port. Perform re-checks readiness; stale/EIO suppress the callback, but the scheduler still reports handled. `CFRunLoopSourceSignal` only sets a timestamp; the wakeup is done by a separate helper `__CFRunLoopSourceWakeUpRunLoops` (not exported). |
| Public entry / Stop (`cf_public_runloop`) | The public wrappers take locks, publish the current mode and depth, and restore them. `CFRunLoopStop` writes a flag and calls WakeUp; `RunInMode(returnAfterSourceHandled=true)` returns handled (4) even after Stop, the false variants return stopped (2). |
| Port retirement (`cf_mach_port_retirement`) | New ports have receive/send ownership bits; wrapped ones do not. `Invalidate` detaches the state and cancels the monitor; the destructor and the cancel callback coordinate before the rights are released. |

Confirmation on the current build (`fairplay_cf_receive_build`): in `26C5047e`, CF selects the source by the receive name of the port-set member in the reply header; a private two-port control confirmed the routing and the callback reuse.

---

## 6. launchd, host-special slots and service rights

### 6.1 Services and check-in

Live audit (`fairplay_live_service_rights`): all seven Mach services of the `com.apple.fairplayd` and `com.apple.adid` jobs are active and reachable via `bootstrap_look_up` (send right, 1 user-ref).

| Job | Services | Host-special slot |
| --- | --- | --- |
| `com.apple.fairplayd` | `com.apple.fairplayd`, `com.apple.fairplayd.xpc`, `com.apple.fpsd`, `com.apple.fpsd.sim` | — |
| `com.apple.fairplayd` | `com.apple.unfreed` | 17 |
| `com.apple.fairplayd` | `com.apple.arcade.fpsd` | 31 |
| `com.apple.adid` | `com.apple.adid` | — |

The five non-XPC names of `fairplayd` are received through a single `bootstrap_check_in` + CFMachPort wrapper; `.xpc` is a separate XPC listener. Check-in (`fairplay_checkin_build`) goes through libxpc interface 5 / routine 206; launchd wraps the receive right in a `port` key, libxpc transfers it with a `MOVE_RECEIVE` descriptor; statuses are translated into `BOOTSTRAP_*` (1100–1105). A regular `host_get_special_port` with an unprivileged host right for slots 17/31 returns `KERN_INVALID_ARGUMENT` — the slots are accessible only to the kernel/privileged callers.

```mermaid
sequenceDiagram
  participant F as fairplayd
  participant X as libxpc
  participant L as launchd
  participant CF as CoreFoundation
  F->>X: bootstrap_check_in (5 non-XPC names)
  X->>L: interface 5 / routine 206
  L-->>X: receive right wrapped in port key
  X-->>F: MOVE_RECEIVE descriptor, status as BOOTSTRAP_* (1100-1105)
  F->>CF: CFMachPortCreateWithPort, CreateRunLoopSource
  F->>CF: CFRunLoopAddSource, CFRunLoopRun
  Note over F,L: .xpc name served by a separate XPC listener
  Note over L: unfreed in host slot 17, arcade.fpsd in host slot 31
```

Slot 34 (the alternative target of reverse-RPC 700) was not found in either of the two launchd sweeps or in any of 925 plists; the description helper names it `managedappdistributiond` (`fairplay_host_slot_display`). The receiver of RPC 700 remains unknown.

Object identity (`fairplay_namespace_identity_build`): two cooperating processes obtain the same diagnostic object identifier for the same FairPlay send rights despite different task-local names — the kernel publishes a 32-bit projection of the pointer to the IPC object.

### 6.2 Reverse RPC from the kernel to the daemon

```mermaid
sequenceDiagram
  participant K as FairPlayIOKit (kext)
  participant H as host special ports
  participant S17 as slot 17 com.apple.unfreed
  participant F as fairplayd
  participant S34 as slot 34 (receiver unknown)
  K->>H: host_priv_self, host_get_special_port(17 or 34)
  Note over K: shared kernel transport - reply port from kernel reply space, header conversion, ipc_port_release_send
  alt mode 1
    K->>S17: RPC 502 (88 B, recv 400 B)
    S17->>F: deliver
    F->>F: handler checks 80 B, name from hdr+12
    F-->>K: RPC 602 (ID+100) via libSystem mach_msg
  else alternative
    K->>S34: RPC 700 (88 B)
    S34-->>K: 800 expected
  end
```

`fairplay_rpc_build` reconciles this with the installed build: the dispatcher windows match the code offset, the 502 handler and the 602 builder in `fairplayd` are byte-for-byte identical to the archived image; the whole slice differs only in two bytes of load commands and the signature, and the signature differs by the added `adi-client` entitlement. `fairplay_kernel_rpc_transport_relocation`: the shared transport moved by `0xbe7c` B, 240 of 274 words are identical, the changes are only in immediate fields. `fairplay_kernel_reply_space_*`: the kernel reply space is created in startup phase 14 (the second allocated ipc space) and is used as the receiver space for kernel-thread reply ports; looking up the receiver task for a port in this space returns PID −1.

`fairplay_provider_ingress` / `fairplay_constructor_*` / `fairplay_rpc700_constructor_scratch`: in the kernel there are three direct branches to the app-context constructor `_fcHfFIGhsx` (all write mode 1); the only matching caller is `AppleFairplayTextCrypterSession::fairplayOpen` in the text pager. This gives the upstream route to the slot-17 RPC 502 branch. The continuation after RPC 700 preserves the constructor's scratch pointers and, if the allocation is nonzero, compares 16 bytes with a reference value before inserting the owner into the registry.

---

## 7. FairPlayIOKit: user-clients, entitlements, selectors

### 7.1 Who opens the kext

`fairplay_iokit_creator_slice`: in the live IORegistry, the FairPlayIOKit provider has four user-clients whose creators are `adid`, `fairplaydeviceidentityd`, `fairplayd` and `lskdd`; for each, the process-reported CDHash and slice offset unambiguously select the installed arm64e slice. The archived RAX trace of `fairplayd` goes through the IOKit chain MIG 205 → 2877 → 2881 → 2802 → 2862 (open), but open returns a NULL connection (`0xe00002c2`) — there is not a single regular method call in the trace.

### 7.2 Entitlements (AMFI)

| Path | Check |
| --- | --- |
| Opening the FairPlayIOKit user-client | The initializer obtains the entitlements of the **owning task** via `IOUserClient::copyClientEntitlement` (AMFI table +`0x1e8`) and compares them with `kOSBooleanTrue`: `com.apple.private.FairPlayIOKitUserClient.access`, `...ProvInfoIOKitUserClient.access`, `...FairPlayIOKitUserClient.Virtual.access` |
| Arcade registration (Mach 51471) | The kernel checks the Boolean `com.apple.arcade.fpsd` of the **current sender** (AMFI table +`0x1c8`, `matchBool`) |

Live signatures: `fairplayd` — Arcade + regular access; `adid` and `lskdd` — regular access only. ProvInfo/Virtual — none of the sampled processes.

### 7.3 Synchronous selectors (overview within this group)

| Selector | Purpose (per the reports) |
| --- | --- |
| 20 | Processing "samples" through hardware AES: typed allocation of a 104 B `FPAESParameters`, lock, lookup of a context in the registry by a 32-bit token (hit/miss), `_initKernelAESHW` (discovery of `IOAESAccelerator`, caching of the service and buffer descriptor, a readiness bit), task-backed source/destination descriptors, `_performHWAESOnGlobalBuffer` (in place on a kernel staging buffer), copying the result to the destination descriptor; status in an embedded field of Mach reply 2965. A state byte shared with selector 21. A userland caller was **not found**: of 32 candidates with an immediate in W1, none equals 20. |
| 21 | Classifier/insertion into the context registry (shared list head with page lookup and close) |
| 26 | Used by `adid` and FPDI (not detailed here) |
| 31 | `KLzN` looks up the `AppleSTDP2700` class and calls `IOAVService::createAUPPacket(OSData*)` — building a 16-byte HDCP-state record. Bit sources: the protection/repeater/authenticated-content getters, `getAUPState` (link-status bit from `AppleDPTXController`), DPTX nub `startLink`. `AppleSTDP2700` was not found in the live registry; DCP proxies (`AppleDCPDPTXProxy` via AFK) exist with a different ABI. Event `0xe0115006` (`protectionChangedOccurred`) is broadcast via `IOGeneralInterest` → Mach msg 53 and may be re-subscribed by service/interface. A subscription by `fairplayd` was not observed. |
| 40 | `ucSendFPDIMessage` for FPDI (see §8) |

AES family (`fairplay_aes_family_hardware_binding`, `fairplay_aes_service_lifecycle`): the only active `IOAESAccelerator` is `AppleS8000AESAccelerator`; the family's `performAES` enqueues a command in the command gate and calls the driver's `performAESQuantum`; completion is returned via the hardware job backlink.

### 7.4 Text pager and VM

```mermaid
flowchart TD
  IL["image loader (origin 1)"] --> HOOK["text_crypter_create_hook"]
  MR["mremap_encrypted (syscall 489, origin 2)"] --> HOOK
  HOOK --> FO["fairplayOpen"]
  FO --> CTOR["_fcHfFIGhsx (mode 1)"]
  CTOR -->|"status 0"| TOK["app-context token stored in pager"]
  CTOR -->|"errors"| ERR["0xe00002bd / 0xe00002c1:<br/>LOAD_DECRYPTFAIL / EPERM"]
  TOK --> PAGER["Apple-protected pager:<br/>16 KiB page = 4 x 4 KiB"]
  PAGER -->|"inside protected range"| WRAP["page wrapper _EQlZPp<br/>(32 B record, op 0x94f8574b)"]
  WRAP --> OWN["owner lookup in registry"]
```

The owner registry head (`fairplay_registry_writers`, `fairplay_page_provider`) is zero in the file — it is populated at runtime; close unlinks a node, selector 21 can insert. A page callback error → UPL abort and retry with a 10 ms timeout (details in the related `fairplay_vm_*` group).

### 7.5 Process and user-client lifecycle

`fairplay_iokit_idle_exit_topology`, `fairplay_launchd_idle_exit_domains`, `fairplay_native_idle_exit_ipc`: `fairplaydeviceidentityd` and `lskdd` exit on memory idle-exit; launchd continues to advertise their Mach endpoints (on demand), while the user-clients disappear from under the FairPlayIOKit provider. The logs show XPC peer invalidations (the `MACH_NOTIFY_NO_SENDERS` handler) and asynchronous unlinking of the bootstrap child domain. Two "late" events with the same PID turned out to be PID reuse by a `git` process (corrected in the PID-reuse report). Client death in the kext: `clientDied` writes a flag to byte +244 and calls the inherited handler → `clientClose`; reachable both from task-owner teardown and from the connection's no-senders notification.

```mermaid
stateDiagram-v2
  [*] --> Advertised: launchd advertises Mach endpoint (on demand)
  Advertised --> Running: on-demand launch
  Running --> UserClientOpen: user-client under FairPlayIOKit provider
  UserClientOpen --> ClientDied: task-owner teardown or connection no-senders
  ClientDied --> Closed: clientDied sets flag at +244, inherited handler, clientClose
  Running --> IdleExit: memory idle-exit (FPDI, lskdd)
  UserClientOpen --> IdleExit: memory idle-exit
  IdleExit --> Advertised: endpoints still advertised, XPC peers invalidated, child domain unlinked
  Closed --> Running
```

---

## 8. fairplaydeviceidentityd (FPDI) — the internal queue

The `fairplay_fpdi_*` series dissects the FPDI userland subsystem that potentially feeds selector 40. Architecture:

```mermaid
flowchart TD
  CIN["compact input (tagged bytes,<br/>record +552 ptr / +560 len)"] --> PARSE["parser 0x1001fc538:<br/>up to 16 records of 12 B"]
  PARSE --> SPAN["40 B stride span"]
  SPAN --> CHILD["child producer"]
  CHILD --> CST["child status (2 halfword sentinels, 3 routes)"]
  CHILD --> TG["time gate: time(NULL) - aux+24 > control word"]
  CHILD --> AUX["auxiliary lookup (48 B records)"]
  CHILD --> RING
  subgraph Q["queue object"]
    RING["ring 1024 x 40 B<br/>(object+176, head +184, count +188,<br/>(head+count) and 0x3ff)"]
    SYNC["mutex + condvar (+64), gate byte"]
  end
  RING --> WK["worker pthread: dequeue"]
  WK --> ADP["adapter (dispatch on object+128)"]
  ADP --> RL["re-lookup 48 B aux: replace payload + time() or clear flags"]
  ADP --> NS["nested scan: parents 32 B (+192/+200), children 12 B"]
  ADP --> BC["broadcast, unlock, free buffer"]
  CNT["counter helper"] -->|"last decrement"| TDOWN["teardown (arena free)"]
```

Reconstructed: the initializer (`pthread_mutex_init` + `pthread_cond_init`, a 40,960 B ring), the producer/consumer, the lifetime of payload buffers, and the unlocks on paths that share a PAC discriminator with `IOConnectCallStructMethod`. Not established: the source of the input bytes (which Mach/IOKit transaction supplies them) and an actual call to selector 40.

---

## 9. Summary interaction diagram

```mermaid
flowchart LR
  AMS["AMS / StoreAgent"] -->|"dlsym"| CFP["CoreFP"]
  MT["MediaToolbox"] -->|"dlsym"| LSKD["CoreLSKD"]
  CFP -->|"Mach 1200-1203"| FPD["fairplayd<br/>com.apple.fpsd"]
  CFP -->|"XPC data / Mach 1200 fallback"| ADID["adid"]
  LSKD -->|"Mach 1200 / 1300"| LSKDD["lskdd"]
  LSKDD -->|"NSXPC"| FPAM["fpassetmanagerd"]
  FPD -->|"XPC"| ADID
  FPD -->|"dlsym, op 10"| CKE["CoreKE"]
  CKE -->|"IOServiceOpen"| AKS["AppleKeyStore / SEP"]
  KEXT["FairPlayIOKit"] -->|"RPC 502 slot 17"| FPD
  FPD -->|"RPC 602"| KEXT
  KEXT -->|"RPC 700 slot 34"| UNK[("unknown receiver")]
  FPDI["fairplaydeviceidentityd"]
  FPD -->|"IOKit user-client, AMFI"| KEXT
  ADID -->|"IOKit user-client, AMFI"| KEXT
  LSKDD -->|"IOKit user-client, AMFI"| KEXT
  FPDI -->|"IOKit user-client, AMFI"| KEXT
  KEXT -->|"sel 20"| AES["IOAESAccelerator"]
  KEXT -->|"sel 31"| IOAV["IOAV / DPTX / DCP"]
  PAGER["text pager / mremap_encrypted"] --> KEXT
  LD["launchd"] -->|"check-in, host slots 17/31"| FPD
```

---

## 10. Methodology (brief)

- **Static analysis**: IDA (sometimes with live-IDB readback), full parsing of chained fixups (format 12, ~79.5k entries for CoreFP), an inventory of direct B/BL to import stubs, folding of byte banks over the whole 0..255 domain.
- **Emulation of original bytes**: Unicorn/Capstone "private CPU cases" with explicit API models (pthread, mach_msg, IOKit, XPC, vm_allocate), a budget of ~30,000 instructions per case; an independent replay/auditor that does not import the probe; memory logs and "preservation seals"; quality gates QG1–QG7.
- **Formal proofs**: SMT (UNSAT queries) for identities of obfuscated arithmetic, record codecs, loop properties and transforms.
- **Composition with the kernel**: the results of executing the original kernel Mach code (extended trailer, voucher bits) are fed as input to the CF receive path; the archived RAX trace of `fairplayd` is used as a cross-check.
- **Live system**: launchctl/IORegistry/unified log/`csops`/`sysctl`, cross-process experiments with rights, checking entitlement exports in XML/DER, reconciling CDHash and slice offset.
- **Build reconciliation**: byte-for-byte comparison of slices (`26C5035r` vs `26C5047e`), accounting for code shifts.

---

## 11. Open questions and uncertainties

1. **A native end-to-end transaction** was not observed in any direction: neither CoreFP → `fpsd`, nor CoreLSKD → `lskdd`, nor kernel RPC 502 → `fairplayd` → 602, nor user-client selectors with real ports.
2. **The receiver of RPC 700 / slot 34** is unknown; slot 34 is not published by any job.
3. **The 1203/1204 metadata protocol** differs between CoreFP and the examined `fairplayd` — an incompatibility of reference images, or different versions in the field?
4. **CFMachPort cache**: which callback is actually in effect on the reused object; the native registration history.
5. **CoreFP**: who sets the selector byte to 1 and initializes a valid preparation object; the source of the transform's context cell; the full identity of the algorithm; the semantics of the second argument of the ADID packet and of the fields of 1200 requests.
6. **CoreLSKD**: the native ordering "export 1 (allocator publication) → request 1200"; which process actually takes these paths.
7. **CoreKE**: reachability of `AppleKeyStore` from operation 10; calls through the published table of 16 functions; the CoreKE → FairPlayIOKit link.
8. **Entitlements**: the actual value of `adi-client` in the running `fairplayd` and how `adid` evaluates it for this peer.
9. **Selector 20**: no userland caller found; the live value of the shared state byte.
10. **Selector 31**: which object the `AppleSTDP2700` lookup returns at runtime; whether `fairplayd` receives `0xe0115006` notifications.
11. **FPDI**: the source of the compact-input bytes and actual calls to selector 40.
12. The values of the many returned "versions" (`6,8,3`, `21,8,3`, `9,3,0`) and their consumers.

---

## Sources

**CoreFoundation run loop / CFMachPort in fairplayd**
cf_control_port_dispatch_report.md, cf_daemon_request_report.md, cf_descriptor_source_factory_report.md, cf_mach_port_retirement_report.md, cf_mode_construction_report.md, cf_public_runloop_report.md, cf_receive_report.md, cf_receive_voucher_report.md, cf_runloop_handoff_report.md, cf_runloop_wake_port_report.md, cf_source0_scheduler_report.md, cf_source_scheduling_report.md, cf_source_wake_callers_report.md, cf_wake_send_wrapper_report.md, fairplay_cf_receive_build_26C5047e_report.md

**CoreFP: exports, clients, protocols**
corefp_exports_report.md, corefp_client_paths_report.md, corefp_lookup_report.md, corefp_lookup_initialization_report.md, corefp_lookup_release_report.md, corefp_cold_metadata_report.md, corefp_request1200_failure_report.md, corefp_network_identity_report.md

**CoreFP: entry points, lifecycle, state**
corefp_ingress_callers_report.md, corefp_root_ingress_report.md, corefp_root_adapter_report.md, corefp_caller_cold_report.md, corefp_cold_seed_report.md, corefp_vm_lifecycle_report.md, corefp_optional_reset_report.md, corefp_reset_caller_report.md, corefp_pool_allocator_report.md, corefp_pool_caller_report.md

**CoreFP: internal transform**
corefp_pool_transform_report.md, corefp_workspace_report.md, corefp_workspace_consumers_report.md, corefp_output_packing_report.md, corefp_late_preparation_report.md, corefp_preparation_scans_report.md, corefp_phase_parameters_report.md, corefp_scan_entry_report.md, corefp_word_codec_report.md, corefp_word_recurrence_report.md, corefp_word_inputs_report.md, corefp_word_selectors_report.md, corefp_word_traversal_report.md, corefp_input_lineage_report.md

**CoreLSKD**
corelskd_mach_client_26C5047e_report.md, corelskd_mach_lookup_handoff_26C5047e_report.md, corelskd_mach_lookup_replay_26C5047e_report.md, corelskd_mach_reply_26C5047e_report.md, corelskd_mach_post_reply_26C5047e_report.md, corelskd_mach_parent_caller_26C5047e_report.md, corelskd_mach_parent_frame_26C5047e_report.md, corelskd_mach_parent_dispatch_26C5047e_report.md, corelskd_mach_adapter_record_26C5047e_report.md, corelskd_mach_writer_predecessor_26C5047e_report.md, corelskd_mach_writer_return_26C5047e_report.md, corelskd_mach_frame_sources_26C5047e_report.md, corelskd_mach_nonzero_cleanup_26C5047e_report.md, corelskd_mach_allocator_gate_26C5047e_report.md, corelskd_mach_allocator_publication_26C5047e_report.md, corelskd_mach_allocator_export_completion_26C5047e_report.md, corelskd_mediatoolbox_caller_26C5047e_report.md, corelskd_mediatoolbox_record_26C5047e_report.md, corelskd_second_export_26C5047e_report.md

**CoreKE**
coreke_export_dispatch_report.md, coreke_second_export_record_report.md, coreke_applekeystore_mach_transport_report.md, coreke_operation10_bootstrap_report.md, coreke_operation10_typed_allocation_join_report.md, coreke_operation10_result_and_buffers_report.md, coreke_operation10_prng_interface_report.md, coreke_operation10_buffer_vm_report.md, coreke_operation10_mapping_lifecycle_report.md, coreke_operation10_arena_dispatch_report.md, coreke_operation10_reentry_report.md, coreke_operation10_frame_result_report.md

**launchd, services, rights, process lifecycle**
fairplay_checkin_build_26C5047e_report.md, fairplay_live_service_rights_report.md, fairplay_live_slice_identity_report.md, fairplay_namespace_identity_build_26C5047e_report.md, fairplay_host_slot_display_26C5047e_report.md, fairplay_iokit_creator_slice_26C5047e_report.md, fairplay_iokit_idle_exit_topology_26C5047e_report.md, fairplay_launchd_idle_exit_domains_26C5047e_report.md, fairplay_native_idle_exit_ipc_26C5047e_report.md, fairplay_native_xpc_observation_report.md, fairplay_adid_otp_roundtrip_report.md, fairplay_amfi_entitlements_26C5047e_report.md

**Kernel reverse RPC and text pager**
fairplay_rpc_build_26C5047e_report.md, fairplay_kernel_rpc_transport_relocation_report.md, fairplay_kernel_reply_space_bootstrap_26C5047e_report.md, fairplay_kernel_reply_space_task_identity_26C5047e_report.md, fairplay_provider_ingress_26C5047e_report.md, fairplay_constructor_token_output_26C5047e_report.md, fairplay_constructor_allocation_consumer_26C5047e_report.md, fairplay_rpc700_constructor_scratch_26C5047e_report.md, fairplay_kernel_hook_consumers_26C5047e_report.md, fairplay_pager_lifecycle_26C5047e_report.md, fairplay_page_provider_26C5047e_report.md, fairplay_registry_writers_26C5047e_report.md, fairplay_diagnostics_build_26C5047e_report.md

**Selectors 20 (AES) and 31 (IOAV/HDCP)**
fairplay_selector20_aes_parameters_26C5047e_report.md, fairplay_selector20_context_lookup_26C5047e_report.md, fairplay_selector20_context_hit_26C5047e_report.md, fairplay_selector20_context_miss_26C5047e_report.md, fairplay_selector20_accelerator_handoff_26C5047e_report.md, fairplay_selector20_client_provenance_26C5047e_report.md, fairplay_aes_service_lifecycle_26C5047e_report.md, fairplay_aes_family_hardware_binding_26C5047e_report.md, fairplay_hoover_ioav_26C5047e_report.md, fairplay_ioav_controller_status_26C5047e_report.md, fairplay_ioav_protection_sources_26C5047e_report.md, fairplay_ioav_protection_notification_26C5047e_report.md, fairplay_ioav_protection_forwarding_26C5047e_report.md, fairplay_dptx_nub_26C5047e_report.md, fairplay_dcp_afk_provider_26C5047e_report.md

**fairplaydeviceidentityd (FPDI)**
fairplay_fpdi_compact_input_26C5047e_report.md, fairplay_fpdi_compact_input_aliases_26C5047e_report.md, fairplay_fpdi_compact_input_buffer_lifecycle_26C5047e_report.md, fairplay_fpdi_compact_input_companion_26C5047e_report.md, fairplay_fpdi_compact_input_field_access_26C5047e_report.md, fairplay_fpdi_compact_input_frame_26C5047e_report.md, fairplay_fpdi_compact_input_provenance_26C5047e_report.md, fairplay_fpdi_compact_input_source_transfer_26C5047e_report.md, fairplay_fpdi_child_span_caller_26C5047e_report.md, fairplay_fpdi_child_status_26C5047e_report.md, fairplay_fpdi_child_time_gate_26C5047e_report.md, fairplay_fpdi_child_auxiliary_join_26C5047e_report.md, fairplay_fpdi_child_object_provider_26C5047e_report.md, fairplay_fpdi_parent_child_producer_26C5047e_report.md, fairplay_fpdi_nested_record_scan_26C5047e_report.md, fairplay_fpdi_queue_producer_26C5047e_report.md, fairplay_fpdi_queue_payload_26C5047e_report.md, fairplay_fpdi_worker_queue_26C5047e_report.md, fairplay_fpdi_worker_dequeue_dispatch_26C5047e_report.md, fairplay_fpdi_worker_auxiliary_lookup_release_26C5047e_report.md, fairplay_fpdi_worker_matched_record_26C5047e_report.md, fairplay_fpdi_sync_initializer_26C5047e_report.md, fairplay_fpdi_sync_counter_teardown_26C5047e_report.md, fairplay_fpdi_unlock_dispatch_26C5047e_report.md

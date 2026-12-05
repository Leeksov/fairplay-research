# fairplayd (part 2): IPC Surface, Startup Lifecycle, IOKit Clients, On-Disk State and Internal Subsystems

`fairplayd` (thin arm64e image, SHA-256 `4ffe3ea1…6b3e`, UUID `204741e9-b89f-32b4-9321-51f3975c7cac`, LC_MAIN `0x100413bb4`) is the FairPlay user-space daemon. It accepts client requests (CoreFP, adid, Arcade) over classic Mach MIG services and over an XPC listener, checks the caller by audit token and entitlement, parses its own obfuscated record format (TLV), maintains persistent state in `/var/db/fpsd/SC Info/`, and talks to the `FairPlayIOKit` kext (or to `AvpFairPlayDriver` inside a virtual machine) via `IOConnectCallStructMethod` (selector 21, 22/23, 26). This chapter covers the 166 reports of the `daemon_2` group: receive-side routing, service registration, the XPC path, RPC502/CoreKE, the selector 21/26 client paths, the SIDB/SIDN file state, the "N19" record reader, the internal generator (MT19937-like) and the shutdown order.

Practically every result in the reports is a **conditional static contract**: original instructions of the original image, executed in a private A64 model or proven by SMT queries under explicitly declared assumptions. Native delivery, a native "daemon ↔ kext" pairing and successful processing of a FairPlay transaction remain **unestablished** almost everywhere — this is the recurring theme across all the reports.

---

## 1. Components and Entities

### 1.1. Images and External Participants

| Component | Role relative to fairplayd | Where the link is established |
| --- | --- | --- |
| `fairplayd` (thin arm64e) | Subject of the study; all addresses are preferred (unslid) VAs | all reports |
| CoreFoundation (installed cache) | `CFMachPortCreate[WithPort]`, run-loop source, `CFMachPortInvalidate`, CFMachPort caching | registration, service_cf_lifecycle, startup_named_service_release |
| libxpc | `xpc_connection_create_mach_service("com.apple.fairplayd.xpc", main_queue, LISTENER)`, reply/send | xpc_listener, xpc_reply_lifecycle |
| Security.framework | `SecTaskCreateWithAuditToken`, `SecTaskCopyValueForEntitlement` | record40_consumer, xpc_entitlement_continuity, secondary_result/string |
| libbsm | extracting the PID from the audit token (executed from the cache's original instructions) | request_application, rpc502 |
| libsystem_kernel | `mach_msg → mach_msg_overwrite → mach_msg2_internal → SVC (X16=-47)`; `vm_deallocate → mach_vm_deallocate` (trap -12, fallback MIG 4801) | receive_interface, vm_cleanup |
| IOKit.framework | `IOServiceMatching`/iterator/`IOServiceOpen` type 0, `IOConnectCallStructMethod` | selector26_*, selector21_*, postblock_dispatch, query_state |
| `FairPlayIOKit` kext (`com_apple_driver_FairPlayIOKit`) | primary provider; selector 21 (552 B), 22/23 (version/capabilities), 26 | selector26_class_gate, selector21_mode8_boundary |
| `AvpFairPlayDriver` | alternative class when `kern.hv_vmm_present == 1` | selector26_class_gate/class_retry |
| CoreKE.framework | loaded via `dlopen`+`dlsym`; two exported functions are called from the RPC502 wrapper | rpc502_dynamic_dispatch, rpc502_coreke_* |
| BootPolicy / SEP | environmental dependency of RPC502 (command 0x11) | rpc502 (BootPolicy section) |
| CoreFP (client) | sends MIG 1201/1203, XPC `data`; format matches the daemon's output | receive_interface, record_stream |
| adid | archived selector 26 packets (Avp form) used for comparison | selector26_command, selector26_request_bytes |

```mermaid
flowchart LR
    subgraph Clients
        CoreFP["CoreFP"]
        Adid["adid"]
        Arcade["Arcade clients"]
        Kern["kext / kernel constructor"]
    end
    subgraph Daemon["fairplayd"]
        MIG["MIG callback 0x100425f78"]
        XPC["XPC listener com.apple.fairplayd.xpc"]
        Core["protected-core adapter 0x10065ffd8"]
        State["SC Info state files"]
    end
    subgraph Libs["System libraries"]
        Sec["Security.framework / libbsm"]
        CF["CoreFoundation / libxpc"]
        CoreKE["CoreKE.framework (dlopen)"]
    end
    subgraph Drivers["IOKit providers"]
        FPK["FairPlayIOKit kext"]
        Avp["AvpFairPlayDriver (VM)"]
    end
    CoreFP -->|"MIG 1201/1203"| MIG
    CoreFP -->|"XPC data"| XPC
    Arcade -->|"41471 / 61471"| MIG
    Kern -->|"RPC502"| MIG
    MIG --> Core
    XPC --> Core
    Core --> Sec
    MIG --> CF
    XPC --> CF
    MIG -->|"RPC502 env"| CoreKE
    Core --> State
    Daemon -->|"selector 21, 22/23, 26"| FPK
    Daemon -->|"selector 26 in VM"| Avp
    Adid -.->|"archived selector 26 packets"| Avp
```

### 1.2. Named Services and Endpoints

| Service | Mechanism | CF object field (header `0x1010c4cd8` +off) | Comment |
| --- | --- | --- | --- |
| `com.apple.unfreed` | bootstrap check-in → CFMachPort | +24 | |
| `com.apple.fairplayd` | same | +32 | |
| `com.apple.fpsd` | same | +40 | main endpoint for MIG 1200–1204, 502 |
| `com.apple.arcade.fpsd` | same | +48 | Arcade handshake 41471/61471 |
| `com.apple.fpsd.sim` | same | +64 | |
| `com.apple.fairplayd.xpc` | XPC listener | — | sixth endpoint, its own `data`/`status` protocol |

The names are stored encoded (each with its own single-byte affine/XOR decoder) and were recovered from actual code references, independently of the launchd plist. The order matches the archived `zut` trace (five check-in messages).

### 1.3. Key Internal Functions (selection)

| Address | Role |
| --- | --- |
| `0x100425f78` | shared CFMachPort callback — routes all five MIG families |
| `0x100035184` | sends the reply via `_mach_msg` |
| `0x100005274` / `0x1000050c8` / `0x100422d48` | demux 500..502 / stub 502 / RPC502 application |
| `0x100001f50`, `0x100001f9c` | `CFMachPortCreate` / `CFMachPortCreateWithPort` wrappers |
| `0x10000778c`, `0x10044d2fc` | XPC peer and event callbacks |
| `0x100ba80a8` → `0x100b27b78` | XPC adapter → protected entry |
| `0x10065ffd8` | shared "protected-core" adapter (MIG and XPC converge here) |
| `0x100de7d7c` / `0x100de574c` | outer / inner RPC502 wrapper (CoreKE) |
| `0x10043A240` | rwlock creator (malloc(200) + `pthread_rwlock_init`) |
| `0x1004382b4` | IOKit class selection (FairPlayIOKit vs Avp) |
| `0x10045f984` | record coordinate selection / span checks |
| `0x100588cb0` | 8-byte reader (u64 codec) |
| `0x10046EF4C` | record40 consumer → entitlement query |

---

## 2. Lifecycle: From LC_MAIN to Exit

### 2.1. Overall Startup Flow

```mermaid
flowchart TD
    Main["LC_MAIN 0x100413bb4"] --> Init["init globals, rwlocks, arena"]
    Init --> Reg["service routine: 5 x bootstrap check-in"]
    subgraph PerService["per service"]
        R1["CFMachPortCreate (callback 0x100425f78, zero ctx)"]
        R2["CFMachPortCreateRunLoopSource -> main run loop / default mode"]
        R3["CFMachPortRef -> header + 24/32/40/48/64"]
        R1 --> R2 --> R3
    end
    Reg --> PerService
    PerService --> Status{"status of LAST registration<br/>(intermediate calls not checked)"}
    Status -->|success| Gen{"0x10004e594: generation counter == 0?"}
    Gen -->|"== 0"| Seed["CAS gate, arc4random x N, clock<br/>-> fill 624-word state"]
    Gen -->|"!= 0"| Refill["refill (twist) same array,<br/>read cache table"]
    Seed --> Sel21["selector 21 wrapper 0x10055975c<br/>IOKit state byte = 0x09"]
    Refill --> Sel21
    Sel21 --> Open["IOKit matching/open FairPlayIOKit"]
    Open --> XL["XPC listener com.apple.fairplayd.xpc<br/>(separate fragments)"]
    XL --> RL["CFRunLoop"]
    Status -->|failure| Rel["release previously registered CF object"]
    Rel --> Exit1["0x1000856ac"]
```

The reports `daemon_registration*`, `daemon_startup_registration_generation` and `daemon_startup_refill_cache_frontier` run a **single private guest** from LC_MAIN through all five modeled registrations up to entry into the selector 21 wrapper, preserving the startup state byte `0x09` and the generated generation. The link to the real IOKit open in the archived trace remains continuously unproven.

### 2.2. Registration: Important Properties

- **Incomplete error checking.** The routine attempts to register all five names without checking intermediate status; the status of the last helper is returned. An early failure followed by a final success is indistinguishable from complete success. On failure the CF object field is left unchanged.
- **CFMachPort caching.** In the installed CF version, `CFMachPortCreateWithPort` may return an *old* object with old callback/context — so the callback identity for a given port depends on cache history (assumption R6).
- **The callback does not distinguish services.** `0x100425f78` selects the family solely by `msgh_id` (+0x14) and ignores `CFMachPortRef`/`info`. Service discrimination happens deeper — the stubs take the receiver's local name from request+0x0c and compare it with the stored CF fields (for example, the Arcade branch checks against the `arcade.fpsd` field).
- **CF lifecycle.** `daemon_service_cf_lifecycle`: the first check-in creates a real CFMachPort and a version 1 source, and stores the object at header+0x18; the descriptor callback later calls `CFMachPortInvalidate`, and removal of source1 reaches `mach_port_extract_member` and the trap.

### 2.3. FairPlayIOKit Open Failure and Shutdown

The archived RAX trace shows: five receive-right deliveries, then a **failed type-0 `IOServiceOpen`**, two releases of discovery objects, and exit. The reports `daemon_startup_initializer_open`, `…_named_service_release`, `…_failed_open_return` and `…_epilogue` reconstruct the tail:

```mermaid
flowchart LR
    F["failed Open"] --> W["wrapper return"]
    W --> C["3 x CFRelease<br/>(named-service CFMachPort)"]
    C --> A["retire startup arena"]
    A --> L["2 x pthread_rwlock_destroy<br/>+ free(200 B backing)"]
    L --> O["free(960 B object)"]
    O --> M["main return W0 = 0"]
    M --> D["dyld -> exit(0)"]
```

A separate arm64e probe against the installed CF confirmed: a fresh CFMachPort holds three references (caller, registry, run-loop source); dropping the caller reference does **not** destroy the receive right or the port-set membership; only an explicit `CFMachPortInvalidate` removes the member. In other words, the `CFRelease` calls in the tail do not free the Mach rights — which explains the behavior seen in the trace.

```mermaid
stateDiagram-v2
    state "CFMachPort live<br/>refs = caller, registry, run-loop source" as Live
    state "receive right and port-set membership intact" as CallerReleased
    state "member removed from port set" as Invalidated
    [*] --> Live: check-in, CFMachPortCreate
    Live --> CallerReleased: CFRelease (caller ref)
    Live --> Invalidated: CFMachPortInvalidate
    CallerReleased --> Invalidated: CFMachPortInvalidate
    Invalidated --> [*]
```

### 2.4. rwlocks and the Startup State Byte

`daemon_rwlock_lifecycle`: the caller `0x1002DAB28` creates two locks via `0x10043A240` (malloc(200), zeroing the first 8 B, `pthread_rwlock_init`, publishing the pointer only when rc==0). Only the result of the *second* creation is checked; its decoded zero leads to `0x09` being written into byte `0x1010B6380` — the predicate of the chosen IOKit initialization path. The same byte is later overwritten with `0x0A` after the version/capability query (see §5.1).

---

## 3. Receiving Mach Messages: MIG Routing

### 3.1. Family Table

| ID range | Reply capacity | Demux | Handled IDs |
| --- | ---: | --- | --- |
| 1000..1002 | 200 B | `0x100005004` | 1000, 1001, 1002 (via a descriptor array) |
| 1200..1204 | 212 B | `0x100004b80` | 1200..1204 (FPSD sessions) |
| 500..502 | 384 B | `0x100005274` | 502 only (500/501 are null stubs) |
| 41471..41472 | 36 B | `0x1000053c8` | 41471 only (Arcade handshake, inline) |
| 61471..61472 | 40 B | `0x1000055ac` | 61471 only (Arcade subscription, inline) |
| other | — | — | return via `0x100073b34`, no reply |

Properties proven by SMT over the entire ID domain: the callback's ranges are wider than the tables (41472/61472, 500/501 → demux returns false with `-303`, but the reply is freed **without being sent**). Demux returns "recognized", not an application status; reply ID = request ID + 100 (RPC502 → 602). **RPC700 falls into none of the families** — the real receiver of the alternative RPC700 from the kext is unknown.

```mermaid
flowchart TD
    Msg["Mach message"] --> Recv["CFMachPort recv<br/>(3072 B buf, 68 B AV trailer)"]
    Recv --> CB["0x100425f78 callback<br/>(by msgh_id)"]
    CB -->|"known family"| Demux["demux"]
    CB -->|"other ID"| NoReply["return via 0x100073b34, no reply"]
    Demux --> Stub["stub"]
    Stub --> App["application"]
    App --> Buf["reply buffer malloc(capacity)"]
    Buf --> Send["0x100035184 _mach_msg<br/>(SEND | SEND_TIMEOUT)"]
    Send --> Free["destroy / free"]
    Demux -->|"false, -303"| FreeNoSend["reply freed without sending"]
```

### 3.2. RPC502

Full local chain: callback → continuation `0x10006d214` → `0x100264b4c` → demux `0x100005274` → stub `0x1000050c8` → application `0x100422d48`.

- The application scans the received file name as a NUL-terminated string (**not bounded** by the incoming OOL count), copies the 32-byte audit token into a private record (120 B prefix) and enters the protected dispatcher.
- The protected route extracts the **audit PID** (the original libbsm body, 35 instructions, executed rather than modeled) and continues **only when PID == 0**; a non-zero PID → early return `-42049`, which the stub serializes in error form.
- This is consistent with the kernel path: for a null-task kernel RPC the audit template consists of eight zero words. That is, RPC502 is effectively an interface designed to be called **from the kernel** (kext/kernel constructor), not from an ordinary process.
- `daemon_request_consumption`/`…_application`: the exact requests produced by the original kext/kernel constructor were injected into the callback in the private CPU model. With a 68-byte trailer they reach the application; with an 8-byte trailer — status `-309` and the request is destroyed; RPC700 — return without demux.

```mermaid
sequenceDiagram
    participant K as kext / kernel constructor
    participant CB as callback 0x100425f78
    participant D as demux 0x100005274
    participant S as stub 0x1000050c8
    participant A as application 0x100422d48
    participant B as libbsm audit PID
    K->>CB: RPC502 request (68 B trailer)
    CB->>D: via 0x10006d214 and 0x100264b4c
    D->>S: msgh_id 502
    S->>A: file name, audit token
    A->>A: NUL scan of name, copy 32 B token
    A->>B: extract audit PID
    B-->>A: PID
    alt PID == 0
        A->>A: continue to environment route (CoreKE)
    else PID != 0
        A-->>S: early return -42049
    end
    S-->>K: reply ID 602
```

### 3.3. FPSD 1200–1204 (summary from receive_interface)

| ID | What is established |
| --- | --- |
| 1200 | 14-argument ABI, 104 B protected payload; audit token → `SecTaskCreateWithAuditToken` (primary and fallback); FPDI entitlement dictionary; pool of 50 slots; parsing of CoreFP's 756 B DER certificate; creation of a per-slot CFMachPort (same callback) + kevent watch on the client's PID; 212 B reply with two descriptors |
| 1201 | 164 B simple request, 16 B protected payload, session selection by marker/name; the CoreFP client side was matched byte for byte |
| 1202 | `fpsd` control endpoint, OOL input, session selection by marker |
| 1203 | the stub requires complex 100 B; the CoreFP client sends simple 24 B → `-304` (a locally reproduced mismatch) |
| 1204 | metadata, 52 B reply |

Sessions are retired by the process-event callback `0x10044f23c` (the kevent ident is compared against the slot, then CF invalidate/release).

### 3.5. FPSD Sessions as a State Machine

```mermaid
stateDiagram-v2
    [*] --> FreeSlot
    FreeSlot: free slot (pool of 50)
    Allocated: allocated (marker published)
    Active: active session
    FreeSlot --> Allocated: 1200 admission (audit token, entitlement, FPDI)
    Allocated --> Active: per-slot CFMachPort + kevent(EVFILT_PROC, pid)
    Allocated --> FreeSlot: kevent = -1 / port NULL, 36 B error reply
    Active --> Active: 1201 select by marker/name, 1202 control endpoint OOL
    Active --> FreeSlot: process-event cb 0x10044f23c (ident == slot+140, client exited), reset stores + CF invalidate/release
```

1201 errors reset the slot marker to a "failure" value; with selected words, 1202 reaches the shared digest/block-transform code and status 8. Successful native completion of any of the requests has not been observed.

### 3.4. Arcade (41471 / 61471)

41471 checks the service name against the arcade CF field, creates an anonymous CF port (`0x1010c4d10`), makes a send right and synchronously registers with the kernel (51471). 61471 is a subscription: a copy of the process path, an 80-byte record, nested serialization and a **synchronous XPC request to CoreFP**. The output buffer of this serialization (`daemon_record_stream`) matches byte for byte the data passed by CoreFP in the XPC `data` key across all 12 archived Arcade profiles.

```mermaid
sequenceDiagram
    participant C as Arcade client
    participant D as fairplayd
    participant K as kernel
    participant F as CoreFP
    C->>D: 41471 handshake
    D->>D: check service name vs arcade CF field
    D->>D: anonymous CF port 0x1010c4d10, make-send
    D->>K: synchronous registration (51471)
    C->>D: 61471 subscription
    D->>D: copy process path, 80 B record, nested serialization
    D->>F: synchronous XPC request (data key)
    F-->>D: XPC reply
```

---

## 4. The XPC Path `com.apple.fairplayd.xpc`

### 4.1. Listener and Callbacks

```text
xpc_connection_create_mach_service("com.apple.fairplayd.xpc", main_queue, 1)
  → set_event_handler(block → 0x10000778c) → activate
peer callback 0x10000778c:
  set_target_queue; set_event_handler(block → 0x10044d2fc); resume
event callback 0x10044d2fc:
  type == error:  XPC_ERROR_CONNECTION_INVALID → cancel peer
                  other error → forward
  type == dictionary → forward
  otherwise → cancel peer
forward: 32 B record → 0x100ba80a8 → protected 0x100b27b78
         → selector 0x77a0 → xpc_connection_get_audit_token → 32 B
```

```mermaid
flowchart TD
    Ev["event callback 0x10044d2fc"] --> T{"event type"}
    T -->|"error: XPC_ERROR_CONNECTION_INVALID"| Cancel["cancel peer"]
    T -->|"other error"| Fwd["forward"]
    T -->|"dictionary"| Fwd
    T -->|"anything else"| Cancel
    Fwd --> Rec["32 B record -> 0x100ba80a8"]
    Rec --> Prot["protected 0x100b27b78"]
    Prot --> Tok["selector 0x77a0 -> xpc_connection_get_audit_token (32 B)"]
```

### 4.2. Parsing `data`

`daemon_xpc_payload` / `daemon_xpc_records` / `daemon_xpc_iteration`:

- The `data` key is taken; **allocation uses the 64-bit length, copying uses the low 32 bits** (the width asymmetry is noted as a fact, with no vulnerability claim).
- Record: `BE32 H | BE16 T | BE32 P | payload[P]`, 10-byte header; admitted when `10 + P <= low32(len)`.
- The discriminator T recognizes exactly three values: a 4-byte BE32 value, an 8-byte BE64 value and a variable byte span (the last one checks `H == 0`, not `P == 0`).
- Iteration: on equality the saved end offset is re-read and parsing repeats; then a linked-list lookup by encoded identifier (first match or NULL).

### 4.3. Bridge to the Protected Core and Authorization

`daemon_xpc_core_bridge`: the value V (a u32 from the decoded records) splits the flow into three branches (proven over all 2^32): (a) audit token copy + acquisition record; (b) local initialization and malloc(16); (c) **fallback** — a 72-byte record `{request copy, full 64-bit length, peer, 32 B audit token, two output addresses}` → adapter `0x10065ffd8`, operation `0xa70e6eb4` — **the same protected entry as the MIG paths**.

`daemon_xpc_entitlement_continuity`: the audit token reaches two `SecTaskCreateWithAuditToken` calls and PID extraction; depending on the modeled results — an event read, VM cleanup, or the first byte of the request.

Related entitlement checks on other paths:

| Report | Key / API | What is known |
| --- | --- | --- |
| record40_consumer | `com.apple.private.fpsd.client` via `SecTaskCopyValueForEntitlement` | the 40-byte consumer builds a CFString and SecTask from the audit token; the authorization outcome is not established; marker `0x5B` is produced even without the entitlement read, so by itself it does not mean "denied" |
| secondary_result / secondary_string | second Security query, key `FairPlay-CoreML-Client` | the value may be a CFNumber or CFString (strtol base 10, only checks end-pointer → NUL, no errno/range check); markers 0x31/0x32 and OR 0x8 in the frame state |

### 4.4. Reply and Cleanup

`daemon_xpc_reply_lifecycle` + `daemon_xpc_error_outputs` + `daemon_xpc_frame_objects`:

```text
after the A70 core:
  raw == internal success marker → outputs are not cleared
  otherwise → two borrowed 8 B outputs are zeroed, result is published
  xpc_dictionary_create_reply
  "data"   — only when the internal status is zero
  "status" — signed int64
  xpc_connection_send_message(saved peer)  @0x100bb4d08
  release reply → free output/input buffers
  → destroy the final record chain → epilogue
```

The event and peer are kept in different stack slots; the reply gate only checks that they are non-zero (with a non-zero stack displacement, *other* slots are read — noted as a frame-continuity risk, without native confirmation).

### 4.5. XPC Transaction Sequence (generalized)

```mermaid
sequenceDiagram
    participant C as Client (CoreFP etc.)
    participant L as XPC listener
    participant E as event cb 0x10044d2fc
    participant P as protected 0x100b27b78
    participant A as adapter 0x10065ffd8
    participant S as Security.framework
    C->>L: connect com.apple.fairplayd.xpc
    L->>E: peer cb sets handler, resume
    C->>E: dictionary with data bytes
    E->>P: 32 B record (msg, peer)
    P->>P: get_audit_token, copy data (len64/len32)
    P->>P: TLV parse, lookup, value V
    P->>A: 72 B record, op 0xa70e6eb4
    A->>S: SecTaskCreateWithAuditToken / entitlement
    A-->>P: raw result
    P->>C: reply with data (optional) and status int64
```

Observed stop points of the replays: reading the XPC event, the VM-cleanup call for task-self, the first byte of the borrowed request — depending on the modeled results of Security and the allocator.

---

## 5. IOKit Client: Selectors 21, 22/23 and 26

### 5.1. Version and Capability Query (selector 22/23)

`daemon_query_state` / `daemon_query_fallback`: selector 22 returns the version V, selector 23 the capabilities C, each with a status/size check. The result is packed into a 20-byte address-dependent record and stored at state base `0x1010B6380`. If C == 0, a version classifier is called: when `V >> 16 >= 0x2E1E`, bit 0x08 is added to the encoded capability field. After a normal return the state byte becomes `0x0A`. The functional meaning of the bit is unknown.

```mermaid
stateDiagram-v2
    [*] --> Unset
    Unset --> S09: second rwlock create decodes to zero, write 0x09
    S09: state byte 0x1010B6380 = 0x09
    S09 --> Query: selector 22 (version V), selector 23 (capabilities C)
    Query --> Classify: C == 0
    Classify: V >> 16 >= 0x2E1E adds bit 0x08
    Query --> S0A: C != 0, normal return
    Classify --> S0A: normal return
    S0A: state byte = 0x0A
```

### 5.2. Selector 21 (552 B struct)

```text
root 0x10049f358 (versioned root; phase 0x6cf4 → operation 0x871a)
  → constructor 0x100552dac (552 B buffer)
     → byte emitter 0x100add594→0x100acd9c4 (4 B → u32 field)
  → block transform / nested helper 0x1004234c4
  → IOConnectCallStructMethod(sel 21, in=out=F+0x6a8, 552 B) @0x100478a04
modes: 2, 5 (working) → mode 8 at the call boundary
```

- Mode 5 (`daemon_selector21_mode5_*`): when the capability word is accepted, the initializer updates the global 624-word generator array, extracts a tempered word at the saved index, fills a 16-byte span and publishes mode 8; the span lands in bytes 12–27 of the 552 B input (`daemon_selector21_mode8_boundary`).
- Of the 552-byte view, only 44 (mode 2) or 60 (mode 5) bytes are determined by a source; the rest are explicit "unknown origin" bytes.
- The kernel (per the kernel-side report) accepts modes 2/5 with a marker; successful processing has not been shown.

### 5.3. Selector 26: Class Selection, Aggregate Construction, Return

This is the most thoroughly traced client chain (~45 `daemon_selector26_*` reports).

**Provider selection.** In phase `0xe8d` the daemon takes the cached `sysctl kern.hv_vmm_present` and two context bytes: on a regular system — `com_apple_driver_FairPlayIOKit` (control word 0), in a VM — `AvpFairPlayDriver` (1). An Avp → primary fallback within one call is possible, with objects released and different continuations. Then comes the shared matching/iteration/type-0 open; the connection name is written via `context+4`.

```mermaid
flowchart TD
    Start["phase 0xe8d"] --> VMM{"cached kern.hv_vmm_present"}
    VMM -->|"0 (regular system)"| Prim["com_apple_driver_FairPlayIOKit<br/>(control word 0)"]
    VMM -->|"1 (VM)"| AvpC["AvpFairPlayDriver<br/>(control word 1)"]
    AvpC -->|"fallback within one call,<br/>objects released"| Prim
    Prim --> Match["shared matching / iteration / type-0 open"]
    AvpC --> Match
    Match --> Name["connection name written via context+4"]
```

**Request construction** (phase `0x8934`):

```text
constructor 0x1004110fc
  16 B object ─► 32 B node ─► 14 B buffer   (×5 nodes, linked list)
list serializer:
  sum of the nodes' 32-bit extents → malloc(sum + 10 + pad)
  node bytes: address-dependent XOR, order and offsets preserved
  + 10 B header (last field = number of zero padding bytes)
  (typically 70 B payload + 10 B trailer + 16 B zero = 96 B)
two call forms of IOConnectCallStructMethod(sel 26):
  0x1002069c4 — direct structure (in/out = full extent)
  0x100293074 — 16 B descriptor {extent, address}
the form is chosen by the low byte of the word at caller SP+0x4c
```

`daemon_selector26_legacy_admission`: the "legacy" selector 26 method requires 16 B in/16 B out — so of the PID-path fixtures (272/288 B) only the **descriptor** form gets through; the direct form yields `0xe00002c2` (count mismatch).

`daemon_selector26_command` / `…_request_bytes`: all four fixtures encode the same command; the installed kext dispatcher, with a non-zero provider, selects the "copying-reader" branch, and the next requested key is already present as a 19 B span in the aggregate. The archived 96 B `adid` packet carries a different command and selects a different branch; the nested tags match by type, while the payloads differ.

**Return and post-processing.**

```mermaid
flowchart TD
    Sites["both call sites -> different private records"] --> Gate{"shared gate 0x100873c28"}
    Gate -->|"non-zero API status / size mismatch"| Rej["0x10065f430<br/>(same block as after proc_pidpath <= 0)"]
    Rej --> Clean["cleanup dispatcher 0x100008f88"]
    Clean --> Store["status record store<br/>(W22 -> [x0,#8]) @0x1000acc50"]
    Gate -->|"zero status, sizes match"| Ok["0x1009d9118"]
    Ok --> Alloc["16 B alloc -> parse first 14 B of aggregate<br/>(BE32 in bytes 6-9)"]
    Alloc --> Rewrite["in-place rewrite of aggregate in 16 B blocks (0x100457e28)<br/>bytes index four 256 B windows in __TEXT,__const"]
    Rewrite --> Xor["XOR copy into separate allocation, free original"]
    Xor --> Follow["follow-on aggregate 224/208 B -> 0x10043fe84"]
```

`daemon_selector26_self_pidpath`: `0x10043fe84` calls `proc_pidpath(getpid(), buf, 4096)`; a positive length builds a **new** aggregate and goes to selector 26 again (both forms), while a non-positive one frees the intermediate objects. A similar path with `proc_pidpath(pid, R+32, 1024)` for the audit PID is described in `daemon_pidpath_consumer`.

`daemon_selector26_postprocess` / `…_helper_consumers` / `…_late_ownership`: on success (context bit 7 clear) — adapter `0x100902878`, a second constructor (8 B + 120 B), and a helper that reads **global byte buffers shared with the Arcade subscription**; on allocation failures — orderly release in reverse order and release of the service/iterator. `daemon_selector26_reply_fields`: the last 4 bytes of the outer reply are copied by the framework but never read by the daemon.

#### Summary of Selector 26 Outcomes

| Outcome | Where it leads | What is freed |
| --- | --- | --- |
| Matching/iterator/open failure | return via caller-record status | IOKit discovery objects |
| Allocation failure in the constructor (16/32/14 B) | shared service and iterator release path | nodes already created |
| Non-zero API status | gate `0x100873c28` → `0x10065f430` | request aggregate; status is stored separately |
| Reply size mismatch | same block, different marker | request aggregate |
| Success, NULL from malloc(16) | cleanup with an allocation-failure marker | aggregate |
| Success, full post-processing | rewrite, XOR copies, follow-on aggregate, self-pidpath | intermediate 14/32/42 B children, 128 B parent |
| `proc_pidpath` ≤ 0 | outer rejection entry | intermediate allocations |

Two IOKit errors at the gate take the same branch but remain distinguishable in the caller's stack slot; the cleanup dispatcher `0x100008f88` branches on pointers, not on the error code.

---

## 6. The RPC502 Environment and CoreKE

After the PID predicate, the RPC502 application goes into the "environment" route:

```text
0x100de7d7c outer wrapper (stack displacement cell 16..256 B)
  → 0x100de574c inner wrapper (2444 instructions, authenticated dispatch)
     → 0x100ddfd9c → pthread_rwlock_wrlock / unlock (lazy rwlocks)
     → 0x100de1430 env helper: read-only VMM query
     → dlopen(CoreKE) ; dlsym ×2 (two exports)
     → ready byte 0x1010c5728 = 1 after two non-NULL lookups
     → call the export; status → field of the input record (encoded)
```

```mermaid
flowchart TD
    Entry["inner wrapper 0x100de574c"] --> Ready{"ready byte 0x1010c5728 == 1?"}
    Ready -->|"yes"| Call["call CoreKE export"]
    Ready -->|"no"| WL["write lock (0x100ddfd9c)"]
    WL --> Late{"ready discovered late?"}
    Late -->|"yes"| Unlock1["release lock"] --> Call
    Late -->|"no"| Resolve["dlopen(CoreKE) + dlsym x2"]
    Resolve --> Set["both non-NULL -> set ready byte = 1"]
    Set --> Unlock2["unlock"] --> Call
    Call --> Status["status -> encoded field of input record"]
```

- Cache: when the ready byte is set, the call proceeds immediately; if readiness is discovered "late", the lock is released first. Cold path: write lock → resolve → set ready → unlock → call (`…_coreke_second_cold`).
- The second export writes a 12 B output through a pointer argument; the first receives an input pointer serialized as BE64 in the argument record. Two builders (`0x100ddfb28`, `0x100de3834`) and three indirect call sites (`…_coreke_parent_dispatch`) tie this to the frame; the operation-10 record passes the frame base as BE64 at offset 32.
- **Predecessor census** (`…_branch_selectors`, `…_predecessor`, `…_reaching_writers`, `…_loop_ingress`, `…_slot4d_selector`, `…_slot6c`): of the 23 authenticated branches capable of naming the continuation `0x100de7878`, after analyzing register writers and selectors, **none** can deliver the state used in the early private replay. Conclusion: the real production caller for this continuation has not yet been found, and the model replay entered it "artificially".
- Further on (per adjacent reports outside this group): the BootPolicy/SEP dependency, a sidecar file, `fstat`/mmap and a BE32 parser.

---

## 7. Persistent State: `/var/db/fpsd/SC Info/`

### 7.1. Path Family

`daemon_state_path_family` / `…_path_objects`: the caller builds **10 path objects**, each 74 B (rbSyncResp — 82 B) with an inline path + a separate 200 B rwlock:

| Context field J | File |
| --- | --- |
| +0x118 | `SC Info.sidb` |
| +0x120 | `SC Info.sidn` |
| +0x110 | `SC Info.sidd` |
| +0x108 | `SC Info.sidv` |
| +0x128 | `SC Info.sidr` |
| +0x130 | `SC Info.sidl` |
| +0x138 | `SC Info.rbSyncResp` (not part of the 9-field gate) |
| +0x140 | `SC Info.sidt` |
| +0x148 | `SC Info.sids` |
| +0x150 | `SC Info.sido` |

Nine fields are checked for non-NULL; a single NULL field leads to a request to destroy the rwlock for every checked field.

### 7.2. The SIDB → SIDN Pipeline

```mermaid
flowchart TD
    L1["lstat(SIDB)"] --> IsLink{"mode: symlink?"}
    IsLink -->|"not a link"| Open["rdlock, errno = 0<br/>open(path, O_RDONLY | O_SHLOCK | O_NOFOLLOW)"]
    Open -->|"fd >= 0"| Read["fstat -> malloc(st_size)<br/>-> read(fd, buf, st_size)"]
    Read -->|"read != size"| FreeB["free"]
    Read -->|"read == size"| Pub["publish buffer, wrlock<br/>mtime sec/nsec -> obj+8/+16<br/>unlock, close"]
    Pub --> W{"first word w = BE32(buf[0:4])<br/>(encoded): which range?"}
    W -->|"middle range"| StObj["malloc(64) (state object)"]
    W -->|"outer ranges"| L2["errno = 0 -> lstat(SIDB) again"]
    L2 -->|"link"| SIDN["SIDN"]
    L2 -->|"not a link"| Unl["unlink(SIDB)"]
    Unl --> Zero["wrlock, zero two u64 SIDB fields"]
    Zero --> SIDN
```

- `daemon_state_path_removal`: a "non-link" SIDB with an invalid version is **deleted** (`unlink`) and the daemon moves on to SIDN.
- `daemon_state_container_construction`: all 76 saved SIDN states converge to the same chain: 12 terminal paths free the shared 4096 B buffer, and the raw SIDN status is **not read** by the outer caller before `malloc(64)`. A non-zero result is a 64 B state object (53 bytes determined, 24 bytes copied from the context).
- `daemon_state_allocation_cascade` → `…_emitter_completion` → `…_table_mixing` → `daemon_table_consumer`: a `malloc(21)` → `malloc(48)` cascade; a 21-byte emitter, copy to the heap with XOR; expansion of six context bytes (J+0x20, matching the network identity field) into a 256 B table and mixing; then an in-place 256 B transformation (two descending byte passes + 16 blocks of 16 B with state carry). Conventional identification of the algorithm has not been established.
- `daemon_saved_base_statefile_lineage`: all 76 constructor contexts are traced to a single case of the path family (case 0) via the SIDB/SIDN branches.

### 7.3. Record Format and Buffer Growth

The series `daemon_record_*`, `daemon_resize_callers`, `daemon_scalar_serialization`, `daemon_typed_scalar`, `daemon_storage_flag`:

- Records are nested spans with a 20 B prefix and packed scalars; a shared 16-byte periodic XOR format for 4- and 2-byte scalars.
- The buffer grows through a resize interface: 57 → 77 → 97 → 125 → 145 → 185 → 224 B; each resize selects a specific nested record (an explicit coordinate overrides the default coordinate).
- `0x10045f984` selects the coordinate, checks storage availability and span bounds (`o+p > o`, `o+p <= C` — no overflow), and for the "clean" representation performs a counted walk of the nested spans, requiring the final cursor to coincide with the end of the record (a well-formed nested frame). The `record_walk` report corrects the previously swapped "cursor" and "end point".
- The constructor accepts exactly three types (4 B, 8 B, variable) — proven over all 65,536 discriminator values.
- `daemon_record_digest` / `daemon_sha1_core` / `daemon_record720_fingerprint`: the message content (67 B) is hashed with a custom **SHA-1** implementation (obfuscated schedule/state words; 80 schedule words, 4×20 rounds), followed by a format with an AES block in the middle of a 20-byte splice (`daemon_state_splice`, `daemon_record_input_origin`). Key material is not included in this chapter.

---

## 8. The "N19" Record Reader and Reader Families

The `daemon_reader_*` series describes parsing of the same TLV format inside the daemon (the input is the payload of a previously found record):

```text
outer object (malloc 128) ──OUT=OBJ+8──► N19 reader
  input: BUF+10, extent (from the record match by identifier)
  gate: F == 0, where F = optional u32 by key OR default from context
  loop:
    cursor: ≥10 B remaining → header (id, tag, extent)
    node 32 B + record buf (extent+10 B) → shared header writers
    tag → {4 B scalar | 8 B scalar | span copy}
    lookup of the first record with the same id:
       none → append (back edge)
       found → replacement preserving position, retire the old one
  result: 16 B container (malloc 16) → OBJ+8 → publish
```

```mermaid
flowchart TD
    Outer["outer object (malloc 128)"] --> Gate{"F == 0?<br/>(optional u32 by key or context default)"}
    Gate -->|"yes"| Loop{"cursor: >= 10 B remaining?"}
    Loop -->|"yes"| Hdr["header (id, tag, extent)<br/>node 32 B + record buf (extent+10 B)"]
    Hdr --> Tag{"tag"}
    Tag --> S4["4 B scalar"]
    Tag --> S8["8 B scalar"]
    Tag --> Span["span copy"]
    S4 --> Look{"record with same id exists?"}
    S8 --> Look
    Span --> Look
    Look -->|"no"| App["append"]
    Look -->|"yes"| Repl["replace in place, retire old"]
    App --> Loop
    Repl --> Loop
    Loop -->|"no"| Res["16 B container (malloc 16) -> OBJ+8 -> publish"]
```

- Five reader families share the same contract: decode a u32 extent P, check `offset + 4 + P <= limit` (modularly, with different "encoded" end coordinates), then a signed-low16 tag split. All five recognize exactly three tags — the same three as in the XPC records (via a fixed XOR translation of tags).
- The 8-byte reader `0x100588cb0` is fully proven (56 rounds of address masks, an 885-instruction merge): its output XOR encoding is cancelled by the writer's XOR — the field is preserved byte for byte.
- `daemon_reader_context_footprint` / `…_stack_epoch`: the 386-instruction preparation reduces to an affine cache map; the shared-core frame has ~67 KiB of locals (F = entry_SP − 0x10dd0), and the reader's accesses fit inside it.
- The container (K+0x6368) and the comparison context (K+0x5e50, 112 B) are **different objects**; identical placeholder names in early reports did not imply identity.

---

## 9. The Internal Generator (MT19937-like) and the Arena

`daemon_seed_material`, `daemon_second_mix`, `daemon_postseed_output`, `daemon_prng_output`, `daemon_return_bank_origins`, `daemon_return_cache_codec`, `daemon_readiness_arena`, `daemon_registration_environment/state_gate`:

| Element | Description |
| --- | --- |
| State | 624 u32 words in global `0x1010C784C`, extraction index `0x1010c67dc`, generation counter `0x1010c8258` |
| Seeding | three `arc4random` returns, clock seconds and microseconds, low 32 bits of a pointer into the arena; 624 + 623 mixing passes, word 0 forced to `0x80000000` |
| Operation | full twist of 624 words, tempering, word output; counter ≠ 0 → refill without reseeding |
| Synchronization | 32-bit CAS gate (`0x1010B5DE0`), shared with certificate and arena routines; contention → self-retry |
| Readiness | byte `0x1010c5798`: 1 — existing arena, otherwise cold initialization (`malloc(5000)` for the arena descriptor `0x1010b5ef0`) |
| Consumers | XOR update of a 512 B buffer (128 words), selector 21 mode-5 span, address-dependent encoding of output bytes, a cache codec that reads its own `__text` bytes |

The structure matches the Mersenne Twister (624 words, twist, temper), but the reports deliberately do not claim identity with the standard implementation or native entropy.

```mermaid
stateDiagram-v2
    [*] --> Gate
    Gate: CAS gate 0x1010B5DE0
    Gate --> Gate: contention, self-retry
    Gate --> Check: acquired
    Check: generation counter 0x1010c8258
    Check --> Seeded: counter == 0, seed (arc4random x3, clock, arena pointer)
    Check --> Refilled: counter != 0, refill without reseeding
    Seeded: 624-word state filled, word 0 = 0x80000000
    Refilled: full twist of 624 words
    Seeded --> Output: twist + temper
    Refilled --> Output: temper
    Output: tempered words to consumers
    Output --> [*]
```

---

## 10. Certificates, the Registry and the 720-Byte Record

`daemon_record720*`, `daemon_registry_lookup`:

- A 720 B allocation (phase `0x471C`) with an initializer that clears 64 B at owner+0x238 — a **candidate** producer of the region read by the cache publication (the link to the registry is not proven).
- Continuation via a 32-byte private record, a cursor adapter and a handler with control `0x7A3A`: X.509 callbacks for version, serial number, TBS, algorithm, issuer/subject, key and signature; root fingerprint = SHA-1 over the root TLV (including the header), written into the frame's working record, not into the 720 B object. Control `0xBBB3` → `free`.
- The named path acquires the same CAS gate and reads the readiness byte.
- Registry mode `0x471C`: a search in the array of 16 B key records, then in the array of 32 B payload records; on a match, the head is unlinked via the object's +0x360 link.

---

## 11. Methodology (brief)

| Method | How it was applied |
| --- | --- |
| IDA (live IDB `6b117c693e3b`) | cross-checking range bytes against the original thin image; no renames/patches in most increments |
| Static fixup analysis | chained fixups / `dyld_info`, PAC modifiers `BRAA/BLRAA`, selector "banks": each mapping `i XOR R[L[i] XOR key]` is enumerated over all 256 inputs and turns out to be constant — this is how indirect-call obfuscation is removed |
| Private A64 replay | executing original instructions in an isolated model with explicit import models (malloc, Security, IOKit, CF), with a "stop" before undefined reads |
| SMT / bit-vector proofs | MIG ID ranges, selector splits over the full 2^32, affine/XOR codec identities, span gates without overflow |
| Independent auditors / validators | separate scripts re-derive the conclusions; quality gates and a "preservation ledger" record that earlier conclusions are unchanged |
| Archived RAX trace (`zut`) | five check-ins, failed IOKit Open, exit — used as a historical reference point, not as proof of a path |
| arm64e SDK/CF probes | checking the semantics of `CFRelease` vs `CFMachPortInvalidate`, the `open` ABI with varargs, `struct stat` |
| Cross-image comparisons | CoreFP client (1201/1203, XPC `data`), adid (selector 26), kernel constructor (RPC502) |

### 11.1. Typical Verification Scale

| Report | Size of the evidence base |
| --- | --- |
| query_state | 264 private replays, 111,616 instruction visits, 11 pairs of SMT proofs, 78 cross-checks against the live IDB |
| query_fallback | 564 fresh cases, 16 pairs of proofs, all 264 prefixes preserved |
| reader_stack_epoch | 6,367 intervals / 966,122 instruction instances across 12 profiles |
| state_table_mixing | 16,903 ordered array events against a four-random model |
| registry_lookup | 64 continuous cases + 256 independent A64 replays |
| request_application | 2,967 instruction visits per path, 19 of them in the libbsm body |
| xpc_listener | 1,623 instructions, 61,737 fixup-catalog memberships, 7,424 bank checks |
| rpc502_coreke_second_slot6c | census of the whole `__text` (14.8 MB) for branches to the CoreKE block |

The reports systematically maintain an "assumption register" (R1…, A1…) with falsification probes and tag every claim with a reference to an evidence artifact (`triage_evidence/*.json[.zst]`).

---

## 12. Key Conclusions

1. **One callback for all MIG families.** Selection is by `msgh_id` only; services are distinguished in the stubs by the receiver's name. RPC700 is not accepted by the daemon through this callback.
2. **RPC502 is designed to be called by the kernel**: it continues only when audit PID == 0, which is consistent with the zero audit template of a kernel RPC.
3. **MIG and XPC converge** in one protected adapter (`0x10065ffd8`) that passes the request along with the audit token; authorization is built on `SecTask*` and entitlements (`com.apple.private.fpsd.client`, FPDI, `FairPlay-CoreML-Client`).
4. **Driver selection depends on virtualization** (`kern.hv_vmm_present`): FairPlayIOKit vs AvpFairPlayDriver; there are two call forms for selector 26, of which the legacy method accepts only the descriptor form.
5. **Service registration does not check intermediate errors**, and `CFRelease` at shutdown does not free receive rights — confirmed by a probe.
6. **Persistent state** consists of ten `SC Info.*` files; SIDB is opened with `O_NOFOLLOW|O_SHLOCK` and, depending on the version in its first word, is either used or deleted with a fallback to SIDN.
7. **A single obfuscated TLV format** (BE32 id / BE16 tag / BE32 len, three types) is used in XPC parsing, the N19 readers and the serialization for selector 26/Arcade.
8. **A global MT-like generator** behind a CAS gate feeds both the output codecs and the fields of requests to the kext.

---

## 12a. Links to Other Subsystems

| Subsystem | Point of contact in this group |
| --- | --- |
| Kernel / FairPlayIOKit kext | selector 21 (552 B, modes 2/5/8), 22/23 (version/capabilities), 26 (aggregate/descriptor); RPC502 requests created by the kernel constructor; RPC700 with no receiver; registration 51471 and host special slot 31 (Arcade) |
| AvpFairPlayDriver | alternative in a VM (`kern.hv_vmm_present`), fallback logic |
| CoreFP | MIG 1201/1203 client (1203 format mismatch), XPC `data` key, synchronous XPC request from the Arcade subscription; DER certificate in 1200 |
| adid | archived Avp selector 26 packets — comparison of tags and commands |
| CoreKE | `dlopen`/`dlsym`, two exports, readiness cache under an rwlock |
| BootPolicy / SEP | RPC502 environment |
| Security / libbsm | audit token → PID, SecTask, entitlements |
| Network identity | 6 context bytes at J+0x20 match the network identity field; MAC-property helper via IOKit |

---

## 13. Open Questions and Uncertainties (per the reports)

- **Native delivery and the "daemon ↔ kext" pairing** have not been observed for any selector; all IOKit calls are a "pending boundary" in the replays.
- The real receiver of **RPC700** (the kext's alternative path) is unknown.
- Callback identity for a specific port depends on CF cache history; the "service → family" policy has not been recovered.
- **RPC502/CoreKE**: the production caller of continuation `0x100de7878` has not been found (all 23 candidates are excluded for the model state); the first consumer of CoreKE's 12-byte output and the use of the result in the Mach reply are unknown.
- Several stacks in the replays stop at undefined frame words (e.g. the half-word at SP+0x916 in selector 26, S+0x858, phase S+0x9d0) — continuity of the "initializer → caller" epochs is not proven.
- The meaning of capability bit 0x08, the meaning of the SIDB version ranges, the meaning of the `rbSyncResp` fields, and the application-level record schema (field names) are unknown.
- The link between the 720-byte allocation and the registry region at +0x238 is only a candidate.
- The file-name scan in RPC502 is not bounded by the OOL count; XPC copies by the 32-bit length with a 64-bit allocation — recorded as contract facts, with no conclusions about exploitability.
- Conventional identification of the 256-byte table transformation algorithm and of the generator's native entropy has not been established.
- Branch `0x50db` of the XPC record checks `H == 0` instead of `P == 0` — the semantics have not been clarified.

---

## Sources

**Mach receive / MIG / FPSD interface:** daemon_receive_interface_report.md, daemon_request_consumption_report.md, daemon_request_application_report.md, daemon_rpc502_report.md, daemon_vm_cleanup_report.md, daemon_pidpath_consumer_report.md, daemon_record40_consumer_report.md

**Registration, startup, shutdown:** daemon_registration_report.md, daemon_registration_continuation_report.md, daemon_registration_environment_report.md, daemon_registration_state_gate_report.md, daemon_service_cf_lifecycle_report.md, daemon_startup_registration_generation_report.md, daemon_startup_refill_cache_frontier_report.md, daemon_startup_initializer_open_report.md, daemon_startup_named_service_release_report.md, daemon_startup_failed_open_return_report.md, daemon_startup_epilogue_report.md, daemon_rwlock_lifecycle_report.md, daemon_saved_continuation_report.md, daemon_shared_roots_report.md

**XPC:** daemon_xpc_listener_report.md, daemon_xpc_payload_report.md, daemon_xpc_records_report.md, daemon_xpc_iteration_report.md, daemon_xpc_core_bridge_report.md, daemon_xpc_entitlement_continuity_report.md, daemon_xpc_error_outputs_report.md, daemon_xpc_frame_objects_report.md, daemon_xpc_reply_lifecycle_report.md, daemon_secondary_result_report.md, daemon_secondary_string_report.md, daemon_record_stream_report.md

**RPC502 / CoreKE:** daemon_rpc502_wrapper_frame_report.md, daemon_rpc502_wrapper_parents_report.md, daemon_rpc502_dynamic_dispatch_report.md, daemon_rpc502_lock_dispatch_report.md, daemon_rpc502_nested_displacement_report.md, daemon_rpc502_branch_selectors_report.md, daemon_rpc502_predecessor_report.md, daemon_rpc502_reaching_writers_report.md, daemon_rpc502_loop_ingress_report.md, daemon_rpc502_slot4d_selector_report.md, daemon_rpc502_coreke_cache_report.md, daemon_rpc502_coreke_producers_report.md, daemon_rpc502_coreke_parent_dispatch_report.md, daemon_rpc502_coreke_frame_handoff_report.md, daemon_rpc502_coreke_second_call_report.md, daemon_rpc502_coreke_second_cold_report.md, daemon_rpc502_coreke_second_slot6c_report.md

**IOKit selector 21 / 22 / 23:** daemon_query_state_report.md, daemon_query_fallback_report.md, daemon_versioned_ingress_report.md, daemon_versioned_root_report.md, daemon_versioned_header_report.md, daemon_remainder_preparation_report.md, daemon_postblock_dispatch_report.md, daemon_selector21_mode5_globals_report.md, daemon_selector21_mode5_array_report.md, daemon_selector21_mode5_span_report.md, daemon_selector21_mode8_boundary_report.md

**IOKit selector 26:** daemon_selector26_class_gate_report.md, daemon_selector26_class_caller_report.md, daemon_selector26_class_retry_report.md, daemon_selector26_match_entry_report.md, daemon_selector26_open_report.md, daemon_selector26_constructor_report.md, daemon_selector26_constructor_join_report.md, daemon_selector26_node_report.md, daemon_selector26_readback_report.md, daemon_selector26_decode_report.md, daemon_selector26_list_extent_report.md, daemon_selector26_list_transfer_report.md, daemon_selector26_padding_report.md, daemon_selector26_header_report.md, daemon_selector26_callers_report.md, daemon_selector26_return_report.md, daemon_selector26_reply_fields_report.md, daemon_selector26_cleanup_report.md, daemon_selector26_status_publication_report.md, daemon_selector26_record_origin_report.md, daemon_selector26_legacy_admission_report.md, daemon_selector26_command_report.md, daemon_selector26_request_bytes_report.md, daemon_selector26_postprocess_report.md, daemon_selector26_helper_consumers_report.md, daemon_selector26_late_ownership_report.md, daemon_selector26_record_consumer_report.md, daemon_selector26_stack_producer_report.md, daemon_selector26_stack_input_origins_report.md, daemon_selector26_allocation_prefix_report.md, daemon_selector26_allocation_completion_report.md, daemon_selector26_allocation_readback_report.md, daemon_selector26_readback_continuations_report.md, daemon_selector26_second_child_report.md, daemon_selector26_second_child_writes_report.md, daemon_selector26_linked_child_retirement_report.md, daemon_selector26_postrelease_report.md, daemon_selector26_aggregate_report.md, daemon_selector26_aggregate_handoff_report.md, daemon_selector26_aggregate_reads_report.md, daemon_selector26_aggregate_writeback_report.md, daemon_selector26_aggregate_consumer_report.md, daemon_selector26_followon_aggregate_report.md, daemon_selector26_self_pidpath_report.md, daemon_selector26_pidpath_paths_report.md, daemon_selector26_pidpath_returns_report.md, daemon_selector26_pidpath_ownership_report.md, daemon_selector26_pidpath_fields_report.md

**SIDB/SIDN file state:** daemon_state_path_family_report.md, daemon_state_path_objects_report.md, daemon_state_file_admission_report.md, daemon_state_file_metadata_report.md, daemon_state_file_input_report.md, daemon_state_word_routing_report.md, daemon_state_path_removal_report.md, daemon_state_container_construction_report.md, daemon_state_allocation_cascade_report.md, daemon_state_emitter_completion_report.md, daemon_state_table_mixing_report.md, daemon_table_consumer_report.md, daemon_saved_base_statefile_lineage_report.md, daemon_state_splice_report.md

**Record format, buffer growth, digest:** daemon_record_extension_report.md, daemon_record_banks_report.md, daemon_record_input_origin_report.md, daemon_record_spans_report.md, daemon_record_selection_report.md, daemon_record_storage_report.md, daemon_record_walk_report.md, daemon_record_digest_report.md, daemon_resize_callers_report.md, daemon_scalar_serialization_report.md, daemon_scalar_field_population_report.md, daemon_typed_scalar_report.md, daemon_storage_flag_report.md, daemon_payload_scalar_mixers_report.md, daemon_sha1_core_report.md

**N19 readers:** daemon_reader_container_origins_report.md, daemon_reader_context_footprint_report.md, daemon_reader_extent_families_report.md, daemon_reader_nested_input_report.md, daemon_reader_option_default_report.md, daemon_reader_outer_lifecycle_report.md, daemon_reader_record_headers_report.md, daemon_reader_record_payloads_report.md, daemon_reader_record_replacement_report.md, daemon_reader_stack_epoch_report.md, daemon_reader_typed_dispatch_report.md, daemon_reader_u64_codec_report.md, daemon_reader_value_consumers_report.md

**Generator, arena, cache codecs:** daemon_seed_material_report.md, daemon_second_mix_report.md, daemon_postseed_output_report.md, daemon_prng_output_report.md, daemon_return_bank_origins_report.md, daemon_return_cache_codec_report.md, daemon_readiness_arena_report.md, daemon_scratch_pointer_origin_report.md

**Certificates, 720 B record, registry:** daemon_record720_report.md, daemon_record720_handoff_report.md, daemon_record720_release_report.md, daemon_record720_fingerprint_report.md, daemon_record720_fields_report.md, daemon_record720_spill_report.md, daemon_registry_lookup_report.md

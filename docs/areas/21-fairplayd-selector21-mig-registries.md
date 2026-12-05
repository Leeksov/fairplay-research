# fairplayd: the FairPlayIOKit channel (selector 21), MIG/XPC ingress, internal registries and the protected core

`fairplayd` is the FairPlay user-space daemon. It accepts client requests over Mach/MIG and XPC and executes them inside a heavily obfuscated "protected core". It delegates the hardware-dependent part to the `FairPlayIOKit` kext through an IOKit user client. This chapter consolidates roughly 200 reports on the daemon. The main topics are: startup and service registration; discovering and opening the IOKit driver; the lifecycle of the structure-method call **selector 21** (the primary daemon ↔ kext channel); auxiliary registries and arenas; the network-identity and XPC-reply path; MIG ingress with wire-format parsing; the registry of 872-byte objects (mode `0x471C`); and the "mode-1" compute core. Mode-1 turned out to be an obfuscated SHA-2-like compression function running on encoded (white-box-like) arithmetic.

Nearly all results were obtained statically or by offline replay of the original instructions with explicitly modeled import returns. The native daemon ↔ kext exchange was never observed directly in the reports of this group. That boundary applies to every conclusion below.

---

## 1. Images studied and conventions

| Image | Identification | Role in the reports |
|---|---|---|
| `fairplayd.arm64e` (thin) | UUID `204741e9-…`, SHA-256 `4ffe3ea1…`, OS build **26C5047e** | Primary subject: MIG ingress, selector 21, network, mode-1, mode471C |
| `fairplayd` slice **arm64e.x1** | UUID `d4e1629f-…`, SHA-256 `2de43bbd…` | Alternate slice of the same daemon with a different code and frame layout. The IOKit initialization chain, locking, arenas and selector 21 error handling were recovered on it |
| `FairPlayIOKit` (kext, in kernelcache 26C5047e) | `ucRunVersioned`, provider/core | The responding side of selector 21; this group contains only "daemon_kext_*" reports that follow a daemon request into the kernel |
| IOKit.framework / libxpc / libsystem_kernel (dyld cache 26C5047e) | — | Source of the MIG stubs (2865/2965), the `xpc_dictionary_create_reply` paths and the Mach traps |

Conventions shared by all reports:

- All addresses are unslid image VAs. `F`, `K`, `S` are frame bases, `R`/`P` are local records, `B` is the user-client buffer.
- Almost all indirect branches in the daemon are `BLRAA`/`BRAA` through a dispatch table based near `0x101039EF0`. The index is computed by a "two-bank" byte decoder of the form `i XOR R[L[i] XOR key]` plus an offset. The auditors enumerate all 256 inputs and all bank pairs, and check that the result is constant and that the slot's IA discriminator and address diversity match the chained fixups.
- Statuses and phases are stored in encoded form. The "raw" marker `0x8b3dc651` consistently means an encoded zero, i.e. success. The `0x74c29dXX`/`0x74c29fXX` family are internal error codes. They are re-encoded on the way out: for example, `0x74c29d88` becomes XPC `status = -42023`.
- Internal "phases" (`W22 = 0x3a74`, `0x6CF4`, `0x471C`, `0xa29c` …) are states of the flattened control flow, not external API selectors.

---

## 2. Components

| Component / address (arm64e unless noted) | What it does | Key reports |
|---|---|---|
| Mach service registration, `com.apple.fpsd` header | Stores the service-header base in a stack slot; field header+0x28 holds a CF reference that the outer selector 21 handler later releases | outer_header, outer_phase, startup_predecessor |
| ADID notification registration | Subscribes to `com.apple.adid.midchangedV1/V1.5/V3`, baseline checks, an `atexit` callback that cancels the subscriptions | notification_registration, notification_failure |
| IOKit initializer (`0x1004601D0`; x1: `0x100460200`) | Acquire lock → `IOMainPort` → `IOServiceMatching("com_apple_driver_FairPlayIOKit")` → iterator → `IOServiceOpen(type 0)` → selectors 22/23 → metadata cache → cleanup | iokit_sync, x1_initializer, x1_matching, x1_open, x1_metadata, x1_cache, x1_unlock, x1_prepare |
| IOKit state cache (x1: `0x1010b0ce0`; arm64e: state+0x14) | Phase byte (`0x60` → `0x1d` = "ready"), connection name (+4), encoded version/capabilities | x1_phase, x1_startup_phase, x1_cache, metadata_selector21 |
| Selector 21 calls (8 `IOConnectCallStructMethod` sites) | Exchange a 552-byte buffer with FairPlayIOKit; modes 0/2/5/8 | iokit_target_partition, selector21_* |
| Reply helper `0x100436388` | In-place post-processing of the second reply span and of a 16-byte scratch | selector21_reply_helper, reply_mask, reply_completion |
| Retirement helper `0x100439874` | Frees temporary 32 B objects, publishes a u32 status outward | reply_retirement, kext_mode8_reply_retirement |
| Descriptor arena (x1: 100 × 896 B) | Slots for per-connection/per-request descriptors; on error — `CFMachPortInvalidate`/`CFRelease` | x1_descriptor_arena, x1_descriptor_retirement, x1_descriptor_tail |
| Auxiliary arena (x1: 2,048 × 24 B, grows by doubling) | Hash-like row table with state markers; lookup/publish/retire | x1_auxiliary_* |
| Network identity cache (`0x1000040a8`) | 6-byte MAC (`en0`/`en1`, `IOBuiltin`, `IOMACAddress`) with a ready flag | network_identity, network_record |
| Network path / discovery / XPC reply | 12 B network record → 42 B → 96 B discovery buffer → `vm_allocate`/`vm_deallocate` → XPC reply with `status` | network_* |
| MIG wrappers 1000–1002 / 1200–1202 | Build a protected operation record (`AD952088`, `8F7506EE`, `8799A4F1`) and enter the shared core | operation_heads, mig_handover |
| Wire-format parser `0x1006997a4` | TLV parsing of the input (10-byte header), a tree of child records, key lookup | outer_record_ingress, outer_first_key |
| List serializer / payload codec | Emits a linked list into a buffer with address-dependent XOR masking, 10 B trailer | list_output, payload_codec, payload_count_flow, packed_* |
| Mode `0x471C` object registry | `malloc(872)`, initialization, keyed lookup, deletion with wiping | object_creation, object_initialization, object_clock, object_consumers, mode471c_lifecycle, output_base |
| Mode-1 (`0x100729920` → adapter `0x100d03348` → core `0x100cf0194`) | Protected computation over 32-byte inputs: encoded arithmetic, SHA-2-like word schedule, 64 rounds, 32-byte result + check | mode_one_* (~45 reports) |
| Limb arithmetic (`0x100434798`, `0x100addb58`) | Converts bytes into 32-bit big-integer "limbs", wraps the arithmetic, dispatches by bit length | limb_* |

---

## 3. Overall flow picture

```mermaid
flowchart TD
    Clients["Clients (lskd / apps / frameworks)"]
    subgraph FPD["fairplayd"]
        MIG["MIG stubs 1000..1002, 1200..1202"]
        WRAP["Wrappers → protected record (op, tag 0x6CF4)"]
        CORE["Protected core 0x10061A2D0"]
        HEADS["Operation heads → private entries"]
        WIRE["Wire parser / key lookup / list output"]
        M1["mode-1 (SHA-2-like core, 32 B result)"]
        M471["mode 0x471C (registry of 872 B objects)"]
        NET["Network identity / discovery"]
        INIT["IOKit init: MainPort → Matching → Open → sel 22/23"]
        S21["selector-21 callers (8 sites)<br/>552 B in/out"]
    end
    subgraph FW["IOKit.framework (MIG)"]
        M2865["MIG 2865 → user client"]
        M2965["reply 2965 ← thread reply port"]
    end
    KEXT["FairPlayIOKit: ucRunVersioned → provider/core<br/>(modes 2/5/8, workspace, MT19937 state, IOLock)"]

    Clients -->|"Mach MIG"| MIG
    MIG --> WRAP --> CORE --> HEADS
    HEADS --> WIRE
    HEADS --> M1
    HEADS --> M471
    HEADS --> NET
    NET -->|"XPC reply with status/data"| Clients
    CORE --> S21
    INIT --> S21
    S21 --> M2865 --> KEXT
    KEXT --> M2965 --> S21
```

---

## 4. Daemon startup and registration

### 4.1 Startup inputs and state

On the arm64e.x1 slice the startup path:

1. Calls `arc4random` three times and `gettimeofday` once. The first random word seeds a 624-word MT19937 state (the standard single-word seeding recurrence). The remaining words and the time form a 16-byte record in the frame.
2. Reads its own Mach-O: the `__TEXT,__text` descriptor and eight 32-bit words from the mapped executable image, selected by an XOR recurrence. The result is mixed into the startup state. The sampling window depends on the stack layout. The reports record this as "image self-sampling" and do not analyze it as a mechanism.
3. Allocates two backing buffers (101 B and 58 B) for the obfuscated state helper `0x100444c40`. Their contents and the helper's subsequent output change when the random and clock inputs change.
4. Creates four `pthread_rwlock`s via `malloc(200)` + `pthread_rwlock_init`. The pointer to the third lock is published into a cell that the IOKit acquire prologue later reads. The result of the fourth creator moves the IOKit cache phase byte from `0x60` to `0x1d`.

Byte `0x1d` is the permission to perform IOKit initialization. The initializer checks it twice: on entry and after an internal call involving `pthread_once`. `IOMainPort` is executed only when it equals `0x1d`.

```mermaid
stateDiagram-v2
    direction LR
    state "phase byte 0x60" as Phase60
    state "phase byte 0x1d (ready)" as Phase1d
    state "IOMainPort executed" as IOKitInit
    [*] --> Phase60
    Phase60 --> Phase1d : fourth rwlock creator
    Phase1d --> IOKitInit : initializer checks 0x1d on entry and after pthread_once
    Phase60 --> Phase60 : check fails, no IOKit init
```

### 4.2 Mach services

The registration continuation stores the `com.apple.fpsd` service-header base in a stack slot. The outer selector 21 handler reloads the same slot and, through field header+0x28, reaches `CFRelease` of the same CF reference (reports outer_header/outer_phase). This link is conditional: it requires matching SP and the slot surviving intact. The archived strace also shows the `com.apple.fairplayd` service being registered: the reply to its registration carried a receive right. Report daemon_iokit_startup_registration_bridge carries the startup callback up to the entry of a sequence of five service registrations, but does not walk through it.

### 4.3 ADID notifications

Three cached notification tokens correspond to the names `com.apple.adid.midchangedV1`, `…V1.5`, `…V3`. The order:

```mermaid
flowchart TD
    RB{"ready-bit?"}
    Skip["skip"]
    Reg["register V1 → V1.5 → V3"]
    Base["baseline check V3 → V1.5 → V1"]
    AtExit["atexit(cb 0x100df2f60)"]
    Ready["ready := 1"]
    Fail["shared failure path"]
    RB -->|"1"| Skip
    RB -->|"0"| Reg --> Base --> AtExit --> Ready
    Reg -->|"non-zero status"| Fail
    Base -->|"non-zero status"| Fail
    subgraph EXIT["exit callback"]
        C1["cancel V1"] --> C2["cancel V1.5"] --> C3["(tail) cancel V3"]
    end
```

Any non-zero status triggers the shared failure path. Recovered within it are two encoded NULL sentinels, optional `free` of payload/records, writing markers into headers, and frame restoration with a zero result. These notifications tie the daemon to the **adid** subsystem (machine ID changes). The historical names match the archived provider but not the installed provider, so the current provider/class pairing is not asserted.

---

## 5. Discovering and opening FairPlayIOKit

### 5.1 Sequence

```mermaid
sequenceDiagram
    participant I as Initializer 0x1004601D0
    participant L as Lock adapters
    participant IO as IOKit.framework
    participant K as FairPlayIOKit
    Note over I: input selector 0x5784, state byte 0x09
    I->>L: acquire adapter 0x10043E280 - pthread_once(control, cb 0x10040EBD4)
    L->>L: primary lock or fallback lock, pthread_rwlock_wrlock
    I->>IO: IOMainPort
    I->>IO: IOServiceMatching("com_apple_driver_FairPlayIOKit") - string decrypted on the fly
    I->>IO: IOServiceGetMatchingServices, IOIteratorNext
    I->>IO: IOServiceOpen(service, task, type 0, &conn)
    Note over I: Open writes the phase consumed by selector 22
    I->>IO: IOObjectRelease(service) - before checking the Open status
    I->>K: selector 22 (version, 4 B out)
    I->>K: selector 23 (capabilities, 4 B out)
    I->>I: write encoded words into the cache, release iterator
    I->>L: cleanup 0x100383B00 → adapter 0x1004423F8 - once, pthread_rwlock_unlock
    I->>I: publish u32 result into input+4
```

- The class name is stored encrypted in the image (31 B including the terminator) and is recovered by a byte-wise transformation. The replay obtains it from the original bytes without substitutions.
- Acquire and release use the same lock: the primary cell `0x1010C8240` in `__common`, or a static fallback lock when it is zero. Five exit branches (discovery/Open errors and success) converge on a single unlock instruction.
- On x1, `IOServiceOpen` writes the phase that selector 22 consumes and passes the address of the connection out-parameter onward in `X28`.

### 5.2 Selectors 22/23 and the metadata cache

| Selector | Input | Output | Acceptance |
|---|---|---|---|
| 22 | 0 B | 4 B "version" | status 0 and length 4 B |
| 23 | 0 B | 4 B "capabilities" | status 0 and length 4 B |

- A rejected selector 22 zeroes its output, but selector 23 is still called.
- Both values are written to the cache in encoded form (an XOR word encoding). The encodings, markers and post-state differ between the arm64e and arm64e.x1 slices.
- If capabilities = 0 and the version exceeds an unsigned threshold, a fallback sets bit 3 of the encoded word.

Cache consumers choose the selector 21 mode:

| Cache state | Initializer path | Startup path |
|---|---|---|
| capabilities `0x1f8` accepted | local **mode 5**, separate preparation block | read the generation counter |
| capabilities rejected, version accepted | **mode 2** | retirement branch |

```mermaid
flowchart LR
    S22["selector 22: version"] --> Cache["IOKit state cache<br/>(encoded version / capabilities)"]
    S23["selector 23: capabilities"] --> Cache
    Cache --> Q{"capabilities 0x1f8 accepted?"}
    Q -->|"yes"| Mode5["initializer: local mode 5<br/>startup: read generation counter"]
    Q -->|"no, version accepted"| Mode2["initializer: mode 2<br/>startup: retirement branch"]
```

This mechanism aligns the daemon with the kext's version/capabilities.

---

## 6. Selector 21 — the primary daemon ↔ kext channel

### 6.1 Transport and buffer format

Every site uses `IOConnectCallStructMethod(conn, 21, B, 552, B, &cap=552)`: the same buffer serves as both input and output. Per IOKit.framework/kernelcache 26C5047e:

- the request is MIG **2865** to the user-client port, with the structure at offset 44 in a packed 636-byte message;
- the reply is MIG **2965** on the per-thread MIG reply port;
- the kext wrapper `ucRunVersioned` rejects a count > 512, passes `input+32` and the count to the provider, and on output writes the provider status at **+0x224** and the count at **+0x220**.

| Offset in B | Contents (as recovered) |
|---|---|
| +0x00..+0x0F | three u32 header words (mode, marker, …), starts of the two spans |
| +0x10..+0x1F | first 16-byte span (input-A) |
| +0x20.. | second span (input-B): 32 B for mode 2/8, 64 B on the startup path (marker `0x5e5171e3`) |
| +0x220 | u32 count (provider output) |
| +0x224 | u32 provider status |

The daemon defines only 44–60 of the 552 bytes. The origin of the remaining bytes was not established in the replays.

### 6.2 Call sites and target partitioning

Analysis of the `MOV X17,#0x7a6c; BLRAA X8,X17` family (24 sites) shows:

- 12 sites land on the `IOConnectCallStructMethod` import: selector 21 at 8 sites, plus 22, 23 and 26 (two sites);
- the other 12 land on one of three local daemon procedures.

```mermaid
flowchart LR
    Fam["24 sites: MOV X17,#0x7a6c / BLRAA X8,X17"]
    Fam -->|"12 sites"| Imp["IOConnectCallStructMethod import"]
    Fam -->|"12 sites"| Loc["3 local daemon procedures"]
    Imp --> S21["selector 21 (8 sites)"]
    Imp --> S22["selector 22"]
    Imp --> S23["selector 23"]
    Imp --> S26["selector 26 (2 sites)"]
```

So the code alone does not reveal that a site calls IOKit: this is established only by resolving the decoder banks.

| Selector 21 site | Context |
|---|---|
| `0x10040dc18` | initializer (mode 2/5/8), "warm" path |
| `0x100580640` | startup path (64-byte mode-2 payload) |
| `0x100478a04` | previously recovered caller |
| `0x10020b568`, `0x10048f4f0`, `0x100757518`, `0x100b128a8`, `0x100be6a64` | five windows with unique compatible bank pairs, context conditional |
| x1: `0x100297b68` | after the initializer unlock, W0 = connection name from the Open out-parameter |

### 6.3 Request preparation (startup path, arm64e)

```mermaid
flowchart TD
    A["registration → refill (W22=0x3a74)"] --> B["cache-backed wrapper → callback"]
    B --> C["private initializer: malloc(32) object A (status/marker)"]
    C --> D["frame copy → scratch generator (4 passes × 4 B = 16 B)"]
    D --> E["status helper 0x1004234c4<br/>(three 16 B spans, result 0x8b3dc651)"]
    E --> F["byte emitter 0x10048dd90<br/>(37 B, 4-byte record) → bit-3 branch"]
    F --> G["object gate (init marker comparison)"]
    G --> H["request builder → 552 B buffer, scratch at offset 0x20"]
    H --> I["IOConnectCallStructMethod(…21…)"]
```

- Branches on NULL/non-NULL pointers (pair_origin, pair_dispatch, setup) decide whether the path goes through the 552 B capacity setup or through the saved-status check.
- On a modeled Open failure (archived code `0xe00002c2`) the initializer writes an internal code, and the selector 21 call does not happen.

### 6.4 The kext side (daemon_kext_* reports)

The daemon's records were traced into the pinned `FairPlayIOKit` in source-model mode, with explicitly unknown inputs.

**Mode 2 (initializer, 32 B):**
- the core accepts the record and performs three in-place passes over input-B;
- it initializes the input stream (typed allocation);
- the inner reader parses 8-byte headers and reaches the provider's lock cell. That cell is filled by `_IOLockAlloc` results from the startup model;
- the acquire adapter chooses `_IOLockLock` or `_IORWLockWrite`;
- the finalizer patches the 32-byte output in place and returns W0 = 0, count = 32.

**Mode 5/8:**
- a preparation helper allocates a temporary 47 B (`_IOFreeData` frees it with the same size);
- it uses MT19937 state shared with the constructor (seeded with zero + calendar time) and the provider's 512-byte startup table;
- after the free it updates all 624 state words;
- the first 16-byte span is copied into workspace W+0x40 and masked byte-wise; the reply span is taken from W+0xc0. The masking is symmetric on the daemon side;
- both fixtures return W0 = 0, count = 32.

**Separately:** the kernel allocator checks that the element it hands out is zeroed. This yields a conditional value of 0 for one unknown read.

```mermaid
flowchart TD
    REQ["Daemon record (552 B)"] --> UC["ucRunVersioned: count ≤ 512, input+32 to provider"]
    UC --> MD{"mode"}
    subgraph M2["Mode 2 (initializer, 32 B)"]
        A1["core: three in-place passes over input-B"] --> A2["input stream init (typed allocation)"]
        A2 --> A3["inner reader: 8-byte headers → provider lock cell"]
        A3 --> A4["_IOLockLock or _IORWLockWrite"]
        A4 --> A5["finalizer: patch 32 B output"]
    end
    subgraph M58["Mode 5/8"]
        B1["temporary 47 B allocation"] --> B2["shared MT19937 state + 512 B startup table"]
        B2 --> B3["_IOFreeData, refresh 624 state words"]
        B3 --> B4["span1 → W+0x40 masked, reply span from W+0xc0"]
    end
    MD -->|"2"| A1
    MD -->|"5 / 8"| B1
    A5 --> OUT["W0 = 0, count = 32<br/>status @+0x224, count @+0x220"]
    B4 --> OUT
```

### 6.5 Reply handling in the daemon

```mermaid
flowchart TD
    R["IOConnectCallStructMethod returns"] --> Q1{"W0 != 0?"}
    Q1 -->|"yes"| CL["cleanup (free ×2 private allocations) → error record"]
    Q1 -->|"no"| Q2{"[B+0x224] != 0?"}
    Q2 -->|"yes"| CL
    Q2 -->|"no"| CNT["count = [B+0x220]<br/>first span (16 B) → scratch"]
    CNT --> HLP["helper 0x100436388(count, span2, span2)<br/>in-place transform of span2<br/>(16-byte blocks + reverse byte pass) → 0x8b3dc651"]
    HLP --> LB["last byte of span2 → branch"]
    LB --> MAL{"malloc(32) ok?"}
    MAL -->|"yes"| DESC["descriptor, read span2, overwrite + free"]
    DESC --> RET["retirement 0x100439874 → u32 status outward"]
    RET --> OUTER["outer handler 0x1002089dc: status compare<br/>→ 0x100027310 (CFRelease header+0x28)"]
```

Details for parts of the reply:

- **Token.** If the second span contains the kext's 12-byte token record (a serialized registry token), the first helper touches all of its bytes. Every one of the 32 single-bit changes to the token changes the transformed reply (token_block_flow), i.e. data from the kernel genuinely influences the daemon's branching.
- **Cross-swap.** If spans from different provider runs are substituted, the decoder takes a separate branch: the daemon checks that the pair of spans is consistent.
- **VM output.** The selector 21 status reaches a 12-byte output in a `vm_allocate`(task-self) region of 4,096 B. Bytes 8–11 carry the status under a placement-dependent mask. The same writer is used on the **CoreKE** return path (operation 10) and on the network path.
- **Mode 8 context cache.** When "network control" = 1 and the cache is non-zero, the 552-byte context is sealed in place and its encoded address is published. The network gate later unseals the same context and increments the control counter (cache round trip). This links selector 21 ↔ the network subsystem ↔ `daemon_context_unseal`.
- **Terminal status.** Mode 8 statuses reach the 96-byte discovery buffer, then the terminal `0x74c29d88` is published, and the XPC reply is sent with `status = -42023` and no `data` field.

### 6.6 Consolidated sequence

```mermaid
sequenceDiagram
    participant C as fairplayd caller
    participant H as daemon helpers
    participant F as IOKit.framework
    participant K as FairPlayIOKit (ucRunVersioned/provider)
    C->>C: malloc(32) object A, 16 B scratch, status helper
    C->>C: builder - 552 B buffer (mode, marker, span1, span2)
    C->>F: IOConnectCallStructMethod(conn, 21, B, 552, B, &552)
    F->>K: MIG 2865 (inline struct @44)
    K->>K: admit count ≤ 512, mode 2/5/8 preparation
    K->>K: workspace (MT19937 state, startup table), locks
    K->>K: finalizer - count=32, W0=0
    K-->>F: MIG 2965 (status @+0x224, count @+0x220)
    F-->>C: W0
    alt W0 != 0 or provider status != 0
        C->>C: cleanup - free(×2), error record, unlock, descriptor slot
    else success
        C->>H: reply helper 0x100436388 (span2 in place)
        H-->>C: 0x8b3dc651
        C->>C: decode via malloc(32) descriptor, retirement 0x100439874
        C->>C: u32 status → outer dispatch / VM output / XPC reply
    end
```

### 6.7 Error handling (x1)

```mermaid
flowchart TD
    E["selector-21 API error / provider error"] --> CL["cleanup 0x10022da00:<br/>heap record → save successor → clear → free"]
    CL --> Q{"successor != NULL?"}
    Q -->|"yes"| NX["next iteration / extra handling"]
    Q -->|"no"| UL["unlock (pthread_rwlock_unlock, lock from 0x1010afc20)"]
    UL --> SL["descriptor arena slot<br/>(89,600 B = 100 × 896 B)<br/>rewrite three 16 B fields"]
    SL --> Q2{"first u64 != 0?"}
    Q2 -->|"yes"| INV["CFMachPortInvalidate + CFRelease"]
    Q2 -->|"no"| REC
    INV --> REC["slot+0x370 → record"]
    REC --> Q3{"u32 +0x6c != 0?"}
    Q3 -->|"yes"| AUX["initialize auxiliary arena"]
```

Across all measured intervals the cached IOKit connection name does not change. The connection survives failed calls. Where it is closed has not been established.

---

## 7. Auxiliary arena and related registries (arm64e.x1)

| Structure | Parameters | Behavior |
|---|---|---|
| Arena header | 16 B, u32 counter at +0 | published in a global; on x1 there are two different globals, one for the header and one for the "cleanup" cell |
| Rows | 2,048 × 24 B; u32 marker, u64 key (+8), u64 payload (+16) | three-state markers: free → occupied → being retired |
| Growth | threshold: next counter > half the capacity | `0x100452b4c`: doubles to 4,096, migrates matching rows, `free`s the old table, publishes the new one; on a NULL allocation the old table is kept |
| Lookup `0x10046679c` | 40-byte descriptor | returns index, status, match flag (+32) |
| Publish `0x100651738` / retire `0x1004201d8` | same descriptor ABI | increments/decrements the counter based on the old marker; the payload of the first lookup goes to `free` |
| 48-byte records (global `0x1010b41e0`) | growth 48 → 96 B | appended under a write lock, value taken from the address of a 4-byte allocation |

```mermaid
stateDiagram-v2
    direction LR
    state "free" as Free
    state "occupied" as Occupied
    state "being retired" as Retiring
    [*] --> Free
    Free --> Occupied : publish 0x100651738 (counter +1)
    Occupied --> Retiring : retire 0x1004201d8
    Retiring --> Free : counter -1
    note right of Occupied
        Growth 0x100452b4c doubles 2,048 to 4,096 rows
        when the next counter exceeds half the capacity
    end note
```

All observed effects are local: no Mach messages and no IOKit/CF calls. The arena is an internal registry of per-operation state. Separately, the path of a stack-based producer object was traced on it: a read lock via `pthread_rwlock_rdlock`, and on a null pointer the same fallback lock as in the IOKit prologue. There is also a branch that samples the daemon image and writes the result back into the cell that supplied the address.

---

## 8. Network identity, discovery and the XPC reply

### 8.1 MAC address cache

```mermaid
flowchart TD
    F["0x1000040a8(out?)"] --> Q{"ready bit0 = 1?"}
    Q -->|"yes"| CP["copy 6 B from cache → return flag"]
    Q -->|"no"| MP["IOMainPort"]
    MP --> T1["en0 / mode1"]
    T1 -->|"fallback"| T2["en1 / mode0"]
    T2 -->|"fallback"| T3["en0 / mode0"]
    subgraph LOOK["0x10000425c"]
        L1["iterator → IOBuiltin filter"] --> L2["parent (IOService plane)"]
        L2 --> L3["IOMACAddress → CFDataGetBytes(0..6) → release"]
    end
    T1 --> L1
    T2 --> L1
    T3 --> L1
    L3 -->|"success"| OK["ready := 1, cache := 6 B"]
```

Write order: first the ready flag, then the data. If the MAC property is missing, no write occurs, so a zero status does not prove a fresh read. The cache supplies the hardware identity that goes into the network record.

### 8.2 Network record → discovery → XPC

```mermaid
sequenceDiagram
    participant N as Network path
    participant G as Network gate
    participant VM as Mach VM
    participant X as libxpc
    participant Cl as XPC client
    N->>N: network record (6 B payload, count@+0x1c, data@+0x20)
    N->>N: acquisition/cleanup adapters (same as IOKit) + pthread_once
    N->>G: arena-context cache (raw/encoded ref, 552 B seal/unseal)
    G->>N: client carrier (32 B client object)
    N->>VM: vm_allocate(4096) / 12 B serializer
    N->>N: 42 B record → 96 B discovery buffer
    N->>VM: release records, vm_deallocate, free(96)
    N->>N: terminal - clear out cells, raw status 0x74c29d88
    N->>X: xpc_dictionary_create_reply
    N->>X: set int64 "status" = -42023 (data setter skipped)
    X->>Cl: send reply (MOVE_SEND_ONCE name from the request)
    N->>X: release
```

- The network cleanup frees four optional pointers and converges on the same **shared status-publication block** as selector 21 and CoreKE op-10. These are three independent conditional sources of the same publication fields.
- On one variant of the network branch, `vm_allocate` receives an anomalous size (`0x8b3dd000`, resembling an undecoded marker). The report records this as an observation for the control fixtures; whether it occurs natively has not been established.
- The adapter's stack budget/offset returns to 0 on this path. This is a necessary condition for a correct return from the protected core.
- Per `xpc_dictionary_create_reply`, the reply goes to the `MOVE_SEND_ONCE` name from the request with msgh_id `0x20000000`. The archived trace shows only incoming messages with this ID after the service registrations.

```mermaid
flowchart LR
    S21["selector 21 status"] --> PUB["Shared status-publication block"]
    KE["CoreKE op-10 return path"] --> PUB
    NETC["Network cleanup"] --> PUB
    PUB --> VMO["12 B VM output<br/>(status in bytes 8–11 under mask)"]
```

---

## 9. MIG ingress and the protected operation core

### 9.1 MIG → operations

| MIG request | Operation (decoded) |
|---|---|
| 1000 / 1200 | `AD952088` |
| 1001 / 1201 | `8F7506EE` |
| 1002 / 1202 | `8799A4F1` |
| (auxiliary procedure `0x100A59BB4`) | `A70E6EB4` |

The pairs 1000/1200 etc. have different stubs, frames and wire contracts but share an operation. A protocol-version relationship is not asserted.

Each wrapper builds a protected record: the operation at P+12 and tag `0x6CF4` at P+8. Both fields are XOR-encoded with a key that depends on the record's address. The wrapper then enters the shared core `0x10061A2D0`.

```mermaid
flowchart LR
    subgraph MIGREQ["MIG requests"]
        R0["1000 / 1200"]
        R1["1001 / 1201"]
        R2["1002 / 1202"]
    end
    AUXP["auxiliary procedure 0x100A59BB4"]
    R0 --> O0["op AD952088"]
    R1 --> O1["op 8F7506EE"]
    R2 --> O2["op 8799A4F1"]
    AUXP --> O3["op A70E6EB4"]
    O0 --> REC["protected record<br/>op @P+12, tag 0x6CF4 @P+8<br/>(address-keyed XOR)"]
    O1 --> REC
    O2 --> REC
    REC --> CORE["shared core 0x10061A2D0"]
```

### 9.2 Operation heads and handover

The operation heads read a borrowed record:

| Operation | What it reads | Min. size |
|---|---|---|
| `8799A4F1` | u32/u64 up to +0x28 | 48 B |
| `8F7506EE` | u32 and u64 | 16 B |

What the operations do after copying the input:

- **`AD952088`:** copies 32 B from B+8 and builds a 128-byte record. Its fields are additively/multiplicatively encoded derivatives of the input. It then calls the private entry point `0x1004D4268`. The former phase flows into the scalar at +0x58 via a bijective transformation.
- **`A70E6EB4`:** checks the three pointers B+0, B+0x38, B+0x40 for NULL (any NULL yields `0x74c29d88`). Otherwise it performs a triple copy and builds a 40-byte record for `0x10046EF4C`.

The reports emphasize stack-slot "epochs": the same frame address carries different entities in different phases (tag → index → pointer). Carrying meaning across phases requires separate verification.

### 9.3 Input wire format and the record tree

The outer parser `0x1006997a4` parses a TLV stream.

- **Header:** 10 B = BE32 identifier, BE16 type, BE32 payload length.
- **Types:** exactly three are accepted — u32 scalar, u64 scalar and span (byte string). All other types go to an error.
- **Bounds:** `end = off + 10 + len ≤ N` is checked without overflow. The cursor advances up to the constructor's result.
- **Storage:** records are placed in a 16-byte container — the "first child" C0 at OBJ+0.
- **Keys:** the first operation after C0 is published looks up the key with decoded wire-ID `0x5c241ab2`. A missing key leads to an optional discriminator. The record found must be a span of suitable length, and the next helper requires `mode == 1`. This is the entry into mode-1.

```mermaid
flowchart TD
    IN["TLV input stream"] --> HDR["10 B header:<br/>BE32 identifier, BE16 type, BE32 length"]
    HDR --> BND{"off + 10 + len ≤ N?"}
    BND -->|"no"| ERR["error"]
    BND -->|"yes"| TY{"type"}
    TY -->|"u32 / u64 / span"| C0["store in 16 B container<br/>first child C0 at OBJ+0"]
    TY -->|"other"| ERR
    C0 --> KEY{"key 0x5c241ab2 present?"}
    KEY -->|"no"| DISC["optional discriminator"]
    KEY -->|"yes"| SPAN["span of suitable length,<br/>next helper requires mode == 1"]
    SPAN --> M1["mode-1"]
```

Internal record buffers are stored under **address-indexed XOR masking**: the mask depends only on the byte's address, with 7 rotate/add/XOR rounds from a shared seed. The producer writes `B XOR m(A)`, and the serializer removes the mask. The list serializer (`0x1006bc13c`):

1. measures the linked list;
2. allocates a buffer rounded to a multiple of 16 bytes via `_malloc`;
3. transfers node bytes with the mask applied;
4. appends a 10-byte record and padding;
5. publishes the pointer and the encoded length.

Packed words and half-words (`packed_words`/`packed_halves`) are "bit count + scalar" fields in digest records. The field layout is partially recovered.

### 9.4 Constructor payload

The constructor holds a 2,184-byte payload: a 24 B header and 30 slots of 72 B. The payload alternates between sealed and unsealed storage: the raw pointer is published after inversion, the encoded one after resealing. Reactivation resets the 30 slots and reaches `malloc(74)`. A separate "payload mix"/generated-stream path produces a 32-byte output, repeated state refills and a copy into the caller's arena.

```mermaid
stateDiagram-v2
    direction LR
    state "sealed (encoded pointer published)" as Sealed
    state "unsealed (raw pointer published)" as Unsealed
    state "reactivated (30 slots reset, malloc(74))" as Reactivated
    [*] --> Sealed
    Sealed --> Unsealed : inversion
    Unsealed --> Sealed : reseal
    Unsealed --> Reactivated : reactivation
    Reactivated --> Sealed
```

---

## 10. Mode `0x471C` object registry

```mermaid
flowchart TD
    C["caller 0x10039C894 → cursor adapter → entry 0x100A59BB4"] --> LK{"lock cell 0x1010C67C0 NULL?"}
    LK -->|"yes"| LZ["malloc(200) + pthread_rwlock_init (lazy creation)"]
    LK -->|"no"| AQ
    LZ --> AQ["acquire (once + wrlock)"]
    AQ --> CN{"counter u32 0x1010C67D0 == 0?"}
    CN -->|"yes"| EMP["result 0x74C29F00 (empty)"]
    CN -->|"no"| KS["key search 0x8BF64C"]
    EMP --> CU["cleanup (once + unlock)"]
    KS --> CU
    CU --> RES["result into input+16 → free(8 B input owner)"]
```

| Phase | What happens |
|---|---|
| **Creation** | A byte marker dispatches: 1 → `malloc(872)`, 0 → lazy rwlock check. Then a 48-byte scratch derived from address/cache, a second `malloc(48)`, encoded field groups, PRNG draws of 587 B and 16 B, a copy of the input, `gettimeofday` (twice, "clock"). Lookup through a callback over 64 keys and a separate 36-byte cache |
| **Deletion** | Search by key (tag32 → key64/header32 → record) and by matching the object's u32 header along the chain (next at +0x360). Unlink from the head or middle, `free` of the buffers at +0x310 and +0xD8, byte-wise wiping of the 872 B with a deterministic pattern, `free`, clearing of the 16-byte key record, counter decrement. Result: `0x8B3DC651` (success) or `0x74C29F00` (chain exhausted) |
| **Output dispatcher** | Based on an auxiliary u32 (all 2^32 values provably partitioned) selects one of five paths for storing the caller's record, otherwise the common result |

```mermaid
stateDiagram-v2
    direction LR
    state "malloc(872)" as Allocated
    state "initialized (scratch, PRNG draws, input copy, clock)" as Initialized
    state "unlinked from chain" as Unlinked
    state "872 B wiped, freed" as Wiped
    [*] --> Allocated : marker = 1
    Allocated --> Initialized
    Initialized --> Unlinked : key / header match
    Unlinked --> Wiped : free +0x310, +0xD8
    Wiped --> [*] : counter -1, 0x8B3DC651
    note right of Initialized
        Registry publication between creation and
        deletion is not continuously closed
    end note
```

The matching 872 B sizes of the allocation and the wipe do not, on their own, prove the object's identity. The path "creation → publication in the registry → deletion" is not continuously closed.

---

## 11. Mode-1: the protected compute core

The largest cluster (~45 reports) is a step-by-step recovery of a single obfuscated computation.

### 11.1 Entry and ABI

- Helper `0x100729920` builds a 48-byte private request from C0 fields, `SRC = OBJ+0x18`, LOCAL (a reserved 32-byte record) and encoded mode/size/parameters.
- The encoding key is derived from the record's address. Equivalence is proven for 4-byte alignment; without alignment, a SAT counterexample was found.
- Adapter `0x100d03348` calls the core `0x100cf0194` and returns an **SP delta**. A correct return requires a delta of 0, and this is proven under the listed premises via an audit of all 3,754 store sites in the core.
- The core's first predicate: a NULL source or a 32 B size leads to processing; otherwise it returns immediately.

### 11.2 Computation structure (architectural)

| Stage | What was established |
|---|---|
| Encoded arithmetic | The core builds 256-entry tables on the stack: sum mod 16, carry, XOR, digit encoder and decoder. Inputs and outputs pass through independent permutations of 16 values. The result is 4-bit arithmetic in an encoded representation (white-box style). The tables are proven to implement the cyclic group of order 16 under a fixed symbol relabeling |
| Permutations and banks | State-dependent 16-cell permutations, inverse banks, resets; 800–832 table cells persist between stages |
| Input absorption | Two 64-byte "planes" U/V: `U XOR V XOR const` equals the record prefix padded with zeros. Long inputs are absorbed in 64 B blocks (floor(COUNT/64) full blocks + COUNT mod 64 bytes) |
| Word schedule | 4 streams of 16 words are expanded to 64 words over 48 iterations. The **exact SHA-224/SHA-256 small-sigma functions** (σ0/σ1) are proven in XOR representation. Words are scattered across a 280-slot representation with permutation 227 mod 280 |
| Rounds | A 64-round consumer: per round, one word from each stream plus words from a 128/192-word bank in the image (analogous to the K constants) |
| Second phase | A repeated (secondary) expansion and 64 rounds parameterized by state; a parity-dependent re-entry |
| Result | Flag 1: 32 B in LOCAL and raw `0x8b3dc651` in REQUEST+0. Flag 0: two 32-byte private views and a transition to importing the "even" 32-byte case (second iteration) |
| Output check | The caller requires the decoded span length of the first key to be 32 B and compares LOCAL byte-wise with the address-decoded span. On mismatch it may zero LOCAL and retry with the alternate source `OBJ+0x38/0x5c` instead of `OBJ+0x18/0x58` |

```mermaid
flowchart TD
    REQ["0x100729920: 48 B private request<br/>(C0 fields, SRC = OBJ+0x18, LOCAL)"] --> AD["adapter 0x100d03348 (SP delta must be 0)"]
    AD --> CORE["core 0x100cf0194"]
    CORE --> P{"NULL source or size 32 B?"}
    P -->|"no"| RET["immediate return"]
    P -->|"yes"| TAB["encoded 4-bit arithmetic tables<br/>(mod-16 sum, carry, XOR, digit codecs)"]
    TAB --> ABS["input absorption: U/V planes, 64 B blocks"]
    ABS --> SCH["word schedule: 4 × 16 → 64 words<br/>SHA-256 σ0/σ1"]
    SCH --> RND["64 rounds (K-like bank in image)"]
    RND --> SEC["secondary expansion + 64 rounds,<br/>parity-dependent re-entry"]
    SEC --> RES["32 B result in LOCAL, 0x8b3dc651"]
    RES --> CHK{"LOCAL == decoded span of first key?"}
    CHK -->|"yes"| OK["verified"]
    CHK -->|"no"| ALT["zero LOCAL, retry with OBJ+0x38/0x5c"]
    ALT --> REQ
```

Mode-1 bottom line: this is an obfuscated SHA-2-family compression (probably a two-pass, HMAC-like structure). The output is a 32-byte digest that is compared against an expected value from the input TLV record, i.e. a message integrity or authenticity check. The reports themselves are cautious: "whole algorithm identity" is not proven; individual components are.

### 11.3 Limb arithmetic

`0x100434798` converts 2–6 bytes into one or two 32-bit encoded limbs, trims high zero limbs and writes the count into the big-integer header. The wrapper `0x100addb58` (separate exit) branches after the arithmetic on the bit length of the result into two record formats. Five call sites assemble its record from an FP-relative area. The byte-import route is linked only conditionally to 345- and 268-byte copies from `__TEXT,__const` and to the network-identity record (SP+0x998). This is big-integer infrastructure. In neighboring reports (outside this group) it belongs to the `rpc502` RSA path.

---

## 12. Methodology (brief)

| Method | How it was applied |
|---|---|
| IDA (read-only IDB) | Entry points, comparing IDB bytes with the original, function starts. In some reports a fresh IDA read was unavailable, and this is noted |
| Chained fixups decoding (format 12) | Resolution of every `BLRAA/BRAA`: IA key, discriminator, address diversity. Hardware PAC verification is explicitly out of scope |
| Offline replay of original instructions (Unicorn/Capstone) | Continuous "same-frame" replays from the startup path to the selector 21 sites. A memory-write log and a guard against model writes prove the provenance of values. Imports are stopped before the call, with explicit return models |
| Source-model kext | Daemon records are run through the pinned FairPlayIOKit with explicitly unknown inputs and models for `_IOLockAlloc`, `_IOFreeData`, etc. |
| SMT (Z3) | Universal proofs: record-key codecs, partitions of the status space (all 2^32), table index bounds, SHA-sigma identities, zero stack delta. SAT counterexamples mark the limits of applicability (for example, unaligned addresses) |
| Traces | The archived `annotated-strace` (service registrations, ID `0x20000000`) and a trace of a failed Open on arm64e. There is no native selector 21 exchange |
| Auditors | Each report comes with a reproducible `triage_evidence/audit_*.py` / `validate_*.py`, an assumption register and falsification probes |

---

## 13. Open questions and uncertainties

1. **The native selector 21 exchange was not observed.** The archived trace contains neither a successful Open nor a corresponding 2865/2965 pair. All daemon ↔ kext links are compositions of replays.
2. **Path continuity.** Many chains are assembled from separate intervals with shared premises: SP matching when the service-header slot is reloaded, stack slots surviving across epochs, the transition registration → refill → selector 21 caller (the conditional edge at `0x100208848` was not observed).
3. **504 of the 552 request bytes** have no established origin. It is unknown which of them the kext reads.
4. **IOKit connection ownership.** Where the cached connection name is closed, and who owns it after errors.
5. **Span semantics.** How the contents of the kext's two workspace spans relate to native delivery. What consumes the scalar token after the reply transformation.
6. **Mode-1.** Full algorithm identity, native reachability, the core's budget history for the full 32-byte path, the link to a specific transactional exchange.
7. **Mode 0x471C.** The native caller, the object type, registry publication, the link between creation and deletion.
8. **Network.** The origin of carrier fields and XPC events/peers. The real value of the `vm_allocate` size in the anomalous branch. Whether a network exchange with FairPlayIOKit exists.
9. **arm64e vs arm64e.x1.** The slices differ in layout and encodings. Transferring conclusions between them requires separate verification.
10. **ADID.** A match with the current provider is not confirmed (the historical pin check failed).

---

## 14. Relationships with other subsystems

- **FairPlayIOKit (kext):** `ucRunVersioned`, provider initializer (`_IOLockAlloc`, 512 B startup table), core constructor (MT19937, calendar time), modes 2/5/8, finalizer. Selectors 22/23 (version/capabilities), 26 (separate sites).
- **IOKit.framework / MIG:** 2865/2965, `IOMainPort`, the matching dictionary (archived_iokit_matching_dictionary), discovery on 26C5047e.
- **CoreKE:** shared VM-status writer and status-publication block (operation 10).
- **adid:** `com.apple.adid.midchanged*` notifications.
- **XPC clients:** reply via `xpc_dictionary_create_reply`, fields `status`/`data`.
- **Mach services:** `com.apple.fpsd`, `com.apple.fairplayd`.
- **RSA/limb path (rpc502):** shared address-keyed record algebra and limb arithmetic.
- **context_unseal / generated_stream / digest_record_structure / pidpath_consumer:** neighboring reports outside the group, referenced by the network and payload clusters.

```mermaid
flowchart LR
    FPD["fairplayd"]
    KEXT["FairPlayIOKit (kext)<br/>selectors 21/22/23/26"]
    IOK["IOKit.framework / MIG 2865/2965"]
    KE["CoreKE (op 10, shared status block)"]
    ADID["adid (midchanged notifications)"]
    XPC["XPC clients (status/data)"]
    MACH["Mach services<br/>com.apple.fpsd, com.apple.fairplayd"]
    RSA["RSA / limb path (rpc502)"]
    FPD --> IOK --> KEXT
    FPD --- KE
    ADID -->|"notifications"| FPD
    FPD -->|"reply"| XPC
    MACH --> FPD
    FPD --- RSA
```

---

## Sources

**IOKit initialization and cache (arm64e.x1 and arm64e)**
daemon_iokit_sync_report.md, daemon_iokit_target_partition_report.md, daemon_iokit_x1_initializer_report.md, daemon_iokit_x1_initializer_caller_report.md, daemon_iokit_x1_matching_report.md, daemon_iokit_x1_open_report.md, daemon_iokit_x1_metadata_report.md, daemon_iokit_x1_cache_report.md, daemon_iokit_x1_prepare_report.md, daemon_iokit_x1_unlock_report.md, daemon_iokit_x1_phase_report.md, daemon_iokit_x1_startup_phase_report.md, daemon_iokit_x1_startup_inputs_report.md, daemon_iokit_x1_self_image_report.md, daemon_metadata_selector21_report.md, daemon_iokit_startup_registration_bridge_report.md

**Selector 21 — startup path and request preparation**
daemon_iokit_selector21_startup_cache_report.md, daemon_iokit_selector21_startup_callback_report.md, daemon_iokit_selector21_startup_predecessor_report.md, daemon_iokit_selector21_startup_status_report.md, daemon_iokit_selector21_startup_emitter_report.md, daemon_iokit_selector21_startup_emitter_return_report.md, daemon_iokit_selector21_startup_object_gate_report.md, daemon_iokit_selector21_startup_overlap_report.md, daemon_iokit_selector21_startup_helper_report.md, daemon_iokit_selector21_startup_helper_return_report.md, daemon_iokit_selector21_startup_request_report.md, daemon_iokit_selector21_setup_report.md, daemon_iokit_selector21_pair_origin_report.md, daemon_iokit_selector21_pair_dispatch_report.md, daemon_iokit_selector21_predecessor_report.md, daemon_iokit_selector21_scratch_report.md, daemon_iokit_selector21_status_preserving_report.md, daemon_iokit_selector21_status_capacity_report.md, daemon_iokit_selector21_status_continuation_report.md, daemon_iokit_selector21_status_helper_report.md, daemon_iokit_selector21_status_request_report.md, daemon_iokit_selector21_object_status_report.md, daemon_iokit_selector21_initializer_warm_join_report.md, daemon_nested_helper_processing_report.md

**Selector 21 — reply, retirement, outer dispatch**
daemon_iokit_selector21_initializer_success_report.md, daemon_iokit_selector21_initializer_vm_output_report.md, daemon_iokit_selector21_reply_helper_report.md, daemon_iokit_selector21_reply_mask_report.md, daemon_iokit_selector21_reply_completion_report.md, daemon_iokit_selector21_reply_match_report.md, daemon_iokit_selector21_reply_retirement_report.md, daemon_iokit_selector21_status_reply_report.md, daemon_iokit_selector21_token_block_flow_report.md, daemon_iokit_selector21_seed_return_report.md, daemon_iokit_selector21_outer_dispatch_report.md, daemon_iokit_selector21_outer_header_report.md, daemon_iokit_selector21_outer_phase_report.md, daemon_iokit_x1_selector21_handoff_report.md, daemon_iokit_x1_selector21_reply_report.md, daemon_iokit_x1_selector21_error_record_report.md, daemon_iokit_x1_selector21_error_exit_report.md

**Selector 21 — kext side**
daemon_kext_selector21_mode2_record_handoff_report.md, daemon_kext_selector21_initializer_inner_report.md, daemon_kext_selector21_initializer_lock_report.md, daemon_kext_selector21_initializer_release_report.md, daemon_kext_selector21_initializer_dispatch_report.md, daemon_kext_selector21_initializer_finalizer_report.md, daemon_kext_selector21_scalar_handoff_report.md, daemon_kext_selector21_first_span_report.md, daemon_kext_selector21_mode8_input_report.md, daemon_kext_selector21_mode8_preparation_state_report.md, daemon_kext_selector21_mode8_startup_table_report.md, daemon_kext_selector21_mode8_validated_allocation_report.md, daemon_kext_selector21_mode8_loop_exit_report.md, daemon_kext_selector21_mode8_release_report.md, daemon_kext_selector21_mode8_post_release_report.md, daemon_kext_selector21_mode8_span_handoff_report.md, daemon_kext_selector21_mode8_core_return_report.md, daemon_kext_selector21_mode8_reply_handoff_report.md, daemon_kext_selector21_mode8_reply_retirement_report.md, daemon_kext_selector21_mode8_alternate_retirement_report.md, daemon_kext_selector21_mode8_cache_hit_report.md, daemon_kext_selector21_mode8_cache_round_trip_report.md, daemon_kext_selector21_mode8_discovery_status_report.md

**Descriptor arenas and auxiliary registries (x1)**
daemon_iokit_x1_descriptor_arena_report.md, daemon_iokit_x1_descriptor_retirement_report.md, daemon_iokit_x1_descriptor_tail_report.md, daemon_iokit_x1_auxiliary_arena_lookup_report.md, daemon_iokit_x1_auxiliary_continuation_report.md, daemon_iokit_x1_auxiliary_growth_gate_report.md, daemon_iokit_x1_auxiliary_growth_report.md, daemon_iokit_x1_auxiliary_header_source_report.md, daemon_iokit_x1_auxiliary_lookup_flag_report.md, daemon_iokit_x1_auxiliary_null_cleanup_report.md, daemon_iokit_x1_auxiliary_null_record_report.md, daemon_iokit_x1_auxiliary_payload_allocation_report.md, daemon_iokit_x1_auxiliary_payload_cleanup_report.md, daemon_iokit_x1_auxiliary_payload_mismatch_cleanup_report.md, daemon_iokit_x1_auxiliary_payload_source_report.md, daemon_iokit_x1_auxiliary_producer_call_report.md, daemon_iokit_x1_auxiliary_producer_entry_report.md, daemon_iokit_x1_auxiliary_publication_callers_report.md, daemon_iokit_x1_auxiliary_read_lock_report.md, daemon_iokit_x1_auxiliary_record_growth_report.md, daemon_iokit_x1_auxiliary_record_population_report.md, daemon_iokit_x1_auxiliary_row_publication_report.md, daemon_iokit_x1_auxiliary_row_retirement_report.md, daemon_iokit_x1_auxiliary_self_image_writeback_report.md, daemon_iokit_x1_auxiliary_state_cycle_report.md, daemon_iokit_x1_auxiliary_state_flow_report.md, daemon_iokit_x1_auxiliary_state_startup_report.md

**Network, discovery, XPC**
daemon_network_identity_report.md, daemon_network_record_report.md, daemon_network_gate_report.md, daemon_network_second_sync_report.md, daemon_network_cleanup_report.md, daemon_network_shared_status_report.md, daemon_network_client_carrier_report.md, daemon_network_vm_boundary_report.md, daemon_network_discovery_terminal_report.md, daemon_network_return_budget_report.md, daemon_network_xpc_reply_report.md

**Registration and notifications**
daemon_notification_registration_report.md, daemon_notification_failure_report.md

**MIG ingress, wire format, serialization**
daemon_operation_heads_report.md, daemon_mig_handover_report.md, daemon_outer_record_ingress_report.md, daemon_outer_first_key_report.md, daemon_list_output_report.md, daemon_payload_codec_report.md, daemon_payload_count_flow_report.md, daemon_payload_mix_report.md, daemon_payload_reactivation_report.md, daemon_packed_words_report.md, daemon_packed_halves_report.md, daemon_output_publication_report.md

**Mode 0x471C object registry**
daemon_object_creation_report.md, daemon_object_initialization_report.md, daemon_object_clock_report.md, daemon_object_consumers_report.md, daemon_mode471c_lifecycle_report.md, daemon_output_base_report.md

**Mode-1 (protected core)**
daemon_mode_one_adapter_report.md, daemon_mode_one_budget_store_audit_report.md, daemon_mode_one_computed_store_footprints_report.md, daemon_mode_one_source_passes_report.md, daemon_mode_one_scatter_report.md, daemon_mode_one_inverse_tables_report.md, daemon_mode_one_carry_table_report.md, daemon_mode_one_digit_maps_report.md, daemon_mode_one_encoded_addition_report.md, daemon_mode_one_nibble_operation_suite_report.md, daemon_mode_one_post_table_passes_report.md, daemon_mode_one_bank_combine_report.md, daemon_mode_one_word_mix_report.md, daemon_mode_one_state_materialization_report.md, daemon_mode_one_source_absorption_report.md, daemon_mode_one_plane_consumer_report.md, daemon_mode_one_word_schedule_report.md, daemon_mode_one_lookup_bounds_report.md, daemon_mode_one_lookup_roles_report.md, daemon_mode_one_word_rounds_report.md, daemon_mode_one_phase_handoff_report.md, daemon_mode_one_second_phase_handoff_report.md, daemon_mode_one_record_scan_report.md, daemon_mode_one_record_passes_report.md, daemon_mode_one_record_permutation_report.md, daemon_mode_one_record_adder_report.md, daemon_mode_one_record_codecs_report.md, daemon_mode_one_record_rescan_report.md, daemon_mode_one_record_join_report.md, daemon_mode_one_record_input_planes_report.md, daemon_mode_one_record_long_planes_report.md, daemon_mode_one_record_long_prefix_report.md, daemon_mode_one_record_word_gather_report.md, daemon_mode_one_record_word_extension_report.md, daemon_mode_one_record_rounds_report.md, daemon_mode_one_record_reentry_report.md, daemon_mode_one_record_checkpoint_report.md, daemon_mode_one_workspace_passes_report.md, daemon_mode_one_workspace_state_install_report.md, daemon_mode_one_parity_state_adapters_report.md, daemon_mode_one_word_xor_plane_refresh_report.md, daemon_mode_one_secondary_word_import_report.md, daemon_mode_one_secondary_word_extension_report.md, daemon_mode_one_secondary_rounds_report.md, daemon_mode_one_secondary_reentry_report.md, daemon_mode_one_even_view_import_report.md, daemon_mode_one_result_publication_report.md, daemon_mode_one_output_verification_report.md

**Limb arithmetic**
daemon_limb_header_import_report.md, daemon_limb_import_byte_predecessor_report.md, daemon_limb_import_copied_table_report.md, daemon_limb_import_dispatch_origins_report.md, daemon_limb_import_frame_alias_report.md, daemon_limb_import_frame_producers_report.md, daemon_limb_import_frame_setup_route_report.md, daemon_limb_import_predecessor_report.md, daemon_limb_import_record_byte_source_report.md, daemon_limb_import_record_origin_report.md, daemon_limb_import_setup_successors_report.md, daemon_limb_wrapper_callers_report.md, daemon_limb_wrapper_interfaces_report.md

# fairplayd internals: initialization, client admission, the core dispatcher and the channel to FairPlayIOKit

`fairplayd` is the FairPlay user-space daemon on macOS/iOS. Client XPC/MIG requests (Apple TV/Music, the Arcade subscription, RPC 502, etc.) pass through it to the protected "core" and from there to the kext `FairPlayIOKit` (`com_apple_driver_FairPlayIOKit`). This group of reports (164 `daemon_*` files) reconstructs the internal mechanics of a single pinned image, `fairplayd.arm64e` (thin arm64e slice, SHA-256 `4ffe3ea1…6ffb63e`): process startup and the run loop, synchronization and the "sealed" context, client entitlement checks, the shared operation dispatcher, the record serializer (a TLV-like format), device identifier computation, an embedded white-box AES block, the `com.apple.adid` (CoreADI) client and, the largest part, the path that discovers/opens FairPlayIOKit and invokes IOKit selector 21.
The code is heavily obfuscated (encoded status words, pointers re-encoded through their own address, jump tables with PAC diversification), so almost every conclusion is obtained as a "conditional source contract": proven locally, but without confirmed end-to-end native execution.

---

## 1. Methodology and confidence level (shared by the whole group)

Before reading the conclusions, it is important to understand *what kind* of knowledge this is. The reports use the same evidence ladder:

| Level | What it is | How it is used |
| --- | --- | --- |
| IDA static analysis | Read-only IDB, cross-checking "live" IDB windows against the bytes of the original file, chained fixups (format 12 rebase/bind), decoding PAC discriminators (IA, address diversity) | Binding call site → import/target, census of call sites |
| "Source contract" | A fragment of original instructions executed in a private CPU model (A64) with explicitly declared inputs; imports replaced by "summary" models | Main tool: yields behavior "under condition P" |
| SMT/bit-vector proofs | Z3: "source proof pairs", UNSAT obligations, exhaustive checks of 256-entry byte-bank tables, universal equalities over all u32/u64 | Turn sampled runs into "for all values" statements |
| Independent A64 replays | A second executor repeats each path and compares registers/memory | Guards against errors in the first emulator |
| Historical RAX trace | `rax-user` whole-process emulation: an annotated strace with Mach messages (2862/2962 — `IOServiceOpen`, 2865/2965 — method call) | The only end-to-end run; there, the FairPlayIOKit open failed with `kIOReturnBadArgument` |
| Live host observations | `ioreg` snapshot of the IOService registry, comparison of the installed binary against the pinned one | Confirms that the real `fairplayd` is attached to FairPlayIOKit |

Almost every report contains an **assumption register** (premise IDs of the form `XX-A1…`), "falsification probes" and a "bounded continuation" — a list of next steps. The typical wording of the conclusion is: "established conditionally; native reachability, the epoch (frame continuity from initializer to caller) and daemon↔kext pairing are unknown".

Two technical obfuscator techniques run through all the reports:

* **Encoded status.** "Success" inside the daemon is represented not by zero but by an XOR-encoded word (`0x8b3dc651` decodes to 0); the "generic error" is its complement `0x74c29d88`. Almost every ok/fail branch is a comparison against this word. Negative FairPlay codes (range −42001…−49998, e.g. `0xffff5028`, `0xffff5035`, `0xffff5037`) are normalized by a separate adapter.
* **Phase dispatch.** Functions are split into blocks; transitions go through slot tables keyed by a "phase" (`0x6cf4`, `0x471C`, `0xb306`, `0x5784`, etc.) with PAC-signed targets. So most of the work is reconstructing *which* block actually follows which for a given phase.

---

## 2. Components and external dependencies

| Component / object | Role in this part of the system | Key reports |
| --- | --- | --- |
| `fairplayd` (arm64e) | The daemon; main object of study | all |
| CoreFoundation run loop, `CFFileDescriptor` | Main loop, receiving SIGTERM/process events via kqueue | `descriptor_source`, `cf_descriptor_bridge` |
| Daemon Mach/XPC services (five registrations, incl. `com.apple.fairplayd`) | Entry point for client requests (MIG handlers, XPC replies `status`/`data`) | `core_dispatch`, `iokit_selector21_discovery_xpc`, `entitlement_*` |
| Security.framework (`SecTaskCreateWithAuditToken`, `SecTaskCopyValueForEntitlement`) | Checking client entitlements by audit token | `entitlement_result`, `entitlement_flow`, `boolean_chain` |
| libbsm / `proc_pidpath` | Extracting the client PID and path from the audit token | `audit_scratch`, `clock_to_pid` |
| MobileGestalt, CF (`CFStringCreateWithFormat`) | Hardware properties (incl. `UniqueChipID`) for the identity string | `cache36`, `identity_cache` |
| Embedded SHA-1 (encoded) | Hash of the identity string, 36 B cache | `digest_*`, `compression_frame`, `cache_publication` |
| Embedded white-box AES-128 block | Block encryption of record fragments | `core_lookup`, `core_affine`, `core_rounds`, `core_cipher`, `block_staging` |
| MT19937 + `arc4random` + `gettimeofday` | Internal byte-stream generator | `entropy_return`, `clock_record`, `generated_stream` |
| `com.apple.adid` (CoreADI) | XPC request for an OTP-like operation; legacy Mach 1200/1300 fallback | `adid_*`, `environment_outputs` |
| libnotify (`notify_check`) | Three invalidator tokens (V1, V1.5, V3) | `environment_outputs` |
| CoreKE (exports, "operation 10") | Internal key-exchange library, called on the discovery path | `coreke_*` |
| IOKit: `IOServiceMatching`, `IOServiceGetMatchingServices`, `IOIteratorNext`, `IOServiceOpen`, `IOConnectCallStructMethod` | Discovery of and calls into FairPlayIOKit | `iokit_*`, `class_*` |
| `com_apple_driver_FairPlayIOKit` (kext) | Provider; selectors 21, 22, 23, 26 and others | `iokit_class`, `iokit_census`, `iokit_native_registry` |
| `/var/db/fpsd/SC Info` | Path to the state directory, built inside the context | `context_lock_use`, `saved_base_statefile` (references) |

```mermaid
flowchart LR
  subgraph Clients["Clients"]
    C1["Apple TV / Music, Arcade, RPC 502"]
  end
  subgraph Daemon["fairplayd (arm64e)"]
    SVC["Mach/XPC services (5 registrations)"]
    ADM["Admission: SecTask + libbsm"]
    DSP["Core dispatcher"]
    REC["Record serializer"]
    CRY["Embedded crypto: SHA-1, WB-AES, MT19937"]
    DISC["FairPlayIOKit discovery"]
  end
  subgraph Sys["System frameworks and services"]
    SEC["Security.framework"]
    MG["MobileGestalt"]
    NTF["libnotify"]
    ADI["com.apple.adid (CoreADI)"]
    KE["CoreKE (op 10)"]
  end
  KEXT["com_apple_driver_FairPlayIOKit (kext)"]
  C1 --> SVC --> ADM --> DSP
  ADM --> SEC
  DSP --> REC --> CRY
  CRY --> MG
  DSP --> ADI
  ADI --> NTF
  DSP --> DISC
  DISC --> KE
  DISC -->|"IOKit selectors 21/22/23/26"| KEXT
```

---

## 3. Process lifecycle: startup, run loop, shutdown

### 3.1 Start callback and the first arena

The start callback `0x10045053C` builds the root frame (frame roots), which the rwlock creator and its continuation then use. The `frame_entry`, `arena_entry` and `arena_storage` reports show:

1. Two "uninitialized" frame reads are **dead loads** (the register is overwritten before use; proven by liveness certificates for arbitrary 64-bit values).
2. The first major call is `malloc(90000)`: this is the **arena**, the daemon's own allocator.
3. After return: a partial arena descriptor in a global cell, 48 B of metadata, mutual "block ↔ descriptor+48" links, and a readiness byte published as 1.
4. A readiness/flag control word splits the path (0/1 → one block; ≥2 → another); its native writer is unknown.

```mermaid
flowchart TD
  S["start callback"] --> M["malloc(90000)"]
  M --> H["arena H"]
  H --> D["descriptor D: head/sentinel (D+48), accounting"]
  H --> R["readiness byte := 1"]
  H --> CW{"control word"}
  CW -->|"0 or 1"| B1["init branch A"]
  CW -->|"2 or more"| B2["init branch B"]
```

### 3.2 The arena allocator

`arena_list`, `arena_split`, `arena_consumer` and `arena_lifetime` reconstruct a **linked block allocator**: selection from the list (head vs. sentinel), block splitting (e.g. an 88 B reservation → a 64 B payload at offset +24), updating boundary words, accounting in the descriptor, restoring the shared gate. With an empty list it falls back to the system `malloc(5000)`. Freeing coalesces neighboring blocks and restores metadata; with the global flag at zero, no write into the arena is performed at all. Among other things, the "issuer name" passes through the arena — an encoded literal compared against an expected value.

### 3.3 The self-`__TEXT` window

`global_state`: two global variables initially hold the start and size of the daemon's **own `__TEXT,__text` section**; then a 411-instruction block selects a 32 KiB window inside it (32 possible offsets, depending on 5 bits of an internal value) and replaces the globals with an encoded address/mask. Later this window is read by record codecs and context transforms (`callback_revisit`, `cache_publication`). The purpose is probably to bind computations to code integrity; the reports state explicitly that a link to integrity checks is **not established**.

### 3.4 Generator: MT19937 and the byte stream

`entropy_return` → `clock_record` → `generated_stream` → `buffer_consumer`:

* After `arc4random` the daemon fills 624 u32 words — the recurrence matches **MT19937 seeding** (checked against the libc++ source).
* Then `gettimeofday` plus two more `arc4random` calls form a 16-byte private record `[rand3, usec, low32(sec), rand2]`, which is mixed into the state.
* The generator emits 32-byte streams (each new word is a full "twist" of 624 words), which are copied into arena objects.
* A separate loop performs 128 XOR updates of a 512-byte buffer and publishes it in a global cell as a mask/cache for the codecs.

### 3.5 Run loop, signals and shutdown

`descriptor_source` and `cf_descriptor_bridge` cover the top level:

```mermaid
flowchart TD
  I["init"] --> K["kqueue()"]
  K --> SG["signal(SIGTERM, SIG_IGN)"]
  SG --> KE["kevent(EVFILT_SIGNAL 15)"]
  KE --> FD["CFFileDescriptorCreate(callback 0x10044f23c)"]
  FD --> EN["CFFileDescriptorEnableCallBacks(read)"]
  EN --> RS["CFRunLoopAddSource(main, default)"]
  RS --> CB["callback: kevent()"]
  CB -->|"signal 15"| INV["invalidate first Mach-service CF object"]
  INV --> SH["shared-context handling"]
  SH --> ID["invalidate descriptor"]
  ID --> STP["CFRunLoopStop(GetMain)"]
  CB -->|"process event"| RE["re-enable callbacks, context handling"]
  RE --> CB
```

The original CF code was executed together with the daemon callback in a single private memory epoch: `CFRunLoopStop`, with a non-null current mode, sets the stop byte and calls WakeUp → `mach_msg`. In other words, a clean exit on SIGTERM is a normal path of the daemon.

---

## 4. Synchronization and the "sealed" context

### 4.1 Cached rwlocks

A pattern repeated throughout the daemon (`class_lock_gate`, `class_lock_release`, `descriptor_producers`, `descriptor_readers`):

```mermaid
flowchart LR
  G["getter(cell)"] -->|"cold"| DO["dispatch_once"]
  DO --> MA["malloc(200)"]
  MA --> RI["pthread_rwlock_init"]
  RI --> PUB["publish pointer"]
  G -->|"warm"| CP["read cached pointer"]
  PUB --> CHK{"ptr NULL?"}
  CP --> CHK
  CHK -->|"no"| WL["wrlock(ptr)"]
  WL --> CS["critical section"]
  CS --> UL["unlock(getter(cell))"]
  CHK -->|"yes"| BAD["status 0x74c29d88, operation skipped"]
```

An important detail: the lock adapter records "success" **regardless** of the return code of `pthread_rwlock_wrlock`. Separate cached locks guard: FairPlayIOKit discovery, the global descriptor `G`, and the network control cell.

### 4.2 The global descriptor and the 552-byte context

`context_lock`, `context_unseal`, `context_lock_use`, `context_state_publish`, `discovery_cache_codec`:

* A global descriptor `G` is created (lock + 960 B array).
* A **552 B context** lives in the arena; it contains a lock-token field (C+8), pointers (C+0x10, C+0x18) and network fields.
* The context is **sealed**: an address-dependent transform is applied in place, and an encoded reference rather than the raw address is written into the global cell. The cell can hold either a raw address or an encoded reference — they cannot be distinguished by value.
* The "network gate" decodes the reference, unseals the context (full inversion of the 552 B is verified), publishes the raw address, takes the wrlock at C+8, builds the path `/var/db/fpsd/SC Info`, performs two `malloc(21)` calls, and so on; the discovery branch seals the context again after its work.
* A pair "network control word + cache pointer": value 1 together with a non-null cache selects the "cache-qualified" continuation; anything else leads to a repeated cleanup.

This mechanism (seal/unseal + lock) is the common meeting point of the FairPlayIOKit discovery path and the network/file operations.

```mermaid
stateDiagram-v2
  state "Sealed: encoded reference in global cell" as Sealed
  state "Unsealed: raw address published" as Unsealed
  state "Locked: wrlock at C+8" as Locked
  state "Working: SC Info path, malloc(21) x2" as Working
  state "Cache-qualified continuation" as CacheQ
  state "Repeated cleanup" as Cleanup
  [*] --> Sealed : context created in arena
  Sealed --> Unsealed : network gate decodes + inverts 552 B
  Unsealed --> Locked
  Locked --> Working
  Working --> CacheQ : control word 1 and cache non-null
  Working --> Cleanup : otherwise
  CacheQ --> Sealed : discovery branch re-seals
  Cleanup --> Sealed
```

---

## 5. Client admission: audit token, entitlements, PID

### 5.1 Flow

```mermaid
flowchart TD
  H["MIG/XPC handler (record40)"] --> AT["audit token (32 B)"]
  AT -->|"copy"| ST["SecTaskCreateWithAuditToken"]
  ST --> Q1{"Q1: com.apple.private.fpsd.client<br/>Boolean?"}
  Q1 -->|"Boolean"| M5C["flag, marker 0x5C"]
  Q1 -->|"NULL / error / wrong type"| M5B["marker 0x5B"]
  M5C -->|"true"| S2["state |= 0x2"]
  M5C --> PID["audit PID extraction (libbsm, 1056-B scratch)"]
  M5B --> PID
  PID --> Q2["Q2: fairplay-client<br/>(result schema unknown, string-NULL → marker 0x31)"]
  Q2 --> COL["selector 0xB3D4 collector"]
  COL -->|"FairPlay-CoreML-Client"| B1["state |= 0x1"]
  COL -->|"FairPlay-Classic-Client"| B2["state |= 0x2"]
  COL --> PP["proc_pidpath(pid) → client path"]
```

* `entitlement_result`: the Q1 result is accepted only if the value is non-null, there is no error and `CFGetTypeID == CFBooleanGetTypeID` (a comparison of the full 64-bit ID). Marker `0x5C` is used for both Boolean values, `0x5B` for NULL/error/wrong type. The caller's predicate is `(flag == 0) OR (marker == 0x5B)`.
* `entitlement_flow`: both branches converge on PID extraction and the second adapter (`fairplay-client`), which uses the same 32 token bytes through a new copy chain.
* `boolean_chain`: the client bit collector. Bit 0x2 can come either from `com.apple.private.fpsd.client` or from `FairPlay-Classic-Client` — the source cannot be distinguished from the bit itself.
* `client_object`: after the collector — a 32 B + 16 B object and a borrowed buffer (B+0, length low32(B+8)); if the second allocation fails, `vm_deallocate` is called.
* `audit_scratch`, `clock_to_pid`, `clock_token_publication`: the audit-token pointer passes through a frame cell, a "clock reservation" (128 B, `gettimeofday`), a CoreADI request, and ends up in a 1056-byte scratch area with BSM calls and then in `proc_pidpath`.

All entitlement results are **models**, not observations: native entitlement values and the final admission policy remain unknown. The reports describe *how* the daemon reads and combines these keys, but do not show how to bypass the checks (and this chapter deliberately does not touch that).

---

## 6. The shared dispatcher of the protected core

`core_dispatch` is one of the central reports. The entry `0x10061A2D0` (after the common "shared roots" preparation) decodes the tag `0x6CF4` and the **operation word** from the protected record P (field P+12, encoded with a key that depends on the address of P). The borrowed record B (pointer at P+16) is the operation input; the result is written to P+24.

| Operation (u32) | Type | Handler's first action | Known source |
| --- | --- | --- | --- |
| `0x8799A4F1`, `0x8F7506EE`, `0xA70E6EB4`, `0xAD952088` | singleton | read 4/8 B from B | `0xA70E6EB4` — discovery/selector 21 path (see §10) |
| `0xBC84919B` | singleton | 8 B from B+8 | **RPC 502** |
| `0xD5525452` | singleton | `os_log_type_enabled` | **Arcade subscription (61471)** |
| `[0x22F7B5AA, 0x7FFFFFFF]` | interval | `os_log_type_enabled` | **registration (41471)** — lower bound of the interval |
| all others | complement | write raw result and return | default |

The partition is proven exhaustive (the sum of cardinalities = 2^32). This is internal routing: it does not mean that every value in the interval is a supported external operation.

Child operations (`child_operation`, `child_loop`, `child_payload`): a token of four private bytes, checks "U is not NULL, at least one base, flag bit 0 clear, bit 1 set"; the tag `vers` (`0x76657273`) selects a counted "byte → packed scalar" loop (C iterations); the output is a coordinate in the record and a restored status.

---

## 7. Record serializer (constructor / descriptor / codecs)

The largest cluster (≈45 reports) describes the internal format of records into which the daemon assembles data before sending it to the core/provider. No field name is public; what follows is an architectural description.

### 7.1 Format

```
record header (10 B):  [u32 id][u16 discriminator][u32 length]
scalar payload:        [u32 BE value]
span payload:          [bytes...]
```

* `header_codec`: a generic writer of an encoded BE u32 at an offset (0 — identifier, 6 — length, 10 — scalar), and a two-byte discriminator writer (offsets 4–5). Each byte is masked with an address-dependent mask; the resulting codecs reduce to simple XORs.
* `existing_scalar_reader`: the reverse reader — by wire tag it accepts a 4-byte payload and writes BE32 into the output pointer; other tags/lengths → different error codes. The tag is represented differently in the reader and in the constructor (different XOR masks).
* `packed_halves`/`halfword_update`/`constructor_halves`: a 16-bit packed scalar format (counters that are incremented as the record grows).
* `append_fields`: 4- and 2-byte writers that use byte banks from the image and an offset modulo 16.

### 7.2 Constructor and buffer growth

```mermaid
flowchart TD
  DA["descriptor array (40 B each, borrowed)"] --> AL["0x1008cadf0 apply-loop"]
  AL -->|"filter by +0x24, kind in 3 kinds"| SC["shared constructor"]
  SC --> SG["size guard (P ≤ 0xfffffff5), malloc(P+10)"]
  SG --> HL["header length / span count from the same P"]
  HL --> LK{"identifier lookup"}
  LK -->|"miss"| AP["append node"]
  LK -->|"hit"| RP["replace + retire old"]
  AP --> STS["status: first non-success returned, end → success"]
  RP --> STS
```

Buffer growth: 21 → 57 → 77 → 97 B (copy old, update U ptr/extent, free old, append 20 B).

* `constructor_inputs`, `constructor_extent`, `constructor_buffer`, `descriptor_growth`: the "length ↔ allocation ↔ header" relationship is proven; the "extent − header" difference is preserved.
* `constructor_lookup`: first match by identifier; in the 12 saved profiles all 60 lookups are misses.
* `constructor_failure`, `collection_retirement`, `builder_owner_join`, `cleanup_return`: freeing of nodes/buffers; a 128 B "builder" with two 16 B collections; the reports explicitly correct an earlier composition error (pointer to a cell vs. the object itself).
* `descriptor_walk`/`descriptor_polynomial`: a bounded (≤19 nodes) walk of an encoded linked list with an XOR accumulator and a degree-10 polynomial over u32 as a descriptor integrity check (zero → continue to `malloc(77)`).
* `alternative_fill`, `alternative_header`, `alternate_word`, `storage_selector` (references): object U has **two storage representations** — "clear" and "alternative" (selected by field U+0x28); the alternative one is initialized with address-masked zeros and has its own readers. The alternative route has only source contracts, no execution.
* `feedback_callers`, `feedback_roots`, `constructor_descriptor`, `constructor_bank_origins`, `constructor_gate`: "controller" cells and table banks that the initializer places into the shared frame and that are later read by 26 constructor sites — offset compatibility is proven, but frame continuity is not.

### 7.3 Why this matters

It is precisely these records (with tags such as `vers`, scalars and spans) that later end up in the 552-byte selector 21 buffer and in XPC replies. The link "specific record → specific kernel call" remains **unestablished** in this group (an explicit "daemon–kext transaction pairing unknown" appears in almost every report).

---

## 8. Device identity and embedded cryptography

### 8.1 Identity string and SHA-1

```mermaid
flowchart TD
  MG["MobileGestalt x 4<br/>(obfuscated keys, one is UniqueChipID)"] --> NV["CFNumberGetValue"]
  NV --> FMT["CFStringCreateWithFormat (5 objects)"]
  FMT --> U8["UTF-8"]
  U8 --> CTX["encoded SHA-1 context (100 B, encoded IV)"]
  CTX --> CMP["compression (selector 1 / selector 2 → core)"]
  CMP --> SER["serializer (BE, XOR-encoded bytes)"]
  SER --> DG["canonical 20-byte digest"]
  DG --> C36["36-byte cache: digest + 12 sampled bytes"]
  C36 --> T2["second table routine"]
  T2 --> NX["next record input at registry-derived base+0x238"]
```

* `cache36`, `identity_cache`: role — formatting hardware properties into a string; the cache contents and consumers were initially unknown.
* `digest_routes`, `digest_conventions`, `compression_frame`, `digest_output`, `digest_completion`: two update/finalize interface pairs and a shared compression frame; selector 1 = LE serialization (16 B; presumably the MD family — not named in the reports), selector 2 = BE (20 B, SHA-1). Bytes are stored XOR-encoded.
* `cache_publication`: closes the chain: digest → 36-byte cache → second SHA-1 context → next record input.
* `digest_record_structure`, `digest_body_origins`, `payload_*` (references): the structure of the 48-byte record "body" and the source of each byte.

### 8.2 White-box AES-128

The cluster `core_lookup` → `core_affine` → `core_rounds` → `core_cipher` (+ `block_staging`) proved, step by step:

1. The block core is a table network: 16 byte lookups before, 160 word lookups, 16 after.
2. The tables factor through the forward AES S-box and MixColumns contributions with affine byte encodings.
3. The offsets of the nine layers match the expanded round keys of AES-128 for a single seed.
4. Result: the core is **AES-128 encryption** with explicit input/output XOR encodings; the wrapper `0x100427b0c` stages 16 bytes through position-dependent masks.

Verified compositionally and by 136 comparisons against OpenSSL on the host. (Concrete key material from the report is deliberately not carried over into this chapter.) Unknown: the native origin of the key object, the protocol mode, and in which request the block is used.

---

## 9. The CoreADI client (`com.apple.adid`) and notifications

```mermaid
sequenceDiagram
  participant D as fairplayd
  participant N as libnotify
  participant X as com.apple.adid (XPC)
  participant M as adid Mach port
  participant B as bootstrap
  Note over D: clock-success branch, leaf returns -2
  D->>D: helper 0x100e1e5ec (4 output ptrs, any NULL → 0xffff5037)
  D->>D: flag byte bit0: lookup in 2x40-B cache or direct notify classification
  D->>N: notify_check(token V1 / V1.5 / V3) by argument class
  D->>D: malloc(24) + malloc(4096), build 20-B XPC "data"
  D->>X: xpc pending sync send
  alt XPC reply
    X-->>D: reply dictionary
    D->>D: get_data("data"), NULL → 0xffff5028
    D->>D: copy to private buffer, release XPC, parse BE32 status + two ptr-len outputs
  else XPC error path
    D->>M: legacy Mach wrapper msgh_id 1200 (cached send right)
    M-->>D: MACH_SEND_INVALID_DEST
    D->>B: bootstrap_look_up("com.apple.adid")
    D->>M: retry 1200
  end
```

* `adid_request_origin`: the command and layout match the `akd` operation `requestOTPForDSID:outMID:outMIDSize:outOTP:outOTPSize:`; in the installed `adid` this command is dispatched to a specific handler.
* `adid_reply_reader`/`adid_reply_fields`: the daemon copies the borrowed `data` from the XPC dictionary into its own buffer, releases the XPC objects and parses the copy; status `ffff4ffb` is returned to the caller.
* `adid_mach_fallback`: the legacy Mach transport; on the provider side, message 1200 lands in the libxpc notification demultiplexer and is destroyed without a 1300 reply — the sender sees `MIG_SERVER_DIED` → `0xffff5028`.
* `environment_outputs`: three libnotify tokens — the V1/V1.5/V3 invalidators; a cache of two 40 B entries.

The native provider reply and the daemon↔kext linkage for this operation are unknown.

---

## 10. FairPlayIOKit: discovery, open, selectors

### 10.1 Discovery and open

```mermaid
flowchart TD
  WL["cached wrlock (§4.1)"] --> DC["decode com_apple_driver_FairPlayIOKit<br/>(alt: AvpFairPlayDriver, VM-hosted)"]
  DC --> MP["IOMainPort"]
  MP --> SM["IOServiceMatching"]
  SM --> GM["IOServiceGetMatchingServices"]
  GM --> IN["IOIteratorNext"]
  IN --> OP{"IOServiceOpen(service, mach_task_self, type 0, &conn)"}
  OP -->|"success"| OK["conn in state+4 → queries 22/23, method 21/26 …"]
  OP -->|"failure"| RL["IOObjectRelease(service), IOObjectRelease(iterator)"]
  RL --> SR["status route (redispatch / marker / flag)"]
  OK --> UL["unlock"]
  SR --> UL
```

* `iokit_class`: the class string is decoded from a rebase pointer and matches the metaclass name in the kext — a static binding of the daemon to the FairPlayIOKit class family.
* `iokit_objects`: object roles (main port, iterator, service, connection, task name) and their byte flows; the addend of the `_mach_task_self_` import is compensated by the obfuscator.
* `class_status_route`, `class_redispatch`, `class_marker_*`, `class_lock_*`: after a failed open, a marker ≠ "success" with a zero flag returns to the discovery gate (retry); a non-null context + marker ≠ "success" → a second `IOServiceMatching` after reacquiring the lock. The discovery status is published into the parent record (+0x10, then +0x28) and into a one-byte inequality flag in the frame.
* `iokit_callsite_capture`, `iokit_open_parent_frames`: a fresh run under `rax-user` linked Mach packets to the call site: `IOServiceOpen` → request 2862 → reply 2962 with `0xe00002c2` (`kIOReturnBadArgument`) and a null connection, then release of service/iterator. Queries 22/23 were not executed in this run.
* `iokit_native_registry` (live host): the registry has a single FairPlayIOKit service under `IOResources` and **two user clients — from `fairplayd` and from `adid`**; `AvpFairPlayDriver` is absent, `kern.hv_vmm_present = 0` (consistent with choosing the primary class). The installed `fairplayd` is byte-identical to the pinned one (except for the CMS signature). Further clients were found later: `lskdd` and `fairplaydeviceidentityd`.
* `iokit_retirement`: the daemon has no direct import of `IOServiceClose`; how a successfully opened connection is closed is unknown. `mach_port_deallocate` is used for the peer name from Arcade registration.
* `iokit_interest_link`: the image shows no evidence of IOKit interest-notification registration.

### 10.2 Selector census

`iokit_census` + `iokit_method_references` + `iokit_local_record_adapters`:

| Selector | Kext method (UserClient) | Daemon | Input / output |
| --- | --- | --- | --- |
| 21 | main "method" (handler for modes 2/5/8/9) | 8 call sites, 552-B in-place buffer | struct in/out 552 B |
| 22 | `ucGetVersion` | 1 call site | 0 B → 4 B |
| 23 | `ucGetProtocolCapabilities` | 1 call site | 0 B → 4 B |
| 26 | purpose — see the `selector26_*` reports (another group) | 2 call sites | — |
| 18, 31 | — | no caller found | — |

Queries 22/23 are accepted only when `status == 0 && size == 4`; otherwise the output is zeroed; the second query is executed even after the first one fails. An important caveat: the PAC discriminator `0x7A6C` on the `IOConnectCallStructMethod` slot coincides with three *internal* daemon targets (multi-limb arithmetic adapters — `iokit_local_limb_continuations`), so an "IOKit call" cannot be identified by the discriminator alone.

### 10.3 Selector 21: initializer and method

This is the most detailed flow in the group (~35 `iokit_selector21_*` reports).

```mermaid
flowchart TD
  SB["startup state byte @0x1010b6380<br/>(0x09 → acquisition, pinned image 0x4c → early return)<br/>+4: startup IOServiceOpen result (connection word)"] --> WR["wrapper 0x100493c84"]
  WR --> INI["initializer 0x100488150"]
  INI --> I1["malloc(32) record + pointer pair, status gate"]
  I1 --> I2["capacity 552 B, bank pointers,<br/>header emitter (adapter 0x100add594 → emitter)"]
  I2 --> I3["frame decoder / transform of 16-B span,<br/>generation counter @0x1010c8258"]
  I3 --> RB["request builder 0x100466cf4 (buffer B = F+0x608)"]
  RB --> CALL["IOConnectCallStructMethod(conn, 21, B, 552, B, &552)<br/>@0x10040dc18 (+7 other sites)"]
  CALL --> G1{"gate 1: API return == 0?"}
  G1 -->|"no"| ERR["normalize (−42001…−49998), free 32-B alloc,<br/>publish encoded status"]
  G1 -->|"yes"| G2{"gate 2: embedded status @B+0x224 == 0?"}
  G2 -->|"no"| ERR
  G2 -->|"yes"| RH["reply helper 0x100436388<br/>(in-place pass + scratch pass)"]
  RH --> MD["mode 8: transform 16-B span<br/>mode 9: copy from scratch"]
  MD --> O2["malloc(32) second object → pair retirement"]
  O2 --> CS["caller status"]
```

Request buffer B layout (552 B, sent in place):

```
[0]       mode
[4]       marker
[8]       payload word
[12..27]  16-B span (modes 5/8)
[544]     embedded count (≤512 per the kernel's outer guard)
```

```mermaid
sequenceDiagram
  participant Init as initializer 0x100488150
  participant RB as request builder 0x100466cf4
  participant IOK as IOConnectCallStructMethod
  participant Kx as FairPlayIOKit (selector 21)
  participant RH as reply helper 0x100436388
  Init->>RB: 32-B record, capacity 552 B, 16-B span
  RB->>IOK: buffer B (mode, marker, payload, span, count)
  IOK->>Kx: selector 21, struct in 552 B
  Kx-->>IOK: struct out 552 B, embedded status @B+0x224
  IOK-->>RB: kern_return
  alt API return 0 and embedded status 0
    RB->>RH: in-place pass + scratch pass
    RH-->>Init: second 32-B object, caller status
  else any gate fails
    RB-->>Init: normalized FairPlay error, 32-B alloc freed
  end
```

Key conclusions:

* `iokit_selector21_frame`, `_result`, `_error_return`, `iokit_errors`: **two separate gates** — the IOKit return code and the provider status embedded in the buffer. Errors are normalized by a shared adapter into the negative FairPlay range and preserve the cause through cleanup.
* `_initializer_request`: the request field layout; the kernel's initial scalar gate passes modes 2, 5 and 8 with this marker. The installed provider **rejects** the mode 9 header (`0xffff5b37`), so the successful mode 9 branch is a model.
* `_initializer_method_boundary`: a warm replay drives the 32-byte initializer record (mode 2, count 32) up to the entry of `IOConnectCallStructMethod`; the connection is taken from an image cell — the live right is unknown.
* `_initializer_reply_*`: a successful reply (from a separate kext model) is rewritten by the helper, then two allocations/retirement → status into the frame at `SP+0x8384`.
* `_connection_gate`, `startup_initializer_open` (reference): the state byte `0x09` enables IOKit acquisition; the `0x09` write is done by the lock-creation code.
* `_discovery_*`: the initializer result flows through the VM buffer and a 96-byte discovery buffer (see §11), then the terminal status `0x74c29d88` → XPC caller → the reply gate selects `status = -42023` and **skips** setting `data`. That is, a failed discovery is returned to the client as an XPC reply with a negative status and no data.
* `_counter_update`, `_flag_routes`, `_full_scratch`, `_auxiliary_writer`, `_helper_return`: internal branches (generation counter, filling 16-byte scratch arrays, pair retirement) that do not reach the IOKit call.

```mermaid
sequenceDiagram
  participant Cl as XPC client
  participant D as fairplayd XPC handler
  participant Disc as discovery path
  Cl->>D: request (operation 0xA70E6EB4 route)
  D->>Disc: selector 21 initializer + discovery
  Disc-->>D: terminal status 0x74c29d88
  D->>D: reply gate selects status = -42023, skips data
  D-->>Cl: XPC reply status only, no data
```

---

## 11. CoreKE "operation 10" and the discovery VM buffer

The `coreke_*` and `iokit_selector21_initializer_discovery_*` reports describe a single chain inside the discovery path:

```mermaid
flowchart TD
  KE["CoreKE export (op 10)<br/>W0 = 0, rewrites 24-B header"] --> DB["daemon builder 0x100de3aa0"]
  DB --> ST["status (W22 + const) → S+0x8384"]
  ST --> VA["vm_allocate(mach_task_self, 4096, VM_FLAGS_ANYWHERE)"]
  VA --> R12["12-B record, last 4 B encode the status"]
  R12 --> RD["discovery reader: XOR copy of 12 B → buffer[12..23]"]
  RD --> HO["handoff: malloc(16), VM address saved in frame"]
  HO --> R42["42-B record → 96-B buffer<br/>(status bytes 20–23 → 30–33 → 58–61)"]
  R42 --> CL["cleanup: release client object/list,<br/>vm_deallocate(32 B), free(96-B buffer)"]
```

Between construction and release the daemon **does not read** the 96-byte buffer, the 42-byte record or the VM result — that is, on the verified paths this data goes neither to Mach nor to IOKit. The status-dependent 4 bytes change, but the terminal status is the same (`0x74c29d88`) for both initializer outcomes.

---

## 12. Summary of key cross-component flows

```mermaid
flowchart LR
  Client["XPC/MIG client"] -->|"audit token"| Adm["Entitlement and PID admission"]
  Adm --> Disp["Core dispatcher tag 0x6CF4"]
  Disp -->|"RPC 502 / Arcade / registration"| Ops["Operation handlers"]
  Disp -->|"op 0xA70E6EB4"| Disc["FairPlayIOKit discovery"]
  Disc --> Lock["cached rwlock + sealed 552-B context"]
  Disc --> CoreKE["CoreKE op 10 → VM buffer"]
  Disc --> Init["selector 21 initializer"]
  Init -->|"IOConnectCallStructMethod 21"| Kext["FairPlayIOKit kext"]
  Ops --> Rec["record constructor / codecs"]
  Rec --> AES["white-box AES block"]
  Rec --> Id["identity SHA-1 cache<br/>MobileGestalt UniqueChipID"]
  Ops --> ADI["com.apple.adid XPC / Mach 1200"]
  Init -->|"status"| XPCReply["XPC reply status/data"]
```

---

## 13. Notable findings (brief)

1. **Statuses are encoded**: internal "success" = `0x8b3dc651`, "failure" = `0x74c29d88`; FairPlay errors are normalized into the range −42001…−49998. This is the key to reading every branch in the daemon.
2. **A shared core dispatcher** with an exhaustive partition of the operation space: RPC 502, the Arcade subscription, registration and the discovery path are different branches of a single entry point.
3. **Client admission** is built on three or four entitlement keys (`com.apple.private.fpsd.client`, `fairplay-client`, `FairPlay-CoreML-Client`, `FairPlay-Classic-Client`), collected into a state bit word, plus the PID/path via the audit token.
4. **A private arena allocator** (malloc 90000) and a **sealed 552-byte context** with encoded references in global cells.
5. **Embedded crypto primitives**: MT19937 (seeded from `arc4random`), an encoded SHA-1/MD-like digest, and white-box AES-128 — all implemented inside the daemon, without calling CommonCrypto.
6. **The identity string** is assembled from MobileGestalt properties (including `UniqueChipID`) and hashed into a 36-byte cache.
7. **The channel to FairPlayIOKit**: discovery by class name; selectors 22/23 = version/capabilities; selector 21 = the main 552-byte struct method with modes; the live registry confirms that both `fairplayd` and `adid` hold user clients on the same service.
8. **The historical run** under the emulator failed at `IOServiceOpen` (`kIOReturnBadArgument`), so the entire successful selector 21 branch was reconstructed through composite daemon and kext models.

---

## 14. Open questions and uncertainties (from the reports)

* **Native continuity.** Almost all paths are "conditional contracts": frame inputs and table banks are declared compatible with the initializer, but a continuous "initializer → caller" epoch is not proven.
* **Daemon↔kext pairing.** Which daemon record/operation corresponds to which selector 21 call, and which provider reply actually arrives, is unknown; there is no successful native `IOServiceOpen` in the trace.
* **The cause of `kIOReturnBadArgument`** on open in the historical run, and the exact provider error branch, are not established.
* **Entitlement values** and the final admission policy are models only; the result schema of `fairplay-client` is unknown.
* **The `adid` reply** to the daemon's request, the fate of legacy Mach 1200 (the provider destroys it without a reply), and the link to the kext.
* **Connection close**: no `IOServiceClose` import; the release mechanism is unknown. No interest-notification registration was found.
* **Callers of selectors 18 and 31** were not found; the target of the second selector 21 site (`0x100b128a8`) is not resolved.
* **Self-text window**: who reads the selected `__TEXT` window and whether it is related to integrity checks.
* **The alternative storage representation** of U — no evidence of execution.
* **Origin of the white-box AES key material**, the protocol mode and where the block is used.
* **Global flags** (e.g. the arena readiness word, state byte `0x1010b6380`) — native writers/values unknown; in the pinned image state byte `0x4c` leads to an early return.
* **Applicability to the live host**: the kext and kernel on the host have different UUIDs from those pinned in the analysis; the method map for the live kext has not been recovered.
* The reports also note **previously corrected errors** (frame field address, bank offset, pointer cell vs. object in cleanup) — the old artifacts are kept as "frozen evidence".

---

## Sources

**Startup, arena, generator, run loop**

- daemon_arena_consumer_report.md
- daemon_arena_entry_report.md
- daemon_arena_lifetime_report.md
- daemon_arena_list_report.md
- daemon_arena_split_report.md
- daemon_arena_storage_report.md
- daemon_aux_callers_report.md
- daemon_auxiliary_state_report.md
- daemon_buffer_consumer_report.md
- daemon_callback_revisit_report.md
- daemon_cf_descriptor_bridge_report.md
- daemon_cleanup_return_report.md
- daemon_clock_record_report.md
- daemon_context_transfer_report.md
- daemon_descriptor_source_report.md
- daemon_entropy_return_report.md
- daemon_frame_admission_report.md
- daemon_frame_entry_report.md
- daemon_frame_word_report.md
- daemon_generated_stream_report.md
- daemon_global_state_report.md
- daemon_helper_result_residue_report.md

**Synchronization and the sealed context**

- daemon_context_input_producers_report.md
- daemon_context_lock_report.md
- daemon_context_lock_use_report.md
- daemon_context_network_storage_report.md
- daemon_context_state_publish_report.md
- daemon_context_unseal_report.md
- daemon_count_pointer_lineage_report.md
- daemon_count_pointer_origin_report.md
- daemon_creation_predecessors_report.md
- daemon_descriptor_producers_report.md
- daemon_descriptor_readers_report.md
- daemon_discovery_cache_codec_report.md

**Client admission: entitlements, audit token, PID**

- daemon_audit_scratch_report.md
- daemon_boolean_chain_report.md
- daemon_client_object_report.md
- daemon_clock_candidate_consumer_report.md
- daemon_clock_to_pid_report.md
- daemon_clock_token_publication_report.md
- daemon_entitlement_flow_report.md
- daemon_entitlement_result_report.md

**Core dispatcher and child operations**

- daemon_child_loop_report.md
- daemon_child_operation_report.md
- daemon_child_payload_report.md
- daemon_core_dispatch_report.md

**Record constructor, descriptors, codecs**

- daemon_alternate_word_report.md
- daemon_alternative_fill_report.md
- daemon_alternative_header_report.md
- daemon_append_fields_report.md
- daemon_builder_owner_join_report.md
- daemon_collection_retirement_report.md
- daemon_constructor_bank_origins_report.md
- daemon_constructor_buffer_report.md
- daemon_constructor_callers_report.md
- daemon_constructor_descriptor_report.md
- daemon_constructor_extent_report.md
- daemon_constructor_failure_report.md
- daemon_constructor_gate_report.md
- daemon_constructor_halves_report.md
- daemon_constructor_inputs_report.md
- daemon_constructor_lookup_report.md
- daemon_descriptor_growth_report.md
- daemon_descriptor_polynomial_report.md
- daemon_descriptor_walk_report.md
- daemon_existing_scalar_reader_report.md
- daemon_feedback_callers_report.md
- daemon_feedback_roots_report.md
- daemon_halfword_update_report.md
- daemon_header_codec_report.md

**Identity and digests**

- daemon_cache36_report.md
- daemon_cache_publication_report.md
- daemon_compression_frame_report.md
- daemon_digest_body_origins_report.md
- daemon_digest_completion_report.md
- daemon_digest_conventions_report.md
- daemon_digest_output_report.md
- daemon_digest_record_structure_report.md
- daemon_digest_routes_report.md
- daemon_identity_cache_report.md

**White-box AES**

- daemon_block_staging_report.md
- daemon_core_affine_report.md
- daemon_core_cipher_report.md
- daemon_core_lookup_report.md
- daemon_core_rounds_report.md

**CoreADI (adid) and notifications**

- daemon_adid_mach_fallback_report.md
- daemon_adid_reply_fields_report.md
- daemon_adid_reply_reader_report.md
- daemon_adid_request_origin_report.md
- daemon_environment_outputs_report.md

**FairPlayIOKit: discovery, open, census, errors**

- daemon_class_lock_gate_report.md
- daemon_class_lock_release_report.md
- daemon_class_marker_caller_report.md
- daemon_class_marker_frame_report.md
- daemon_class_marker_output_report.md
- daemon_class_marker_predicate_report.md
- daemon_class_redispatch_report.md
- daemon_class_status_route_report.md
- daemon_iokit_callers_report.md
- daemon_iokit_callsite_capture_report.md
- daemon_iokit_census_report.md
- daemon_iokit_class_report.md
- daemon_iokit_error_return_report.md
- daemon_iokit_errors_report.md
- daemon_iokit_interest_link_report.md
- daemon_iokit_local_limb_continuations_report.md
- daemon_iokit_local_record_adapters_report.md
- daemon_iokit_method_references_report.md
- daemon_iokit_native_registry_report.md
- daemon_iokit_objects_report.md
- daemon_iokit_open_parent_frames_report.md
- daemon_iokit_open_status_gate_report.md
- daemon_iokit_result_report.md
- daemon_iokit_retirement_report.md
- daemon_iokit_selector21_auxiliary_writer_report.md
- daemon_iokit_selector21_connection_gate_report.md
- daemon_iokit_selector21_consumers_report.md
- daemon_iokit_selector21_counter_update_report.md
- daemon_iokit_selector21_flag_routes_report.md
- daemon_iokit_selector21_frame_report.md
- daemon_iokit_selector21_full_scratch_report.md
- daemon_iokit_selector21_helper_return_report.md

**Selector 21: initializer and discovery**

- daemon_iokit_selector21_discovery_cleanup_inputs_report.md
- daemon_iokit_selector21_discovery_return_report.md
- daemon_iokit_selector21_discovery_terminal_report.md
- daemon_iokit_selector21_discovery_xpc_report.md
- daemon_iokit_selector21_initializer_adapter_replay_report.md
- daemon_iokit_selector21_initializer_adapter_report.md
- daemon_iokit_selector21_initializer_allocator_gate_report.md
- daemon_iokit_selector21_initializer_caller_gate_report.md
- daemon_iokit_selector21_initializer_capacity_join_report.md
- daemon_iokit_selector21_initializer_discovery_cleanup_report.md
- daemon_iokit_selector21_initializer_discovery_handoff_report.md
- daemon_iokit_selector21_initializer_discovery_record_report.md
- daemon_iokit_selector21_initializer_followups_report.md
- daemon_iokit_selector21_initializer_frame_decode_report.md
- daemon_iokit_selector21_initializer_frame_report.md
- daemon_iokit_selector21_initializer_frame_transform_report.md
- daemon_iokit_selector21_initializer_method_boundary_report.md
- daemon_iokit_selector21_initializer_nonnull_report.md
- daemon_iokit_selector21_initializer_parent_report.md
- daemon_iokit_selector21_initializer_record_finalize_report.md
- daemon_iokit_selector21_initializer_reply_allocation_report.md
- daemon_iokit_selector21_initializer_reply_helper_report.md
- daemon_iokit_selector21_initializer_reply_retirement_report.md
- daemon_iokit_selector21_initializer_request_report.md
- daemon_iokit_selector21_initializer_state_spill_report.md
- daemon_iokit_selector21_initializer_status_sources_report.md

**CoreKE and the discovery path**

- daemon_coreke_frame_status_reader_report.md
- daemon_coreke_matched_vm_report.md
- daemon_coreke_operation10_record_return_report.md
- daemon_coreke_status_destination_report.md
- daemon_coreke_vm_cleanup_report.md
- daemon_coreke_vm_discovery_consumer_report.md
- daemon_coreke_vm_frame_handoff_report.md
- daemon_coreke_vm_record_construction_report.md
- daemon_coreke_vm_status_output_report.md
- daemon_discovery_cleanup_report.md
- daemon_discovery_client_gate_report.md
- daemon_discovery_emitter_report.md
- daemon_discovery_owner_report.md
- daemon_discovery_pointer_cleanup_report.md
- daemon_discovery_record_report.md
- daemon_discovery_relock_report.md

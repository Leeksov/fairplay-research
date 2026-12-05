# Kernel and FairPlayIOKit: Mach Transport, UserClient, Workloop and IOKit Bindings

This part of the research covers the kernel side of the FairPlay stack: the **FairPlayIOKit** kext inside
the kernelcache, its IOKit interface to user processes (a UserClient with external-method
selectors), its outgoing kernel->daemon Mach RPCs (RPC502/RPC700 via host special ports), and
the XNU subsystems these messages physically pass through: special reply ports, kmsg zones and
allocator magazines, waitq/turnstile, copyin/copyout of OOL memory, and the timer and wake ports
of the CoreFoundation run loop in the daemon. A separate group of reports reproduces kernel
initialization (device tree, SPTM, scheduler, startup registry, tunables, timeouts) — not for the
sake of booting itself, but to obtain an "honest" initial state in which MIG (`mach_ipc`) is
registered and the IPC zones are created. Almost all results were obtained by private emulation of
the original instructions with explicitly declared assumptions; no report has observed a successful
live daemon<->kext transaction.

---

## 1. Overall Picture

```mermaid
flowchart LR
  subgraph US["user space"]
    CL["client (fairplayd / ADID / Avp clients)<br/>IOConnectCallMethod"]
    subgraph FPD["fairplayd"]
      RL["CF run loop, port set"]
      MIG["MIG502 stub / reply 602"]
      TW["timer port, wake port"]
    end
  end
  subgraph KS["kernel (kernelcache, unslid VA)"]
    subgraph UC["FairPlay UserClient"]
      S21["selector21 (task-aware command)"]
      S22["selector22 ucGetVersion"]
      S23["selector23 ucGetProtocolCapabilities"]
      S26["selector26 main operation (16B in/out)"]
    end
    PRV["Provider (FairPlayIOKit service, this+0xd8)<br/>IOMemoryDescriptor / IOBufferMD"]
    CORE["obfuscated core: FPTTLV parser, commands,<br/>hash tables, FPMessage, UIDList, contexts"]
    AES["IOAESAccelerator (performAES,<br/>IOCommandGate/IOWorkLoop)"]
    TP["text-pager constructor _fcHfFIGhsx<br/>(_mach_msg_rpc_from_kernel_proper)"]
  end
  CL -->|"IOKit selectors"| UC
  S26 --> PRV
  PRV --> CORE
  CORE --> AES
  TP -->|"RPC502 via host special port 17"| MIG
  TP -.->|"RPC700 via host special port 34"| FPD
```

Key ideas:

1. **Two directions of interaction.** A user process calls into the kext via the IOKit
   UserClient (selector calls). The kext, in turn, initiates kernel->user RPCs to the
   `fairplayd` daemon via a host special port (slot 17 for RPC502; slot 34 for RPC700, whose
   receiver has not been identified). This is the classic "the kernel needs an answer from a daemon"
   path: for example, the text-pager constructor sends the file name and CPU type/subtype and
   receives OOL data from the daemon.
2. **The kext is heavily obfuscated.** Function names look like `_fcHfFIGhsx`, `_oh70aLVr`, `_EQlZPp`,
   `_PRnut72j9`, `_kratpzs81h`, `_cmam7f`; control transfers go through authenticated (PAC) pointers
   selected from "banks" of byte tables; statuses are encoded with an XOR mask; heap data is stored
   in a "protected" (address-dependent masked) representation. Most of the reports are devoted to
   peeling these layers at the ABI level rather than to semantics.
3. **Typed allocations reveal the object model.** Through the `_IOMallocTypeImpl` /
   `_IOFreeTypeImpl` descriptors, type names (`site.<Name>`) and object sizes were recovered — this
   is the main source of "real" class names in the obfuscated kext.

---

## 2. Components and Objects

### 2.1 Binaries and Major Modules

| Component | Where | Role (per the reports) |
| --- | --- | --- |
| Kernelcache (XNU, arm64e) | a single pinned collection, kernel UUID `9b65bd6e-…` | Mach IPC, VM, zalloc, scheduler, startup; everything is analyzed at unslid addresses |
| FairPlayIOKit (kext) | inside the kernelcache; the normalized image is pinned by hash | UserClient, provider, text-pager constructor/page/close, AES binding, RPC clients |
| IOAESAccelerator / IOCryptoAcceleratorFamily | kernelcache | hardware AES provider; the kext calls `performAES` |
| LSKDKext | kernelcache | companion kext; FairPlayIOKit's provider start checks `LSKDKext_start == 0` before its own initialization; shared preflight with `initKernelAESHW` |
| `fairplayd` | userland, arm64e | RPC502 receiver (MIG502 stub, reply 602); CF run loop with a port set, timer/wake ports |
| ADID / Avp clients | userland | source of "ADID Avp" packets (Avp uses selector 100); their key was found in the kernel's FPTTLV parsing |

```mermaid
flowchart TD
  subgraph KC["Kernelcache (XNU, arm64e)"]
    FPK["FairPlayIOKit (kext)"]
    LSKD["LSKDKext"]
    AESF["IOAESAccelerator /<br/>IOCryptoAcceleratorFamily"]
    XNU["XNU: Mach IPC, VM, zalloc,<br/>scheduler, startup"]
  end
  subgraph USR["Userland"]
    FPD["fairplayd"]
    ADID["ADID / Avp clients"]
  end
  FPK -->|"provider start checks LSKDKext_start == 0"| LSKD
  FPK -->|"performAES"| AESF
  FPK -->|"RPC502 (host special port 17)"| XNU
  XNU -->|"delivery to MIG502 stub"| FPD
  ADID -->|"IOKit selectors (Avp: selector 100)"| FPK
  FPD -->|"IOKit selectors"| FPK
```

### 2.2 Kext Classes and Typed Objects

| Type (`site.*`) / class | Size | Purpose |
| --- | --- | --- |
| FairPlay UserClient (IOUserClient) | — | fields: `+0xd8` provider, `+0xe0` task (raw `task_t`, not a Mach name), `+0xe8` context cell, `+0xf0` mode, `+0xf4` "client died" flag |
| `site.IOUCCtx` | 24 B | per-client context, created in start (`_lapsl183ah`), freed in stop (`_kratpzs81h`) |
| `site.UIDList` | 16 B | list node in the context: u32 discriminator, u32 "tunnel marker", u64 successor |
| `site.FPHashTable` | 16 B | global hash table (holder is a module global), created lazily |
| `site.FPHashTableEntry` | 128 × 24 B = 3072 B | array of table entries (state/key/payload) |
| `site.FPSecureTunnel` | 120 B | payload of a hash-table entry; freed on reclamation |
| `site.FPTTLV` | 16 B | container (head/tail) of parsed TLV records |
| `site.FPTTLVNode` | 32 B | container node: links, buffer, extent |
| `site.FPMessage` | 128 B | message, built from attributes and parsed by the same FPTTLV parser |
| `site.FPMessageAttr` | 112 B | message attributes; the constructor calls kernel `_random` 64 times |
| `site.KBCryptShared` | 704 B | shared state of a text-crypt session, created by the constructor |
| `site.KBCrypt` | 1088 B (0x440) | session owner, element of a global doubly linked list; child object at `+0x2e8` |
| `site.FPAppSecurityInfo` | 152 B | application security record; the RPC502 client writes a fixed 136 B of the reply into it |
| `site.FPAESParameters` | 104 B | temporary object on the cold path (IOAESAccelerator discovery) |

```mermaid
flowchart LR
  UC["FairPlay UserClient"] -->|"+0xe8 cell"| CTX["IOUCCtx (24 B)"]
  CTX --> UID["UIDList node (16 B)"]
  UID -->|"successor"| UID2["UIDList node"]
  UID -.->|"key from marker"| HT["FPHashTable (16 B, global)"]
  HT --> HTE["FPHashTableEntry[128] (24 B each)"]
  HTE -->|"payload"| TUN["FPSecureTunnel (120 B)"]
  TTLV["FPTTLV container (16 B)"] --> NODE["FPTTLVNode (32 B)"]
  ATTR["FPMessageAttr (112 B)"] --> MSG["FPMessage (128 B)"]
  MSG -->|"parsed again"| TTLV
  KB["KBCrypt (1088 B)"] -->|"+0x2e8 child"| CHILD["child object"]
  KBS["KBCryptShared (704 B)"]
  SEC["FPAppSecurityInfo (152 B)"]
```

### 2.3 Kext Entry Points (Obfuscated Names)

| Symbol | Role |
| --- | --- |
| `_cmam7f` | provider-start operation: builds a 512-byte word table, a mask and an initialization flag, locks |
| `_fcHfFIGhsx` | text-crypt session constructor (filename + cputype/subtype/origin) -> RPC502/RPC700 |
| `_EQlZPp(token, offset, src, dst)` | per-page callback (operation on a session token); reaches the read of the mapped region's metadata |
| `_oh70aLVr` | session close: token lookup, cleanup of mapped regions, unlink, overwrite, typed free |
| `_PRnut72j9` | shared FPTTLV parser (entry point for various callers) |
| `_lapsl183ah` / `_kratpzs81h` | creation / destruction of `IOUCCtx` (via the adapters `Trped0719ab`, `LasdMdn12cas`) |
| `initKernelAESHW` / `cleanupKernelAESHW` | creation/destruction of the global AES buffer (`IOBufferMemoryDescriptor`) |
| `_performHWAESOnGlobalBuffer` | AES over the global buffer via the provider |

### 2.4 XNU Subsystems Involved on the Path

| Subsystem | What matters for FairPlay |
| --- | --- |
| `_mach_msg_rpc_from_kernel_proper` + shared RPC transport | sending RPC502/700 from the kext, waiting for the reply on the thread's special reply port |
| `_host_get_special_port` / `_host_priv_self` | destination selection by slot 17/34, send-right accounting |
| Special reply port (kind `0x0b`) | bound to `thread+0x3f0`, reused across RPCs |
| `ipc kmsgs` zone, magazines, bitmap release | memory for kmsgs; refill/retirement on the send/receive path |
| waitq / turnstile / scheduler handoff | putting the receiver to wait and waking it on delivery |
| VM copyin/copyout (`vm_map_copy_t`, type-2 copy) | OOL request/reply data, mapping the reply into `kernel_map` and wiring |
| user receive / copyout | delivery into the daemon's namespace: OOL mapping, header compaction 32->24 B, audit trailer |
| `mk_timer` (trap -91), Mach -47 send | timer and wake messages of the CF run loop in the daemon |
| MIG 4801 (VM) | kernel receiver for the VM message used by the daemon (trap -12 path) |
| startup registry, `mach_ipc` phase 14 | registration of the MIG hash initializer |

---

## 3. Kernel -> Daemon RPC: RPC502 and RPC700

### 3.1 Constructor and Request Construction

The constructor `_fcHfFIGhsx` has "cold" and "warm" modes, distinguished by a warm byte
set by provider start:

```mermaid
flowchart TD
  C0["_fcHfFIGhsx(filename, cputype, cpusubtype, origin, …)"] --> W{"warm byte?"}
  W -->|"warm == 0"| A1["alloc site.FPAESParameters"]
  A1 --> A2["serviceMatching(IOAESAccelerator)<br/>discovery (timeout)"]
  A2 --> A3["_performHWAESOnGlobalBuffer<br/>-> provider performAES"]
  A3 -.->|"in models: no provider"| A4["release, error before RPC"]
  W -->|"warm == 1"| P1["pack request"]
  P1 --> P2["strlen(name) -> M = n+1 (with NUL)<br/>staging in ipc_kernel_map"]
  P2 --> P3["memcpy + zero-fill of the tail"]
  P3 --> P4["vm_map_copyin(ipc_kernel_map, staging, M)<br/>-> vm_map_copy_t"]
  P4 --> P5["kernel OOL descriptor <- copy object"]
  P5 --> P6["RPC502 (slot 17) or RPC700 (slot 34)<br/>send 88 B, recv cap 400 B"]
```

Key facts:

- The request contains **one OOL descriptor** (the file name as a C string in a `vm_map_copy_t`) and
  three scalars: CPU type, CPU subtype, origin. The send size is 88 B and the receive capacity is
  400 B for both clients.
- Of 25 private runs, 21 are RPC502 prefixes and 4 are RPC700. No request was ever actually sent
  on a native system.
- A small but important piece of width arithmetic was recovered: the length is computed as
  `low32(strlen)+1` with carry, and the same value is used for the copy, the copyin, and the u32
  counter in the RPC.

### 3.2 Transport: Special Reply Port and Rights Accounting

The kext calls `mig_get_reply_port`, which in this kernel **returns 0**; `mig_put_reply_port` and
`mig_dealloc_reply_port` are empty (BTI/RET). The actual reply port is supplied by the shared kernel
transport:

```text
current_thread (TPIDR_EL1)
   ├─ thread+0x3f0 != 0 ─> reuse the reply port
   └─ == 0 ─> create a special reply port (kind 0x0b),
              thread+0x3f0 = port, port+0x40 = signed owner thread
header.local  = reply port   (MAKE_SEND_ONCE)
header.remote = host special port (COPY_SEND)
send -> enqueue on the service port's queue
link reply port -> destination / send turnstile
receive on the reply port (interruptible)
success: the binding is kept for reuse;
interruption/thread termination: unbind and destroy the port
```

```mermaid
sequenceDiagram
  participant K as kext (_fcHfFIGhsx)
  participant T as kernel RPC transport
  participant H as host special port table
  participant R as special reply port
  participant S as service port (fairplayd)
  K->>T: mig_get_reply_port (returns 0)
  T->>T: check thread+0x3f0
  alt thread+0x3f0 == 0
    T->>R: create kind 0x0b, thread+0x3f0 = port
  else already bound
    T->>R: reuse existing reply port
  end
  T->>H: _host_get_special_port (slot 17 or 34, host lock, send ref)
  H-->>T: destination send right
  T->>S: send (local = reply MAKE_SEND_ONCE, remote = COPY_SEND), enqueue
  T->>R: link reply port to destination / send turnstile
  T->>R: receive (interruptible)
  S-->>R: reply message
  R-->>T: reply delivered
  T-->>K: reply buffer (unsigned descriptor pointers)
  Note over T,R: on success the binding is kept, on interruption the port is unbound and destroyed
```

- The destination is selected by `_host_get_special_port` from the global host-port table by slot 17/34
  under the host lock; a send reference is taken in the process. The contents of these slots on a
  native system are unknown — fixtures place placeholder ports there.
- The reports carefully separate the different "holds": the message reference, the temporary RPC
  reference and the reply-link reference to the destination are three separate counters. Paired
  acquire/release restores the counters; the last send produces a 44-byte no-senders notification.
- On the kext-policy path the transport **signs** (PAC, data key) the descriptor pointers in the
  internal message, verifies them on return, and writes already-unsigned pointers into the kext's
  reply buffer.
- Header: 32 B on the kernel side, compacted to 24 B on delivery to user space; the header bits
  change after voucher/right processing (the voucher is NULL in the epoch examined).

### 3.3 Delivery to the Daemon and the Reply

The user copyout report describes the native receive-results path: ordinary message copyout,
mapping of OOL memory into the receiver's map, descriptor packing, and copying of the
message + trailer. For a kernel-originated request the trailer is initialized with a NULL task, so
its audit token is zero; the daemon's MIG502 stub copies 32 bytes of the trailer into an
application argument. This means that **the daemon sees "the kernel" as the sender**, not the
initiating user process; `origin` arrives as a separate scalar.

Reply (reply ID 602 for 502; 800 for 700):

- the kext's original reply parser validates the format and copies a fixed record (136 B) into
  `FPAppSecurityInfo` (152 B);
- the OOL part of the reply is copied out into `kernel_map`, the address and size (4096) are written
  into the child object (`+0x48/+0x50`), and then wiring of the page is requested (16 KiB alignment);
- if the copyout fails, the kernel discards the copy object, cleans up staging and releases the
  destination send right (the post-RPC failure path is proven locally);
- next, `KBCryptShared` (704 B) is created, then the owner `KBCrypt` (1088 B), followed by
  initialization of the internal generator/state. A curious artifact was recorded here: the kext's
  internal `arc4random` stub prints `Warning: arc4random not implemented` and returns 0 (unlike the
  kernel's `_kernel_read_random`, which is not called on this path).

Publication of the created context into the global list and generation of the returned token were
not reached in emulation (execution stops on a missing address table).

```mermaid
sequenceDiagram
  participant K as kext constructor
  participant X as XNU IPC / VM
  participant D as fairplayd (MIG502 stub)
  K->>X: RPC502 request (OOL filename + cputype, cpusubtype, origin)
  X->>D: copyout: OOL mapping, header 32->24 B, trailer with NULL-task audit token
  Note over D: daemon sees the kernel as sender, origin arrives as a scalar
  D-->>X: reply ID 602 (800 for RPC700)
  X-->>K: reply message
  K->>K: validate format, copy 136 B into FPAppSecurityInfo (152 B)
  K->>X: copyout OOL part into kernel_map, request wiring (16 KiB alignment)
  alt copyout fails
    K->>X: discard copy object, cleanup staging, release destination send right
  else copyout succeeds
    K->>K: store addr and size (4096) at child +0x48/+0x50
    K->>K: create KBCryptShared (704 B) then KBCrypt (1088 B)
    Note over K: list publication and token generation not reached in emulation
  end
```

### 3.4 Text-Crypt Session Lifecycle

```text
 provider start (_cmam7f)          constructor (_fcHfFIGhsx)        page (_EQlZPp)         close (_oh70aLVr)
 ─────────────────────────         ─────────────────────────        ──────────────         ─────────────────
 LSKDKext_start == 0?              RPC502/700 to fairplayd          token -> lookup         token -> lookup
 512 B table, mask, flag           reply -> mapping + wiring        owner KBCrypt           child(+0x2e8):
 locks                             KBCryptShared + KBCrypt          child +0x2e8             unwire/dealloc
 warm byte is NOT set              (in list/token — not proven)     FPAppSecurityInfo        +0x48/+0x50, +0x58/+0x60
                                                                    offset/record gates      IOFreeType(child)
                                                                    -> metadata entry        unlink from list
                                                                                             overwrite 1088 B
                                                                                             IOFreeType(KBCrypt)
```

```mermaid
stateDiagram-v2
  [*] --> ProviderStarted : provider start (_cmam7f)
  ProviderStarted : LSKDKext_start == 0 check
  ProviderStarted : 512 B table, mask, flag, locks
  ProviderStarted : warm byte NOT set
  ProviderStarted --> Constructed : constructor (_fcHfFIGhsx)
  Constructed : RPC502/700 to fairplayd
  Constructed : reply mapping + wiring
  Constructed : KBCryptShared + KBCrypt
  Constructed : list insertion and token not proven
  Constructed --> PageAccess : page (_EQlZPp)
  PageAccess : token lookup, owner KBCrypt, child +0x2e8
  PageAccess : offset/record gates, metadata entry
  PageAccess --> PageAccess : next page
  PageAccess --> Closed : close (_oh70aLVr)
  Constructed --> Closed : close (_oh70aLVr)
  Closed : child unwire/dealloc, IOFreeType(child)
  Closed : unlink, overwrite 1088 B, IOFreeType(KBCrypt)
  Closed --> [*]
```

- Session tokens are offset/encoded values by which a shared record dispatcher looks up the owner
  in a linked list; the same shared dispatcher is used by page and close.
- A close with "cold" state goes into the `FPAESParameters` / IOAESAccelerator discovery path,
  i.e. close can itself trigger AES initialization.
- The offsets `+0x48/+0x50` written while processing the RPC reply match those consumed by cleanup
  in close — but the identity of the object across the entire lifecycle is proven only conditionally.

---

## 4. IOKit UserClient

### 4.1 Open, start/stop, Context

```text
initWithTask(task, …)       -> entitlement checks (true-singleton), task stored at +0xe0,
                               mode at +0xf0
start(provider)             -> +0xe8 = 0; mode is normalized (1 stays 1, otherwise 0)
                               IOService::start -> safeMetaCast -> +0xd8 = provider
                               provider->vtbl(+0xa10) -> Trped0719ab -> _lapsl183ah(cell, mode, task)
                                    alloc site.IOUCCtx (24 B) -> publish into cell
                               ALWAYS returns success (the helper's result is ignored)
stop                        -> LasdMdn12cas -> _kratpzs81h(cell): walk UIDList, cleanup, free
clientDied                  -> +0xf4 = 1, then the base clientDied
```

```mermaid
stateDiagram-v2
  [*] --> Initialized : initWithTask
  Initialized : entitlement checks (true-singleton)
  Initialized : task at +0xe0, mode at +0xf0
  Initialized --> Started : start(provider)
  Started : +0xe8 = 0, mode normalized
  Started : +0xd8 = provider
  Started : IOUCCtx (24 B) published into cell
  Started : always returns success
  Started --> Died : clientDied
  Died : +0xf4 = 1, then base clientDied
  Started --> Stopped : stop
  Died --> Stopped : stop
  Stopped : _kratpzs81h walks UIDList, cleanup, free
  Stopped --> [*]
```

Observation: start overwrites the status of context creation with a success constant, so a failed
context allocation does not, at the source level, cause start to fail. Native reachability of
this case is not proven. A historical runtime trace (ZUT) shows a **failed** UserClient open
(`0xe00002c2`, null connection) — there are no live RPC/selector exchanges in it.

### 4.2 External Methods Table

| Selector | Method | Input / output | What has been established |
| --- | --- | --- | --- |
| 21 | task-aware command | ~552 B packet (ABI incomplete) | the task from `+0xe0` is passed to the provider and into the core; output count is variable (refutes the "fixed 512" from decompilation) |
| 22 | `ucGetVersion` | 0 / 4 B | provider getter returns the protocol version as a u32 |
| 23 | `ucGetProtocolCapabilities` | 0 / 4 B | provider getter returns a capability bitmask; the meaning of the bits is unknown |
| 26 | main operation | 16 / 16 B (descriptor addr64 + extent32) | the provider creates `IOMemoryDescriptor::withAddressRange` in the client's task and an `IOBufferMemoryDescriptor` in `kernel_task`, calls the core, then copies back |

Selectors 22/23 read values through a chain of obfuscated adapters, but the getters themselves
mutate global controllers — i.e. they are not side-effect-free. The version/capability values match
those that the daemon checks in its query guards and cache (cross-reference to the daemon side).

### 4.3 The selector 26 Path

```text
UserClient handler (selector26, index25)
  provider = this+0xd8, state = this+0xe8, task = this+0xe0
  └─> provider method (vtbl+0xa20)
        N = low32(extent)
        user MD  = withAddressRange(addr, N, dir=3, task)
        kern MD  = inTaskWithOptions(kernel_task, 0x13, N, page alignment)
        K = kern MD->getBytesNoCopy()
        prepare / copy user -> kernel
        └─> core(K, extent64, per-client state)        ── obfuscated handler
        copy-back kernel -> user (ALWAYS after a normal return from core)
        complete + release both descriptors
  handler publishes the first 12 B of the output descriptor only when low32(status)==0
```

```mermaid
sequenceDiagram
  participant U as user client
  participant H as UserClient handler (selector 26)
  participant P as provider (vtbl+0xa20)
  participant C as obfuscated core
  U->>H: IOConnectCallMethod selector 26 (16 B in)
  H->>P: provider = this+0xd8, state = this+0xe8, task = this+0xe0
  P->>P: N = low32(extent)
  P->>P: user MD = withAddressRange(addr, N, dir=3, task)
  P->>P: kern MD = inTaskWithOptions(kernel_task, 0x13, N)
  P->>P: K = getBytesNoCopy, prepare, copy user to kernel
  P->>C: core(K, extent64, per-client state)
  C-->>P: status
  P->>P: copy-back kernel to user (always after normal return)
  P->>P: complete + release both descriptors
  P-->>H: status
  alt low32(status) == 0
    H-->>U: first 12 B of output descriptor published
  else nonzero status
    H-->>U: error status
  end
```

Width subtleties: the provider keeps a 64-bit lane for the core, while the descriptors/copies use
`low32`. Four different early failures (descriptor, allocation, prepare) produce the same local
error code through different cleanup sequences.

### 4.4 Command Core: FPTTLV

Inside the core, the user buffer is moved into a protected staging buffer and parsed by the shared
parser `_PRnut72j9`. The record format is a big-endian TLV with a 10-byte header:

```text
 ┌────────────┬──────────┬─────────────┬──────────────────┐
 │ tag (BE32) │ type BE16│ length BE32 │ body (length B)  │
 └────────────┴──────────┴─────────────┴──────────────────┘
 body types: 4-byte scalar, 8-byte scalar, plaintext span
 a zero-tag record with a special type is the terminator / "empty" result
```

The tag and type are stored in transformed form (XOR normalization), and the bytes in memory are
under an address-dependent mask; the reports recover this representation, but for architectural
understanding it suffices to note: **all intermediate kext structures store TLV data in non-plain form**.

Processing flow:

```mermaid
flowchart TD
  A["user buffer"] --> B["staging alloc + protected copy"]
  B --> C["_PRnut72j9: header gate, body bounds"]
  C -->|"tag != 0"| D["FPTTLVNode 32B + data buf, protected writer"]
  D --> E["publication: lookup tag -> append / replace"]
  E -->|"remaining input"| C
  C -->|"tag == 0 / exhausted"| F["publish FPTTLV container"]
  F --> G["command lookup by tag"]
  G --> H{"scalar type ok, len 4?"}
  H -->|"yes"| I["command switch on decoded u32"]
  H -->|"no"| J["cleanup: destroy container, copy-back, status"]
  I --> K["query cmd: version/capability records"]
  I --> L["schema / message cmd"]
  I --> M["other branches"]
```

- **Command dispatch.** The caller looks up the node with a fixed command tag in the container,
  checks its type (u32 scalar, length 4), decodes the value and switches on it: one value leads to
  the "query" command, another to a separate branch, the rest to the general handler.
- **Query command.** Calls the same version/capability leaves as selectors 22/23 and builds
  three 14-byte scalar records (version, capabilities, and a third value of unknown meaning),
  which are published into the list. Then the **auxiliary serializer** concatenates the node bytes, appends
  a terminating zero-tag record with padding to a multiple of 16 (`M = L+10+P`) and publishes the buffer;
  the auxiliary-copy callback copies it to the client only if the requested size is exactly `M`.
- **Schema branch.** The early parser looks for a record with a specific key; the same key was
  independently found in all 12 saved ADID Avp packets — this is a direct link between the ADID client and the
  kernel's FPTTLV code (even though Avp uses selector 100 and the main operation is selector 26; the bridge
  between them has not been established). The value becomes key32 for a lookup in the global hash table
  ("token 0x541"); on a hit, the entry's payload feeds `FPMessageAttr` (112 B) -> `FPMessage`
  (128 B), which is again parsed by the same FPTTLV parser (nested parsing).
- **Fallback.** If the parser's second allocation fails, the message/attr and the original
  record/node/container are freed; then a new buffer of the original size is allocated and the input is
  reparsed via the "staged" path. For a short (14 B) fallback input all ends were traced: publication of
  an empty container -> command lookup miss -> restoration of all 14 input bytes -> retirement
  chain -> local error code and RETAB.

```mermaid
flowchart TD
  Q0["schema branch: early parser"] --> Q1["find record with specific key<br/>(same key in all 12 ADID Avp packets)"]
  Q1 --> Q2["key32 lookup in global hash table<br/>(token 0x541)"]
  Q2 -->|"hit"| Q3["entry payload -> FPMessageAttr (112 B)"]
  Q3 --> Q4["FPMessage (128 B)"]
  Q4 --> Q5["nested parse by _PRnut72j9"]
  Q5 -->|"second allocation fails"| F1["free message/attr,<br/>record/node/container"]
  F1 --> F2["allocate new buffer of original size"]
  F2 --> F3["reparse via staged path"]
  F3 --> F4["empty container -> command lookup miss"]
  F4 --> F5["restore input bytes, retirement chain"]
  F5 --> F6["local error code, RETAB"]
```

An important methodological conclusion: **parser success does not mean command success** — an empty container
yields a lookup miss and an error at the caller level.

### 4.5 Global Hash Table and UIDList

```text
IOUCCtx ──> UIDList node ──> UIDList node ──> NULL
            [discr | marker | next]

stop/_kratpzs81h:
  node.marker == SUCCESS marker ─> IOFreeType(UIDList), next
  otherwise ─> global holder (module-global FPHashTable)
           NULL? -> alloc FPHashTable 16B + init (128 × 24B entries)
                    init succeeds -> publish into holder, otherwise free
           lookup(key from marker) ─> found:
              entry -> tombstone, backward reclamation
              if reclamation succeeds and payload != 0: IOFreeType(FPSecureTunnel, payload)
  empty list ─> IOFreeType(IOUCCtx), cell = 0
```

```mermaid
flowchart TD
  S0["stop / _kratpzs81h(cell)"] --> S1{"list empty?"}
  S1 -->|"yes"| S9["IOFreeType(IOUCCtx), cell = 0"]
  S1 -->|"no"| S2{"node.marker == SUCCESS marker?"}
  S2 -->|"yes"| S3["IOFreeType(UIDList), next node"]
  S3 --> S1
  S2 -->|"no"| S4{"global FPHashTable holder NULL?"}
  S4 -->|"yes"| S5["alloc FPHashTable 16B + init 128 x 24B entries<br/>publish on success, free otherwise"]
  S5 --> S6["lookup(key from marker)"]
  S4 -->|"no"| S6
  S6 -->|"found"| S7["entry -> tombstone, backward reclamation"]
  S7 -->|"reclaimed and payload != 0"| S8["IOFreeType(FPSecureTunnel, payload)"]
  S8 --> S3
  S7 --> S3
  S6 -->|"not found"| S3
```

- The node discriminator (`+0`) is computed from a string by a djb2-style recurrence (seed 5381,
  `33*h + byte`) reduced modulo `2^32-1`; zero is rejected. The marker (`+4`) is taken from the
  "tunnel" candidate field. Thus insertion, per-context accounting and cleanup are consistent on the pair
  (discriminator, marker) — **conditionally**.
- The hash table uses open addressing with tombstones and backward reclamation; the occupancy counter
  in the header changes only on empty<->occupied transitions.
- Interestingly, teardown can **create** shared state (lazy creation of the table when a client is
  destroyed).
- The name `UIDList` is the original type name, but the reports explicitly warn that it does not prove a link to
  a UID, a Mach name, an entitlement or process identity.

---

## 5. AES Binding: FairPlayIOKit -> IOAESAccelerator

```text
initKernelAESHW
  retain provider
  IOBufferMemoryDescriptor::inTaskWithOptions(...) (physicalMask = 0)
  prepare(0)  (vtbl +0x218)
  getBytesNoCopy() (vtbl +0x308) -> cached pointer
  readiness = 1

kext wrappers (4 of them) ──> IOAESAccelerator::performAES (descriptor overload, vptr+0x890)
                            8 register + 3 stack arguments (including completion,
                            which the decompiler had missed)
     ├─ immediate branch
     └─ queued branch:
          IOCommandPool::getCommand(true)
          command: in/out descriptors, length, IV ptr, operation,
                   opaque key-data ptr, offsets, callback, context
          IOCommandGate::runAction(_queueLocked, cmd)
             callback == NULL -> commandSleep(cmd)
             completion -> complete descriptors;
                           callback ? returnCommand+callback : commandWakeup

cleanupKernelAESHW
  complete(0) (vtbl +0x220), cached ptr = 0, release descriptor
  release provider, readiness = 0
```

```mermaid
sequenceDiagram
  participant W as kext wrapper
  participant A as IOAESAccelerator performAES
  participant CP as IOCommandPool
  participant G as provider IOCommandGate
  W->>A: performAES (8 register + 3 stack args, incl. completion)
  alt immediate branch
    A-->>W: result
  else queued branch
    A->>CP: getCommand(true)
    CP-->>A: command
    A->>A: fill in/out descriptors, length, IV ptr, operation, opaque key-data ptr, offsets, callback, context
    A->>G: runAction(_queueLocked, cmd)
    opt callback == NULL
      G->>G: commandSleep(cmd)
    end
    G->>G: completion - complete descriptors
    alt callback set
      G->>CP: returnCommand
      G-->>W: callback
    else no callback
      G->>G: commandWakeup
      G-->>W: return after wakeup
    end
  end
```

```mermaid
stateDiagram-v2
  [*] --> NotReady
  NotReady --> Ready : initKernelAESHW
  Ready : provider retained
  Ready : IOBufferMemoryDescriptor prepared (vtbl +0x218)
  Ready : getBytesNoCopy cached (vtbl +0x308)
  Ready : readiness = 1
  Ready --> Ready : _performHWAESOnGlobalBuffer
  Ready --> NotReady : cleanupKernelAESHW
  NotReady : complete(0) (vtbl +0x220), cached ptr = 0
  NotReady : descriptor and provider released, readiness = 0
```

- **Workloop/gate.** `IOWorkLoop` has its own internal gate (owner = workloop, default action
  `_maintRequest`), through which `addEventSource`/`removeEventSource` go. The AES provider has
  a separate gate (owner = provider, no default action), to which `_queueLocked` is passed explicitly.
  The original instructions reproduced attach/detach/reattach and duplicate-add of the provider's gate.
- **Dispatch inside the kext.** Several call sites with obfuscated target selection (based on the
  recovered frame context) lead to a CBC helper, a record classifier and a record dispatcher; a separate
  chain through a cleanup adapter leads to `cleanupKernelAESHW`. These are **conditional** mappings
  (they depend on actual frame values).
- **Wait events.** AES events are registered in the same global wait-hash table as ports
  (port events — event 0, AES — a nonzero event pointer); shared code does not mean shared
  queues.
- The internals of the key material and provider policy were deliberately not emulated in the reports
  (the key is represented as an opaque pointer).

---

## 6. Daemon Mach Infrastructure That Passes Through the Kernel

This group of reports connects the CF run loop in `fairplayd` with kernel code, using a single private
namespace with explicit port names:

| Name (private namespace) | Object |
| --- | --- |
| `0x507` | run loop port set |
| `0x607` | dispatch-root port (guarded, context = queue pointer) |
| `0x707` | `mk_timer` receive right |
| `0x807` | wake port |
| `0x303` / `0x403` | service receive ports (RPC502/700 destinations in the fixtures) |

```text
CF run loop (fairplayd)
  root port construct (options ABI 24 B, guard, insert into set 0x507)
  mk_timer_create (trap -91): zone 168 B, receive 0x707, kernel send ref, insert into set
  mk_timer_arm -> expiration: 48 B msg (24 hdr + 24 zero) + 68 B trailer -> enqueue
  wake send (Mach -47): copy-send, kmsg, policy, enqueue; 92 B (hdr + trailer with context)
  mach_msg receive on the port set:
      1) timer/wake message -> CF handler
      2) service message (RPC502) -> MIG502 stub -> application
```

```mermaid
flowchart LR
  subgraph PS["port set 0x507 (CF run loop)"]
    ROOT["0x607 dispatch-root port<br/>(guarded, context = queue ptr)"]
    TMR["0x707 mk_timer receive right"]
    WAKE["0x807 wake port"]
    SVC["0x303 / 0x403 service receive ports"]
  end
  TC["mk_timer_create (trap -91)"] --> TMR
  EXP["mk_timer_arm -> expiration<br/>48 B msg + 68 B trailer"] --> TMR
  WS["wake send (Mach -47)<br/>92 B, trailer with context"] --> WAKE
  RPC["kernel RPC502"] --> SVC
  PS --> RCV["mach_msg receive on port set"]
  RCV -->|"timer/wake message"| CFH["CF handler"]
  RCV -->|"service message"| MIG["MIG502 stub -> application"]
```

- An early error was corrected: the port options ABI is 24 B, not 16 B (the caller zeroes the last
  8 bytes, the kernel copies all 24).
- The wake message carries in its trailer the run loop context stored in the wake port's context; the scalar and
  vector (aux) send variants produce identical results.
- VM message 4801: the kernel has a registered receiver that validates the kmsg, handles the
  sentinel for deleted objects and calls the same VM leaf as the trap -12 path (the daemon's request is
  structurally compatible with the kernel contract after the header changes 24->32 B).
- Two roots of the sender's map were analyzed separately: `task->map` (`_get_task_map`) and
  `thread+0x428` (current map, used by the send prefix); they can diverge.

---

## 7. Underlying Kernel Mechanisms on the Message Path

### 7.1 kmsg Allocation (zalloc)

```text
startup: zone_bootstrap -> capacity policy (_sane_size, max_cpu+1)
         phase6 kmem (13 registrations) -> phase7 zalloc (136 registrations,
         sorted by rank: rank0 magazine bootstrap ... rank3 IPC zones)
         "ipc kmsgs": 192-byte zone record, leading view = self ptr + per-CPU stats

kmsg alloc:  per-CPU magazine ─ empty ─> shared magazine / depot
                                         └─> partial page + bitmap allocation
                                         └─> prefill (two partition lists) / wait-arm
kmsg free:   revalidate zone/offset -> per-CPU magazine (swap with the spare)
                                    └─> deeper release: bitmap bit, u16 count, relink metadata
zone observers: arm (bit4, assert_wait(Z+0x20)) / release followup (clear bit4, wakeup)
```

These reports are needed so that, in the RPC emulation, kmsgs are allocated by the original allocator code
rather than by a model; for FairPlay they do not add any new ports or messages.

### 7.2 waitq, turnstile, receiver handoff

- Port initialization: waitq, turnstile queue, receiver membership, wait result,
  priority word, thread state; five families reach `thread_block` with the receiver enqueued,
  three abort without insertion.
- The sender consumes the "producer's" ready memory image without repairing fields and either publishes
  the message directly to a waiting receiver (handoff) or enqueues it.
- An arithmetic error in the early reports was corrected: the priority-word threshold is 65536, not 4096.
- The no-senders notification (44 B) goes through receiver selection, membership removal, CPU list
  staging and the scheduler fast path.

### 7.3 VM copy objects

The chain "range cursor -> entry eligibility -> type-2 copy -> copyout" has been recovered up to the point
of map insertion: empty storage yields a failure; populated storage yields a single-entry type-2 copy, its
relocation, address publication and entry into map insertion. This is the mechanism by which the RPC reply
reaches `kernel_map` in the constructor (section 3.3).

### 7.4 Kernel Initialization (Context for `mach_ipc`)

A separate series of continuous emulations of the kernel's original `main`:

```text
original main
  serialized device tree (/cpus, cluster-type, arm-io) -> CPU topology
  SPTM boot record (magic gate) -> pmap context, pool, CPU init
  scheduler bootstrap: processor set, bootstrap processor, 4 callouts
  startup registry: 3519 entries, 115 unique callbacks, sorting
     phase1: 392 callbacks (tunables, boot-args, per-CPU, SFI, Mach-O UUID -> snprintf)
     phase2 "timeouts": 10 callbacks (DT/chosen/boot-arg precedence, saturation)
     phase3 "locks": stopped before the first call
  ...
  phase14 "mach_ipc": entry 123 -> MIG hash initializer   [NOT YET REACHED]
```

```mermaid
flowchart TD
  M0["original main"] --> M1["serialized device tree<br/>(/cpus, cluster-type, arm-io) -> CPU topology"]
  M1 --> M2["SPTM boot record (magic gate)<br/>-> pmap context, pool, CPU init"]
  M2 --> M3["scheduler bootstrap: processor set,<br/>bootstrap processor, 4 callouts"]
  M3 --> M4["startup registry: 3519 entries,<br/>115 unique callbacks, sorted"]
  M4 --> P1["phase1: 392 callbacks"]
  P1 --> P2["phase2 timeouts: 10 callbacks"]
  P2 --> P3["phase3 locks: stopped before first call"]
  P3 -.->|"not yet reached"| P14["phase14 mach_ipc: entry 123<br/>-> MIG hash initializer"]
```

Practical significance for FairPlay: the identity of the kernelcache is confirmed (the UUID formatted by the
original `_snprintf` matches the embedded one), as is the order in which IPC zones are created and
MIG is registered. The reports explicitly note that the device tree and boot-args are environment inputs
that `fairplayd` does not directly influence.

---

## 8. Methodology

| Method | How it was applied |
| --- | --- |
| Static analysis (IDA, nlist, LC_FUNCTION_STARTS, chained fixups) | function boundaries, exact names where nlist exists, binding of vtable slots and PAC diversity |
| Private CPU/RAM emulation of the original instructions | the main method: "continuous" runs from the real entry with declared fixtures; external APIs are explicit result models |
| Independent replay and "oracles" | re-execution and byte-for-byte reconstruction of the resulting structures (kmsg, queues, records) |
| SMT/bit-vector proofs (QF_AUFBV) | peeling obfuscated "banks" (PAC target selection), proving equivalence of status predicates, widths and bounds |
| Mutation controls | replacing individual instructions with NOPs must break publication — a check that the effect is really produced by the code |
| Assumption register | every report contains an assumption register with falsification probes and quality gates |
| Historical live trace (ZUT) | only a failed UserClient open; no live exchange |

The typical form of a result is a "conditional source contract": behavior is proven for the
original code under explicitly listed assumptions (ordinary return, stable table epochs,
logical PAC), but has not been observed natively.

---

## 9. Key Findings

1. **kext->daemon RPC model.** The kext addresses the daemon through host special ports (17 for RPC502, 34 for
   RPC700), using a per-thread special reply port that outlives individual RPCs; MIG
   put/dealloc reply are no-ops in this kernel.
2. **Constructor request = file name (OOL) + cputype/subtype/origin.** Reply: a fixed
   136-byte record into `FPAppSecurityInfo` and an OOL page that is mapped into `kernel_map` and
   wired; then `KBCryptShared`/`KBCrypt` are created.
3. **The audit trailer is zero.** The daemon receives the request from the kernel with a zero audit token; the
   initiator's identity is conveyed only via the `origin` scalar.
4. **The UserClient stores a raw `task_t`** (not a Mach name) and passes it to the provider in selector 21;
   start unconditionally returns success.
5. **The object model was recovered through typed allocations** (`IOUCCtx`, `UIDList`,
   `FPHashTable*`, `FPSecureTunnel`, `FPTTLV*`, `FPMessage*`, `KBCrypt*`, `FPAppSecurityInfo`).
6. **FPTTLV is a single format** for selector 26 commands, query replies, schema/ADID fields and
   nested FPMessages; it is stored in memory in masked form.
7. **Link to ADID**: the key sought by the kernel's early schema parser is present in all 12
   saved ADID Avp packets.
8. **AES goes through the standard IOKit pipeline** `performAES` -> `IOCommandPool` ->
   `IOCommandGate::runAction(_queueLocked)` -> sleep/wakeup or callback.
9. **Corrections to early reports**: options ABI is 24 B; priority threshold is 65536; selector 21
   output count is variable; `mig_get_reply_port` returns 0.
10. **The kext's internal `arc4random` is a stub** that prints a warning and returns zero on the
    session-state initialization path (a build artifact, already noted in the baseline triage).

---

## 10. Open Questions

- **Not a single successful live** daemon<->kext **transaction**: all RPC502/700 and selector paths
  are proven only in private emulation; the ZUT trace contains only a failed UserClient open.
- **The RPC700 receiver** (host slot 34) has not been identified; the contents of slots 17/34 on a live system
  are unknown.
- **The selector 21 ABI** (552 B packet, packet producers) is incomplete; the meaning of the capability bits and
  of the third query value is unknown.
- **The Avp selector 100 -> selector 26 bridge** has not been established; the key match is only structural.
- **Publication of the `KBCrypt` context** into the global list and generation of the constructor's returned
  token were not reached; object identity across constructor/page/close is conditional.
- **PAC is modeled logically**; native authentication was not verified; the actual values of
  frame contexts for obfuscated call sites are not proven.
- **Native allocator/VM effects** (free, wiring, ownership, reference balance) are assumptions.
- **The `mach_ipc` start** (phase 14, MIG hash initializer) has not yet been reached by continuous emulation;
  invocation of the installed scheduler callouts has not been observed.
- **The semantics of type names** (`UIDList`, `FPSecureTunnel`) are not confirmed by behavior.
- The sequence of creation, use and destruction of the special reply port under thread
  contention has not been studied (a single private CPU).

---

## Sources

**Kernel RPC and rights (kext -> fairplayd)**
- kernel_rpc_request_report.md
- kernel_rpc_transport_report.md
- kernel_special_reply_report.md
- kernel_send_right_lifecycle_report.md
- kernel_user_copyout_report.md
- kernel_task_map_report.md
- kernel_vm_mig_report.md

**Daemon CF run loop in the kernel (ports, timers, wake)**
- kernel_root_port_construct_report.md
- kernel_timer_port_create_report.md
- kernel_timer_expiration_delivery_report.md
- kernel_wake_send_ingress_report.md

**waitq / turnstile / scheduler**
- kernel_waitq_enqueue_report.md
- kernel_waitq_receiver_report.md

**VM copy objects**
- kernel_vm_range_cursor_report.md
- kernel_vm_entry_copy_report.md
- kernel_type2_copyout_report.md
- kext_vm_copyout_bridge_report.md
- kext_port_vm_report.md

**zalloc / IPC zones**
- kernel_zone_startup_report.md
- kernel_zone_boot_order_report.md
- kernel_zone_boot_inputs_report.md
- kernel_zone_refill_report.md
- kernel_zone_prefill_callers_report.md
- kernel_zone_retirement_report.md
- kernel_zone_bitmap_release_report.md
- kernel_zone_observer_event_report.md

**Kernel initialization**
- kernel_secure_dt_execution_report.md
- kernel_sptm_boot_inputs_report.md
- kernel_scheduler_bootstrap_execution_report.md
- kernel_startup_registry_abi_report.md
- kernel_tunable_batch_execution_report.md
- kernel_uuid_formatter_execution_report.md
- kernel_timeout_execution_report.md

**Kext text-crypt session (constructor / page / close)**
- kext_constructor_request_report.md
- kext_constructor_reply_state_report.md
- kext_security_record_report.md
- kext_provider_initialize_report.md
- kext_startup_hardware_bridge_report.md
- kext_cold_init_report.md
- kext_page_context_report.md
- kext_close_report.md
- kext_mapped_cleanup_report.md
- kext_context_retirement_report.md

**AES / IOKit workloop**
- kext_aes_handoff_report.md
- kext_aes_dispatch_report.md
- kext_buffer_report.md
- workloop_gate_attachment_report.md

**UserClient: lifecycle, selectors, transfer**
- userclient_context_lifecycle_report.md
- kext_query_getter_values_report.md
- userclient_transfer_boundary_report.md
- userclient_zero_tag_provider_report.md
- userclient_caller_return_report.md
- userclient_entry_execution_report.md

**UserClient: FPTTLV parser and records**
- userclient_fpttlv_entry_report.md
- userclient_container_staging_report.md
- userclient_input_reader_report.md
- userclient_early_header_report.md
- userclient_early_node_report.md
- userclient_early_data_report.md
- userclient_early_writer_report.md
- userclient_early_payload_report.md
- userclient_early_publication_report.md
- userclient_record_metadata_report.md
- userclient_record_nodes_report.md
- userclient_record_writer_report.md
- userclient_record_publication_report.md
- userclient_parser_cleanup_report.md
- userclient_nonzero_tag_record_report.md
- userclient_nonzero_tag_completion_report.md

**UserClient: commands, query, serialization**
- userclient_command_dispatch_report.md
- userclient_populated_command_lookup_report.md
- userclient_populated_cleanup_report.md
- userclient_query_records_report.md
- userclient_query_writer_report.md
- userclient_query_publication_report.md
- userclient_query_failure_report.md
- userclient_serializer_extent_report.md
- userclient_serializer_emission_report.md
- userclient_auxiliary_copy_report.md

**UserClient: schema, messages, fallback**
- userclient_early_schema_report.md
- userclient_schema_search_report.md
- userclient_schema_scalar_report.md
- userclient_schema_registry_report.md
- userclient_schema_lookup_result_report.md
- userclient_message_attributes_report.md
- userclient_message_initialization_report.md
- userclient_message_parser_report.md
- userclient_message_failure_report.md
- userclient_failure_fallback_report.md
- userclient_fallback_parser_report.md
- userclient_fallback_metadata_report.md
- userclient_zero_tag_unwind_report.md
- userclient_zero_tag_return_report.md

**UserClient: UIDList and hash table**
- userclient_discriminator_origin_report.md
- userclient_uidlist_publication_report.md
- userclient_uidlist_replacement_report.md
- userclient_uidlist_cleanup_report.md
- userclient_replacement_bootstrap_report.md
- userclient_hash_table_bootstrap_report.md
- userclient_hash_table_initializer_report.md
- userclient_hash_table_lookup_report.md
- userclient_hash_table_reclamation_report.md

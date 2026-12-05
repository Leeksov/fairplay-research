# Live Observations: FairPlayIOKit Transport, Client Daemons and Their IPC

This part of the repository is a series of `live_*` reports that check the static FairPlay model against an installed system (macOS builds `26C5035r` and `26C5047e`, arm64e). The central object is the kext `FairPlayIOKit` (`com.apple.driver.FairPlayIOKit`) and its user client `com_apple_driver_FairPlayIOKitUserClient`, to which the userspace daemons `fairplayd`, `lskdd`, `adid` and `fairplaydeviceidentityd` (FPDI) connect over the ordinary IOKit Mach transport. The reports trace every step: publication of the IOKit main port, matching, opening the connection, the synchronous method call (MIG 2865/2965), building the reply, and then the connection lifecycle all the way to task termination. Separate branches describe the "side" channels: host-special ports and kernel-initiated RPCs 502/700, launchd activation of the daemons, the XPC interfaces of FPDI and `lskdd`, and third-party kernel services (the AES accelerator, IOAV/DisplayPort) that individual selectors reach.

Methodologically this is a "bridge" between static analysis (IDA, chained fixups, fileset comparison) and real behavior: some facts are confirmed by native control experiments on the live system, some by offline replay of the original instructions in Unicorn, and some remain conditional — and the reports state this explicitly.

---

## 1. Components and Binaries

### 1.1 Summary Table

| Component | Type | Role in this area | Key interfaces |
| --- | --- | --- | --- |
| `FairPlayIOKit` (kext) | Kernel extension in the boot kernel collection | Provider (`IOService`) + user client; implements 17 synchronous selectors | `getTargetAndMethodForIndex`, `sMethods` (40 slots), obfuscated provider methods |
| `com_apple_driver_FairPlayIOKitUserClient` | `IOUserClient` subclass | Accepts calls from daemons, stores task/provider/mode, proxies to the provider | client +216 B — provider, +224 B — task, +232 — context, +240 — mode |
| IOKit (kernel, `IOUserClient.cpp`) | Kernel | MIG server for subsystem `[2800, 2892)`, matching, open, method dispatch, finalization | 2881/2981, 2802/2902, 2862/2962, 2865/2965, 2877/2977 |
| `IOKit.framework` (userspace) | Framework | `IOMainPort`, `IOServiceGetMatchingServices`, `IOServiceOpen`, `IOConnectCallStructMethod` | MIG stubs, reply-port cache |
| `libsystem_kernel` | Library | `mach_msg2_trap`, thread-local MIG reply port | reply queue |
| `fairplayd` | Daemon | FairPlayIOKit client; in the archived RAX trace — open is refused | open 2862 → `0xe00002c2` |
| `lskdd` | Daemon | FairPlayIOKit client (selectors 1, 6, 18, 19); Mach service `com.apple.lskdd` (request 1200), XPC `com.apple.lskdd.xpc` | `bootstrap_check_in`, `CFMachPort`, kqueue |
| `adid` | Daemon | FairPlayIOKit client (shared 96 B selector 26 request); XPC server for `akd` | XPC peer audit tokens, no-senders |
| `fairplaydeviceidentityd` (FPDI) | Daemon | FairPlayIOKit client (selectors 26, 40); XPC service `com.apple.fairplaydeviceidentityd`; periodic XPC activity | sandbox profile, DeviceIdentity |
| `mobileactivationd` | Daemon | Issues the DeviceIdentity certificate over HTTP | `NSURLSession`, AppleKeyStore user client |
| `launchd` | PID 1 | On-demand activation, publication of host-special ports | `host_set_special_port` (MIG 413), reason `ipc (mach)` |
| `symptomsd-diag` / `AutoBugCaptureCore` | Daemon | Receiver of `lskdd` fallback diagnostics | `com.apple.symptom_diagnostics`, `DiagnosticsServiceInterface` |
| `managedappdistributiond` / `...agent` | Daemons | Candidates for receiving RPC 700 via host slot 34 | `NSXPCListener`, Swift `XPCListener` |
| `IOAESAccelerator` / `AppleS8000AESAccelerator` | Kernel service | Kernel AES service for selectors 30, 32–35 | descriptor-based `performAES` |
| `IOAVService` / `AppleSTDP2700` | Kernel display services | External exchange for selector 31 ("Hoover") | `createAUPPacket(OSData*)` |

The component relationships described in the table:

```mermaid
flowchart LR
    subgraph User["Userspace"]
        fairplayd["fairplayd"]
        lskdd["lskdd"]
        adid["adid"]
        FPDI["fairplaydeviceidentityd (FPDI)"]
        akd["akd"]
        mad["mobileactivationd"]
        symp["symptomsd-diag"]
        launchd["launchd (PID 1)"]
        IOKitFW["IOKit.framework + libsystem_kernel"]
    end
    subgraph Kernel["Kernel"]
        IOKitK["IOKit MIG server (IOUserClient.cpp)"]
        UC["com_apple_driver_FairPlayIOKitUserClient"]
        Prov["FairPlayIOKit provider"]
        AES["IOAESAccelerator / AppleS8000AESAccelerator"]
        IOAV["IOAVService / AppleSTDP2700"]
    end
    fairplayd --> IOKitFW
    lskdd --> IOKitFW
    adid --> IOKitFW
    FPDI --> IOKitFW
    IOKitFW -->|"Mach / MIG"| IOKitK
    IOKitK --> UC
    UC --> Prov
    Prov -->|"sel 30, 32-35"| AES
    Prov -->|"sel 31"| IOAV
    akd -->|"XPC"| adid
    FPDI -->|"DeviceIdentity request"| mad
    lskdd -->|"fallback diagnostics"| symp
    launchd -->|"on-demand activation"| lskdd
    launchd -->|"on-demand activation"| FPDI
```

### 1.2 User Client Selector Table

The router `getTargetAndMethodForIndex` checks `selector-1 <= 39`, takes the bitmask of valid slots, and reads a 48-byte `IOExternalMethod` record (all with flags 3, null target, zero this-adjustment). 17 of 40 slots are populated; the set is identical between the "pinned" build and the installed build.

| Sel | User client member | In / Out, B | What it does (architecture level) | Main client |
| ---: | --- | ---: | --- | --- |
| 1 | `uOxAg` (virtual thunk) | 0 / 4 | Query to the LSKD core, returns a 4-byte word | `lskdd` (startup) |
| 6 | `initKextSession` | 32 / 32 | Session initialization; two task-backed descriptors, copy-back of the second | `lskdd` (startup) |
| 16 | `DSSessionDongleProcessKey` | 608 / 608 | The provider immediately returns a constant error — effectively a stub | — |
| 18 | `ProcessEncryptedData` | 3096 / 3096 | Task-backed span through a kernel memory descriptor; provider status inside the structure | `lskdd` |
| 19 | `GetReEncryptionVault` | 3088 / 3088 | Scalar token + reply-backed data; returns a length | `lskdd` |
| 20 | `ucDecryptOneSample` | 32 / 32 | Passes sample arguments and the task to a protected dispatcher | — |
| 21 | `ucRunVersioned` | 552 / 552 | Versioned "run"; multi-mode dispatcher with stream descriptors | `fairplayd` (expected) |
| 22 | `ucGetVersion` | 0 / 4 | Version | — |
| 23 | `ucGetProtocolCapabilities` | 0 / 4 | Protocol capabilities | — |
| 26 | `ucSendFPMessage` | 16 / 16 | Descriptor (address+length) of a buffer in the client task; the kernel reads/writes it via UPL | `adid`, FPDI |
| 30 | `ucGenerateSeed` | 1028 / 1028 | Provisioning record, via the AES service | — |
| 31 | `ucExchangeWithHoover` | variable | `OSData` exchange with the display service `AppleSTDP2700` | — |
| 32 | `ucGetEncryptedSeedSegment` | 124 / 16 | Via `IOAESAccelerator` | — |
| 33 | `ucGenerateInFieldSeed` | 2052 / 2052 | Provisioning, AES service, readback into the reply | — |
| 34 | `ucEncryptSUInfo` | 2008 / 2008 | Reply-backed staging, AES readback | — |
| 35 | `ucEncryptWithWrappedKey` | 140 / 140 | Reply-backed staging, AES readback of 16 B | — |
| 40 | `ucSendFPDIMessage` | 32 / 32 | Task span through a kernel buffer, copy-back even on a constant provider error | FPDI |

Member names come from the original nlist entries; the providers behind them are obfuscated (short random names). For selector 31 both size fields equal the "variable size" sentinel, which the flags-3 adapter checks.

### 1.3 Builds and Image Provenance

The reports strictly record which binary is being analyzed:

- the boot kernel collection is selected via `kmutil inspect`, the kext UUID is checked against `kmutil showloaded`, the kernel UUID against `kern.uuid`;
- the fileset is unpacked (`ipsw kernel dec`) and its hash is recorded;
- the "pinned" build (older, with decompilation) and the "installed" build are compared word by word: for example, for the selector 26 core, 92 of ~50k words differ, and all of them are `ADRP`/`ADD`/`LDR` with relocated offsets. This makes it possible to carry previously proven properties over to the installed build.

---

## 2. Overall Flow: From Daemon to Provider and Back

### 2.1 Service Discovery and Open

```mermaid
sequenceDiagram
    participant D as Daemon (fairplayd / lskdd / adid / FPDI)
    participant K as Kernel IOKit
    D->>K: IOMainPort - host RPC 205/305, copy send right from host-special slot 3
    D->>K: version probe - MIG 2877/2977
    Note over D: IOServiceMatching("com_apple_driver_FairPlayIOKit")
    D->>K: IOServiceGetMatchingServices - MIG 2881
    K-->>D: 2981 - IOUserIterator (send right)
    D->>K: IOIteratorNext - MIG 2802
    K-->>D: 2902 - service send right
    D->>K: IOServiceOpen(type 0) - MIG 2862
    Note over K: newUserClient, attach, start(provider, task, mode), IOUserClientCreator label
    Note over K: register owner (IOUserClientOwner, 48 B), export connection port
    K-->>D: 2962 - complex reply with connection port
```

Key observations:

- **Main port.** The kernel IOKit initializer stores the main port and publishes a send right in host-special slot 3. Two `IOMainPort` calls in one task yield two user references under the same name.
- **Matching.** Request 2881 decodes a binary dictionary (on the wire — a single `IOProviderClass` entry, 64 B), queries the registry and wraps the result in an `IOUserIterator`. The legacy request 2804 returns `kIOReturnUnsupported` on the installed kernel. Whether `IOCompatibilityMatch` is added depends on the process (translated processes) and on the `IOServiceCompatibility` metaclass.
- **Iterator.** When exhausted, `IOIteratorNext` returns 0 but `IOIteratorIsValid` is true; a reset returns the same service again (the registry entry ID was observed to be stable). Retaining the right across a reset gives 2 user references under one name.
- **Native headers.** The native verifier captured five synchronous exchanges (main port → open) and compared ten Mach messages with those of the archived `fairplayd` guest: they match byte for byte after masking task-local names.
- **Result of an unprivileged open.** For the unprivileged verifier, open 2862 completes with Mach status 0, but the 52-byte complex reply 2962 carries a null connection and the application status `0xe00002c2` (`kIOReturnNotPrivileged` class). Exactly the same reply is recorded in the archived `fairplayd` RAX trace. Permission to open is granted by the entitlement `com.apple.private.FairPlayIOKitUserClient.access` (confirmed in the code signatures of the `adid` and `fairplayd` binaries); entitlement variants determine the client `mode` (for example, "Virtual").

### 2.2 Ordering Within Open and Client Attribution

The open report shows the order inside the kernel:

1. type-zero open → `attach` and `start` of the user client (the start adapter passes the provider the mode from client+240 and the task from client+224, plus the address of the context cell);
2. only after that does the kernel write the property `IOUserClientCreator` = `"pid N, <proc_name>"` — based on the process handling the request;
3. then the owner task is registered (lookup in the client list, a new entry on a miss);
4. the object is returned for export of the connection port.

Consequence: the presence of `adid` and `fairplayd` child entries in the registry only proves a successful open by the corresponding process; it says nothing about specific method calls. A registry snapshot on `26C5047e` showed one FairPlayIOKit service and four attached user clients.

`IOConnectGetService` is useless for this class: FairPlay inherits `IOUserClient::getService()`, which returns null, so request 2817 gets a status-only `kIOReturnUnsupported` reply.

### 2.3 Synchronous Method Call

```mermaid
sequenceDiagram
    participant D as Daemon
    participant FW as IOKit.framework
    participant MIG as Kernel MIG server (2865)
    participant UC as User client member
    participant P as Provider
    D->>FW: IOConnectCallStructMethod(conn, sel, in, inLen, out, outLen)
    FW->>MIG: inline request 2865 = 84 B + align4(inLen), scalars = 0
    Note over FW,MIG: dest = connection (COPY_SEND), local = MIG reply port (MAKE_SEND_ONCE)
    Note over MIG: size checks - inLen == declared, outCap == declared (fixed)
    Note over MIG: IOExternalMethodArguments - input request-backed, output reply-backed, distinct pointers even for one daemon buffer
    MIG->>UC: getTargetAndMethodForIndex, 48 B record
    UC->>P: call with provider (client+216), task (client+224)
    P-->>UC: provider status
    Note over UC: provider status written into the output structure
    UC-->>MIG: W0 (outer IOKit status), usually 0
    MIG-->>D: reply 2965 inline - 40 B header + structure
    Note over D: 56 B for 4 B output, 604 B for 552 B output (selector 21)
```

The single most important architectural fact, repeated in nearly every selector report: **two status channels**.

| Channel | Where | Meaning |
| --- | --- | --- |
| Outer IOKit return | Mach reply status / return value of `IOConnectCallStructMethod` | Transport, size and descriptor-setup errors |
| Provider status | A field inside the output structure (e.g., OUT+`0x224` for selector 21, OUT+`0xc14` for selector 18) | Result of the obfuscated provider |

The provider can return a non-zero embedded status alongside a zero outer return. Daemons (`lskdd`) check the outer status first and only then read the embedded field. For selector 21 the number of output bytes (the "mutable count") is copied to OUT+`0x220` only when the provider status is zero.

Envelope sizes do not distinguish selectors with identical sizes: 1, 22 and 23 all produce an 84 B request / 56 B reply. Therefore a Mach traffic capture alone cannot attribute a call to a specific selector — this requires the selector from the request body or correlation with a member call in the kernel.

### 2.4 MIG Reply Port and Reply Queue

- IOKit stubs take the reply name from the thread-local MIG cache. In the archived `fairplayd` trace, one guest reply-port name is used in 16 of 22 complete exchanges, including all five discovery/open exchanges.
- A cache miss reaches the kernel port constructor; the kernel publishes a receive right in the task and returns a 32-bit name, which `libsystem_kernel` caches on the thread.
- Natively: two threads — two different reply names, stable across `IOMainPort` calls and replaced after an explicit retire. A new reply queue advances by 2 messages in `IOMainPort`, by 1 during matching and by 1 during `IOIteratorNext`; at the checkpoints the queue is empty and has no outstanding send-once rights.
- The open reply (2962) is handled as follows: the framework copies the connection name even when the provider result is non-zero — which is exactly why the trace shows a null connection next to an error.

### 2.5 Tracing and Attribution

Several reports focus on *what can be proven from traces*:

- **MIG trace IDs.** The kernel builds MIG marker event IDs not from the message number but from the **Sandbox filter index** of the dispatcher entry. For 2865, index 117 yields markers `0xff0001d5/0xff0001d6`, whereas the `ktrace` catalog labels `0xff002cc4` as `MSG_io_connect_method`, encoding the message number. As a result, six pairs of IOKit markers receive *someone else's* names in `ktrace decode` (for example, a marker labeled `MSG_mach_notify_no_senders` can bracket `io_connect_get_service`). The label cannot be treated as a right-lifetime event.
- **Mach trap trace.** The `mach_msg2_trap` dispatcher can record two task-local names (connection and reply) and, separately, the transport result on exit. Together with same-thread MIG markers for 2865 this identifies a generic IOKit method dispatch, but not the selector and not the connection→client binding.
- **Selector 21 correlation.** Neither the archived trace nor the native verifier contains a single 2865/2965: both received a null connection. A native selector 21 transaction remains unobserved.

### 2.6 Locking, Close and Termination

```mermaid
stateDiagram-v2
    [*] --> Active: open
    Active --> Active: method (shared or exclusive rwlock, ++activeIPC)
    Active --> PhaseOne: close (exclusive lock, ++activeIPC)
    PhaseOne: phase-one terminate
    PhaseOne: inactive, termination notifiers
    PhaseOne: destroyUserReferences (port to client link broken)
    PhaseOne --> FinalizeDeferred: activeIPC still held
    FinalizeDeferred --> FinalizeQueued: last activeIPC exit, client inactive, schedule finalize
    PhaseOne --> FinalizeQueued: no IPC outstanding
    FinalizeQueued: finalize queue, IOService terminateWorker
    FinalizeQueued --> PhaseThree: inherited IOService finalize
    PhaseThree: client/provider stop pair
    PhaseThree: stop worker checks finalized bit
    PhaseThree --> Stopped: FairPlay stop() override
    Stopped: provider context cleaned up
    Stopped --> [*]
```

- The synchronous method wrapper can take the per-client rwlock in shared or exclusive mode; close is always exclusive. Both increment a separate active-IPC counter; the common exit decrements it and, if finalization was deferred, schedules it before releasing the lock. Two live registry properties confirm "default locking", but the mode of specific calls is unknown.
- `destroyUserReferences` in phase one can remove the Mach connection port ↔ user client link before the finalization queue runs.
- **Task termination.** IOKit receives a task-phase-one hook before the Mach namespace is destroyed (for DriverKit). Destroying the namespace can release the last connection send right and trigger no-more-senders. Later, the task-phase-two hook removes the departing task's owner entries and can call FairPlay `clientDied` without waiting for no-senders.
- **IOSurface controls.** On the verifier's own `IOSurfaceRoot` connections: after close, the connection stops reporting its class and registry ID before the child entry disappears from the provider; with an extra user reference the name survives close as a dead name.
- **Notifications.** The four FairPlay children were found by walking the provider's direct children (class matching returned a null iterator — user clients are not matched the normal way). A general-interest registration on them is accepted; on the IOSurface control a 96 B termination wake and a 124 B interest event arrived. No FairPlay events arrived during the observation windows.
- **App suspension.** IOKit can deliver `kIOMessageTaskAppSuspendedChange`, but the FairPlay user client and provider inherit `IOService::message` (returns unsupported), and the suspension-interest property is absent from the provider and from the `fairplayd`/`adid` clients.

### 2.7 Mach Namespace and Tasks

Requests 3200/3223/3239 (task namespace queries) use a common task→space converter with "flavors": 3200 admits only the control kind, 3223/3239 admit control and read. This explains why some task capability flavors return a null conversion on the control process.

---

## 3. Selector 26 (`ucSendFPMessage`): Address-Based Exchange With the Client Task

Selector 26 is the main "messaging" path for `adid` and FPDI. Its distinguishing feature is the 16 B input/output: it is a `{address, length}` descriptor of a buffer in the client's address space, not the data itself.

```mermaid
flowchart TD
    D["daemon: 96 B buffer (in == out)"] -->|"IOConnectCallStructMethod(sel 26, addr+len)"| UC["user client takes task<br/>(client+224, stored at open 2862)"]
    UC --> MD["IOMemoryDescriptor (virtual range, task)"]
    MD --> PR["prepare: UPL over the task VM map"]
    PR --> RB["readBytes into kernel staging"]
    RB --> CORE["core (obfuscated parser / dispatcher)"]
    CORE --> WB["writeBytes: copy-back into the task"]
    WB --> CR["complete / release<br/>(page lists freed at final completion)"]
    CR --> EC["user client: on status 0, echo address and length<br/>in the 16 B inline reply"]
```

Established facts:

- **Task provenance.** The task admitted by open 2862 is written into the new user client; later selector 26 reads this field when building the descriptor, and descriptor preparation passes that task's VM map to the UPL request.
- **Copy counters.** `IOMemoryDescriptor::readBytes/writeBytes` return the sum of the processed segment lengths without checking the result of the underlying copy; the provider then overwrites the returned counter. The copy counter and the kernel status are independent values.
- **Two success output channels**: (1) a task-qualified write back into the nested data range; (2) a 16 B inline echo of address/length. The inline reply sits directly in the reply backing; the MIG stub passes a pointer to it into the method.
- **Request parser.** Replay of the "ordinary" 96 B request shared by `adid` and FPDI showed: the first parser builds a five-node doubly linked list in input order (reads 80 B, 70 B of record data), then the list is destroyed entirely; the kernel copies the whole input into fallback staging, builds a second five-node list at a different context offset and reaches a metadata command. The metadata helpers then serialize the reply, copy it into staging, and then all 96 B into the caller's buffer; core status = 0.
- **Build comparison.** The core body (`_PRnut72j9`) and the provider (`uej58Beal`) differ between builds only in address instructions.

### 3.1 FPDI as a Selector 26 Client

The chain in `fairplaydeviceidentityd` was reconstructed piece by piece:

1. **Matching/open.** The path from `IOServiceMatching("com_apple_driver_FairPlayIOKit")` through the registry query and iterator to `IOServiceOpen` with the same service name.
2. **Adapter.** A record adapter with a dispatch table (base register, "byte banks" on the stack, an authenticated slot) reaches `IOConnectCallStructMethod(sel 26)`; a single 96 B buffer serves as both input and output.
3. **Result branches.** A selector 26 failure joins the `IOServiceOpen` error path: common cleanup calls `IOObjectRelease` for the service and (if non-zero) the iterator; a helper frees 12 allocations, the last being that same 96 B buffer; the connection stays in its container.
4. **Success.** After an accepted result the daemon calls a record helper that reaches `dispatch_once` with a global block; then a provider-routing routine writes the result into a caller-owned record (+4 B), after which scalar comparisons lead to different successors.

```mermaid
flowchart TD
    M["IOServiceMatching + registry query + iterator"] --> O["IOServiceOpen"]
    O -->|"error"| CL["common cleanup: IOObjectRelease service + iterator,<br/>free 12 allocations incl. the 96 B buffer"]
    O -->|"ok"| AD["record adapter (dispatch table, byte banks)"]
    AD --> S26["IOConnectCallStructMethod(sel 26), one 96 B buffer"]
    S26 -->|"rejected"| CL
    S26 -->|"accepted"| RH["record helper, dispatch_once global block"]
    RH --> PRR["provider-routing routine writes caller-owned record (+4 B)"]
    PRR --> SC["scalar comparisons lead to different successors"]
```

The reports emphasize that many FPDI branches were obtained with modeled "byte bank" values, and in one case direct analysis of stack stores found groups of stores incompatible with the replay assumptions.

### 3.2 Metadata (Selectors 1/22/23)

Selector 1 uses the 0 B in / 4 B out route and the 84/56 B envelope shared with 22/23. The member `uOxAg(unsigned int*)` calls a provider that builds an LSKD operation, executes it and (if the reply is of the correct type) reads a 4-byte field. Outer status 0 only means the user client completed normally, not that the readback succeeded. Selector 22 is a separately named provider `uOxAg()` (version), 23 is `Q5TC6`.

---

## 4. Selector 21 (`ucRunVersioned`): Multi-Mode Dispatcher

Selector 21 is the most thoroughly analyzed path (about 15 `live_kext_selector21_*` reports). Architecturally:

```mermaid
flowchart TD
    UC["user client ucRunVersioned<br/>(552 B in / 552 B out, both sizes checked)"] --> ADM["admission: both pointers non-null,<br/>word at IN+0x220 at most 512"]
    ADM --> QA["provider: qtQQt (argument adapter)"]
    QA -->|"tail call"| UE["_UeFdbi (256 B frame)"]
    UE --> PD["protected dispatcher with workspace"]
    subgraph Disp["Dispatcher internals"]
        H["mode-2 helper / mode-5 helper / shared mode-5/8 preparation"]
        SA["stream adapter to inner routine (mode as biased u32)"]
        CS{"cursor split"}
        ZC["zero cursor: 16 B writer"]
        PC["positive cursor: relocation, 32 B"]
        DF["detach output backing, private finalizer (several byte passes)"]
        CP["count publication (u32) on expected finalizer status"]
    end
    PD --> H --> SA --> CS
    CS --> ZC --> DF
    CS --> PC --> DF
    DF --> CP
    CP --> ST["OUT+0x224 = provider status"]
    ST --> CNT["OUT+0x220 = count (only when provider status is 0)"]
    CNT --> W0["W0 = 0"]
    W0 --> RP["reply 2965: 604 B packed, structure at offset 40 B, 552 B"]
```

Key conclusions, without concrete values:

- The wrapper (`ucRunVersioned`) is byte-identical across builds; the provider adapter matches for 48 bytes up to the relocated tail branch.
- The dispatcher and its mode-2/mode-5 helpers have the same lengths and layout; the 102 differing words are all address-related.
- The `mode` from the request reaches the inner routine and forms branch indices and workspace predicates; a number of gates distinguish modes 6–8, so modes 5 and 8 can diverge internally even though they share the preparation and the output-A copy.
- The inner routine returns its status via a private record, while the adapter separately returns a u64 stack adjustment through a caller-owned cell.
- Internal errors pass through two descriptor releases in the workspace; the provider encodes the status before publication, the user client places it at OUT+`0x224` and returns 0 from the method.
- On the zero-cursor path the published count is 16; on the positive-cursor path it is 32 (after relocating a 12-byte record inside output-B and a second finalizer pass).

All of this is a result at the level of the installed code with an explicit "assumption register" (UUID match, ordinary synchronous route, normal provider return, trace correctness). A native selector 21 transaction has not been observed.

---

## 5. Remaining Selectors and External Kernel Services

| Selector | Internal path | External boundary | Status in the reports |
| --- | --- | --- | --- |
| 6 `initKextSession` | Two descriptors over the user client task; the first buffer is the LSKD request, the second the reply; copy-back on release | LSKD core in the kext | Caller is `lskdd` startup (37 B in / 41 B out task spans) |
| 16 dongle | Provider `KDDSSessionDongleProcessKey` immediately returns a constant error | none | The Lightning→HDMI hypothesis is not supported by the code |
| 18 | Task-backed span through a kernel memory descriptor; provider status in the output | — | Called from `lskdd` (startup and a separate block) |
| 19 | Scalar token + reply-backed pointer; returns the provider length on success, 0 on failure/size error | — | `lskdd` compares the length field with 3072 B |
| 20 | Sample arguments + task → protected dispatcher | — | No native calls found |
| 30, 33 | Version copied into the output; the provider updates it; readback via AES into the reply | `IOAESAccelerator` | Via authenticated virtual thunks |
| 31 | `KLzN`: lookup of `AppleSTDP2700`, `OSData` → `IOAVService` slot (`createAUPPacket`) | IOAVFamily / DisplayPort | The base implementation gives 16 B → 68 B reply; a 604 B reply would require a different producer |
| 32 | 124 B record → the provider reads a product property, matches `IOAESAccelerator`, staging through a kernel buffer | `AppleS8000AESAccelerator` (inherits the same slot) | 5 `performAES` call sites |
| 34, 35 | Input spans copied into the output before the call; AES readback (whole span / 16 B) | AES service | Provider errors go through the outer return |
| 40 | Task span through a kernel buffer; copy-back even on a constant provider error | — | FPDI path |

For selector 31, the registry snapshot did not contain `AppleSTDP2700`; DisplayPort port services and DCP proxies were visible, and none of the 26 audited IOAV protection-event receiver classes turned up in the snapshot.

---

## 6. `lskdd`: Mach Service, XPC, Startup Sequence

### 6.1 Registration

```mermaid
flowchart TD
    MAIN["lskdd LC_MAIN"] --> CHK["bootstrap_check_in(com.apple.lskdd) - receive right"]
    CHK --> CFM["CFMachPortCreateWithPort(callback) - legacy Mach service"]
    MAIN --> XPC["xpc listener (flag 1), handler block<br/>com.apple.lskdd.xpc (from tables)"]
    MAIN --> KQ["kqueue() + EVFILT_SIGNAL(SIGTERM) - CFFileDescriptor(callback)"]
    MAIN --> ST["startup: IOServiceOpen(FairPlayIOKit), sel 1, sel 6, sel 18, unlock"]
```

A read-only snapshot ties both declared endpoints and the FairPlayIOKit child to a single `lskdd` PID.

### 6.2 Startup Selector Chain

- The service is opened with type 0; the connection is stored in a shared global cell, which selectors 18 and 19 later read as well.
- Selector 1 is accepted only on status 0 **and** exactly 4 B of output; otherwise the path goes to unlocking the startup lock.
- Selector 6: the output task descriptor points to the same 41 B allocation that the process-event callback later reads. After the return the daemon takes the same write lock as the callback and reads the entire 41 B span (on both success and error in the model).
- Next, two scratch buffers (~1 KiB) are used as 256-entry u32 tables and freed.
- Selector 18 is called while the model holds the callback's write lock; an error leads to unlock. After zero replies the daemon makes a read-only `kern.hv_vmm_present` query under the outer lock.

```mermaid
sequenceDiagram
    participant L as lskdd startup
    participant G as global connection cell
    participant K as FairPlayIOKit
    L->>K: IOServiceOpen(type 0)
    K-->>L: connection
    L->>G: store connection (later read by sel 18 and 19)
    L->>K: selector 1
    K-->>L: status + output
    alt status != 0 or output != 4 B
        L->>L: unlock startup lock
    else accepted
        L->>K: selector 6 (output task descriptor to 41 B allocation)
        K-->>L: reply
        Note over L: take callback write lock, read full 41 B span
        Note over L: two ~1 KiB scratch buffers as 256-entry u32 tables, then freed
        L->>K: selector 18 (callback write lock held in the model)
        K-->>L: reply
        alt error
            L->>L: unlock
        else zero replies
            Note over L: read-only kern.hv_vmm_present under outer lock
        end
    end
```

### 6.3 Request 1200 (Legacy Mach)

```mermaid
flowchart TD
    MSG["mach msg (ID 1200, OOL buffer, audit trailer)"] --> CB["CFMachPort callback"]
    CB --> CLS["envelope classifier"]
    CLS --> WK["worker"]
    WK --> AT["copy audit token (32 B) from trailer;<br/>audit_token_to_au32 to PID"]
    AT --> KE{"kevent: one-shot NOTE_EXIT on sender PID"}
    KE -->|"result >= 0"| SR["sender record, sysctl kern.hv_vmm_present, branching"]
    KE -->|"result < 0"| RL["release OOL mapping, 36 B reply"]
    SR --> TX["OS transaction helper (write lock, counter)"]
    TX --> MC["mapping cleanup"]
    MC --> RP["reply ID 1300 via mach_msg to the request's remote name"]
```

- None of the request 1200 replays reaches an IOKit call; a link between 1200 and FairPlayIOKit has not been established.
- Cold path: a `dispatch_once` block calls `SecTaskCreateWithAuditToken`/`SecTaskCopySigningIdentifier`; on null it builds an `XPCFallBackPathTaken` diagnostic record and, via `SDRDiagnosticReporter`, sends a `FairPlay`/`Pastis` snapshot over `NSXPCConnection` to `com.apple.symptom_diagnostics` (service `symptomsd-diag`, delegate `DiagnosticsServiceImpl`, shared protocol `DiagnosticsServiceInterface`; signatures match on both sides). In other words, the Mach 1200 path is legacy/fallback relative to XPC.
- Process-event callback (from kqueue): copies the PID, allocates a 48 B record + a 256 B array, takes the write lock, reads the startup table (512 B) and the startup object (174 B), and transforms the PID into a 32 B work record. No link to a FairPlayIOKit call was found.

### 6.4 Selectors 18/19 in `lskdd`

- Selector 18 (`ProcessEncryptedData`): the call block resolves to `IOConnectCallStructMethod` under the reconstructed frame contract (table base + byte banks); replay reaches it through an alternative connection-lookup successor. The daemon checks the outer status, then the embedded provider status, and stores it in the context.
- Selector 19 (`GetReEncryptionVault`): a "large frame" (large-frame initializer) sets up tables; there is a recursive child context; a fresh-acquisition branch (matching → iteration → `IOServiceOpen`) sets a shared flag and moves to the same connection cell. Whether the output of the fresh open aliases the shared cell remains open.
- The large-frame initializer also creates/updates an OS transaction (write lock, counter).

---

## 7. FPDI: Launch, Sandbox, XPC

```mermaid
flowchart TD
    PL["launchd plist: MachServices com.apple.fairplaydeviceidentityd,<br/>user _fpsd, XPC activity (maintenance, network, ~12 h interval)"] --> MAIN["LC_MAIN"]
    MAIN --> SB["sandbox_init_with_parameters(name, HOME, TMPDIR, DARWIN_CACHE_DIR)"]
    SB --> PROF["profile: register own name, lookup ~7 endpoints<br/>(mobile activation, keychain, securityd, CoreAuthentication),<br/>explicit allow of FairPlayIOKit user-client class"]
    MAIN --> LIS["xpc listener, per-peer handler, protected worker"]
    LIS --> WRK["worker: audit token from event, reads data,<br/>creates reply, writes data and status, sends to peer"]
    MAIN --> ACT["XPC activity: DeviceIdentity certificate request"]
    ACT --> MA["mobileactivationd (XML plist, NSURLSession)"]
```

- The activity can reach the DeviceIdentity certificate request independently of the listener.
- `mobileactivationd` builds an XML-plist request, starts HTTP, turns the response into an array of certificates and dates; in the non-VM branch there is a public-key request to the AppleKeyStore user client. The only confirmed upstream caller of DeviceIdentity in this analysis is FPDI.
- The opcode inside `data` and the end-to-end request → IOKit → reply path have not been reconstructed.

---

## 8. launchd, XPC and Mach Activation

- **On-demand Mach.** Two temporary GUI tasks received both the activating request and a second one sent after launch but before `bootstrap_check_in`; both were delivered in send order after check-in, with replies via separate send-once rights. launchd reports the reason `ipc (mach)` (reason 1) both in `launchctl blame` and in the spawn log. The FPDI spawn in the log also shows `ipc (mach)`, but the activating message is unknown.
- **Receive-right transfer.** A private cross-task test: a message queued before moving the receive right, and a message sent while it is in transit, both arrive in order at the new receiver; the move clears membership, seqno and the make-send count. This is the mechanism that preserves the queue between launchd and the daemon.
- **XPC listener.** The temporary services stayed unlaunched until the client sent its first application message; then the listener received a peer object (sender PID), accepted it, received the dictionary, and the client got a reply. The ordinary libxpc send path sends a channel check-in before the dictionary.
- **Peer audit tokens.** The installed libxpc copies the 32 B audit token from the Mach trailer both into the received dictionary and into the connection's credentials cache; `adid` uses the dictionary getter. Native control: both fields matched the sender task's token in both directions; the reply keeps the token of the original request.
- **`akd`→`adid` logs.** Two logged libxpc offsets correspond to (a) activation before connection initialization and (b) the `MACH_NOTIFY_NO_SENDERS` handler after a successful peer cancel. 141 attributed server-side invalidations are native proof of no-senders handling on `adid` peer connections. Delivery of RPC 502/602 from FairPlayIOKit is not confirmed.

```mermaid
sequenceDiagram
    participant C as Client task
    participant L as launchd
    participant S as On-demand service
    C->>L: activating Mach request (queued)
    L->>S: spawn, reason ipc (mach)
    C->>L: second request (after launch, before check-in)
    S->>L: bootstrap_check_in
    L->>S: receive right moved, queue preserved
    S-->>S: both requests delivered in send order
    S-->>C: replies via separate send-once rights
```

---

## 9. Host-Special Ports and Kernel-Initiated RPCs (502, 700)

FairPlayIOKit is not only a server but also a **client** of Mach RPC from the kernel: it obtains a host-private handle inside the kernel and reads host-special slots.

```mermaid
flowchart LR
    PL["launchd plist HostSpecialPort=N"] --> SN["service send name"]
    SN -->|"host_set_special_port (MIG 413)"| SET["kernel setter: indices 8..36 (except 26)<br/>stored at host+0x10 + 8*idx"]
    SET --> SL17["slot 17"]
    SET --> SL34["slot 34 (HOST_MANAGEDAPPDISTD_PORT per SDK)"]
    subgraph FPK["FairPlayIOKit"]
        R502["RPC 502 (reply 602)"]
        R700["RPC 700 (reply 800)"]
    end
    SL17 --> R502
    SL34 --> R700
```

- The public `host_get_special_port` with an ordinary `mach_host_self` returns `KERN_INVALID_ARGUMENT` for indices 1, 17, 31, 34: the MIG getter converts the port to host-private, and an ordinary host port never reaches the slot read. These errors therefore say nothing about whether the slots are populated.
- launchd prints active FairPlay associations for slots 17 and 31.
- A census of system executables (845 images): only `launchd` and `auditd` import `host_set_special_port`; `auditd` uses fixed slot 9, launchd a configurable one. None of the examined declarations sets slot 34. In the kernel fileset there are seven direct branches to the setters, four of them with fixed slots 1, 2, 3, 10.
- In the kext, three authenticated branches with the same modifier lead to the RPC 700 client, a reset of the packed carrier and a local record dispatcher; the constructor is called three times in mode 1, and the alternative mode selects slot 34.
- **RPC 700 receiver.** Four managed-app XPC endpoints (`com.apple.managedappdistributiond.xpc`, `...agent.xpc` and two Swift `XPCListener`s) converge on a single libxpc Mach receive callback, which hands raw ID 700 to the kernel notification demultiplexer **before** XPC decoding; the demultiplexer destroys the message without a reply 800. A sweep of 801 shared cache images found no other receiver. Bottom line: the current object in slot 34, its publisher and the actual RPC 700 receiver are unknown.

---

## 10. Methodology

| Method | How it is used |
| --- | --- |
| Static analysis (IDA, decompilation of the pinned build) | Names, roles, structure layout; then carried over to the installed build |
| Fileset comparison | Word-by-word matching of functions pinned vs installed; differences only in address instructions; checks of chained fixups and PAC diversifiers |
| Provenance | `kmutil`, `kern.uuid`, SHA-256 of the unpacked fileset, CodeDirectory hash of running processes |
| Offline replay (Unicorn 2.1.4 + Capstone) | Execution of the original arm64e instructions of the daemons and kext with modeled import returns; results are compared against archived compressed receipts (`triage_evidence/*.json.zst`) via `cmp` |
| RAX trace | Archived emulation of the `fairplayd` process: 22 guest sends, a refused open, not a single 2865 |
| Native controls | Unprivileged verifier on the live system: discovery, open, notifications, IOSurface as an "own" control user client, temporary launchd tasks |
| Registry snapshots | `IOUserClientCreator`, classes, locking/suspension properties |
| Assumption register | Every report has a table of assumptions, the claims that depend on them and ways to falsify them; quality gates QG1–QG7 |

A notable feature of the style: the reports almost always separate "established by code", "established by replay under assumptions" and "not observed natively".

---

## 11. Open Questions

1. **Not a single native FairPlayIOKit method transaction has been observed.** For neither selector 21, nor 26, nor 1/6/18/19 is there a 2865/2965 capture with a connection→client→selector→reply binding.
2. The link between the registry children (`fairplayd`, `adid`, `lskdd`, FPDI) and specific connection names/calls.
3. The final reply bytes and the real internal branches (mode 5/8, the full finalizer pass of selector 21).
4. The link between `lskdd` request 1200 and the process-event callback and any FairPlayIOKit call.
5. The start of the end-to-end path in `lskdd` up to selector 19 (via large-frame recursion), and whether the output of the fresh open aliases the shared connection cell.
6. For FPDI — the opcode in XPC `data` and the request → IOKit → reply path; some frame-store groups are incompatible with the replay assumptions.
7. The current object in host-special slot 34, its publisher and the RPC 700 receiver; delivery of RPC 502/602.
8. The real subclass behind `AppleSTDP2700` for selector 31, and whether anyone calls selector 31 at all.
9. The locking mode (shared/exclusive) of specific methods, the lifetime of the `fairplayd` connection, and delivery of FairPlay termination/interest events.
10. The first message that activates the native FairPlay daemons via launchd.

---

## Sources

**FairPlayIOKit: selectors and providers**
- live_kext_selector26_report.md, live_kext_selector26_core_report.md, live_kext_selector26_transfer_report.md
- live_kext_selector21_report.md, live_kext_selector21_core_report.md, live_kext_selector21_dispatch_report.md, live_kext_selector21_count_flow_report.md, live_kext_selector21_finalizer_report.md, live_kext_selector21_finalizer_core_report.md, live_kext_selector21_first_span_finalizer_report.md, live_kext_selector21_first_span_writer_report.md, live_kext_selector21_inner_failure_return_report.md, live_kext_selector21_inner_mode_report.md, live_kext_selector21_inner_return_report.md, live_kext_selector21_output_paths_report.md, live_kext_selector21_positive_finalizer_report.md, live_kext_selector21_positive_return_report.md, live_kext_selector21_provider_return_report.md, live_kext_selector21_relocation_report.md
- live_kext_selector1_query_report.md, live_kext_selector6_session_report.md, live_kext_selector16_dongle_report.md, live_kext_selectors18_19_report.md, live_kext_selectors20_40_report.md, live_kext_selectors30_33_provisioning_report.md, live_kext_selector32_seed_segment_report.md, live_kext_selectors34_35_provisioning_report.md, live_kext_selector31_hoover_report.md
- live_ioav_aup_base_reply_report.md, live_ioav_registry_publishers_26C5047e_report.md

**Selector 26: request, metadata, descriptors**
- live_selector26_request_list_report.md, live_selector26_request_retirement_report.md, live_selector26_request_fallback_report.md, live_selector26_metadata_execution_report.md, live_selector26_metadata_reply_report.md, live_selector26_metadata_return_report.md
- live_iokit_selector26_inline_reply_report.md, live_iokit_selector26_task_provenance_report.md, live_iokit_task_descriptor_lifecycle_report.md, live_iokit_descriptor_copy_report.md, live_iokit_metadata_reply_report.md

**IOKit transport: discovery, open, MIG**
- live_iokit_main_port_report.md, live_iokit_discovery_report.md, live_iokit_matching_report.md, live_iokit_matching_compatibility_report.md, live_iokit_iterator_lifecycle_report.md, live_iokit_mach_headers_report.md, live_iokit_mach_transport_report.md, live_iokit_open_owner_report.md, live_iokit_open_reply_copyout_report.md, live_iokit_connection_service_report.md
- live_iokit_selector21_inline_request_report.md, live_iokit_selector21_inline_reply_report.md, live_iokit_selector21_correlation_report.md
- live_iokit_mig_reply_port_report.md, live_iokit_reply_queue_report.md, live_iokit_mig_trace_report.md, live_iokit_trace_attribution_report.md, live_mach_trap_trace_report.md
- live_iokit_registry_parent_report.md, live_iokit_registry_property_report.md, live_iokit_port_description_report.md

**IOKit lifecycle**
- live_iokit_method_locking_report.md, live_iokit_connection_close_lifetime_report.md, live_iokit_reference_cleanup_report.md, live_iokit_finalize_worker_report.md, live_iokit_task_owner_teardown_report.md, live_iokit_client_notifications_report.md, live_iokit_interest_notification_report.md, live_iokit_suspension_report.md, live_mach_namespace_conversion_report.md

**lskdd**
- live_lskdd_registration_report.md, live_lskdd_mach_callback_report.md, live_lskdd_mach_sender_report.md, live_lskdd_mach_intake_report.md, live_lskdd_mach_post_kevent_report.md, live_lskdd_mach_environment_report.md, live_lskdd_mach_post_environment_report.md, live_lskdd_mach_resume_report.md, live_lskdd_mach_large_frame_report.md, live_lskdd_mach_reply_report.md, live_lskdd_mach_once_report.md
- live_lskdd_diagnostic_reporter_report.md, live_lskdd_diagnostic_receiver_report.md, live_lskdd_diagnostic_snapshot_abi_report.md
- live_lskdd_descriptor_callback_report.md, live_lskdd_process_event_storage_report.md, live_lskdd_process_event_pid_record_report.md, live_lskdd_process_event_startup_table_report.md, live_lskdd_process_event_startup_state_report.md, live_lskdd_process_event_locked_callback_report.md
- live_lskdd_startup_selector1_report.md, live_lskdd_startup_selector1_return_report.md, live_lskdd_startup_selector6_return_report.md, live_lskdd_startup_session_scratch_report.md, live_lskdd_startup_selector18_join_report.md, live_lskdd_startup_selector18_reply_report.md
- live_lskdd_method_abi_report.md, live_lskdd_selector18_binding_report.md, live_lskdd_selector18_connection_report.md, live_lskdd_selector18_reply_report.md, live_lskdd_selector19_binding_report.md, live_lskdd_selector19_connection_report.md, live_lskdd_selector19_entry_report.md, live_lskdd_selector19_open_report.md, live_lskdd_selector19_open_output_report.md, live_lskdd_selector19_open_copyout_report.md, live_lskdd_selector19_reply_report.md, live_lskdd_selector19_status_report.md
- live_lskdd_large_frame_caller_report.md, live_lskdd_large_frame_transaction_report.md, live_lskdd_recursive_marker_report.md, live_lskdd_recursive_parent_state_report.md

**fairplaydeviceidentityd and DeviceIdentity**
- live_fpdi_startup_report.md, live_fpdi_xpc_report.md, live_fpdi_service_matching_report.md, live_fpdi_selector26_route_report.md, live_fpdi_selector26_caller_report.md, live_fpdi_success_reply_report.md, live_fpdi_rejected_cleanup_report.md, live_fpdi_right_cleanup_report.md
- live_fpdi_record_helper_report.md, live_fpdi_result_owner_report.md, live_fpdi_result_caller_report.md, live_fpdi_result_successors_report.md, live_fpdi_scalar_alias_report.md, live_fpdi_scalar_compare_report.md, live_fpdi_scalar_spill_report.md
- live_mobileactivation_certificate_report.md

**launchd, XPC, Mach activation**
- live_launchd_mach_checkin_report.md, live_launchd_mach_readiness_report.md, live_launchd_xpc_listener_report.md, live_mach_handoff_queue_report.md, live_xpc_peer_tokens_report.md, live_xpc_log_sites_report.md

**Host-special ports and RPC 700**
- live_host_special_publication_report.md, live_host_special_lookup_report.md, live_host_special_destination_report.md, live_host_setter_executables_report.md
- live_rpc700_callers_report.md, live_rpc700_publication_report.md, live_rpc700_dependency_scan_report.md, live_rpc700_managed_xpc_report.md, live_rpc700_nsxpclistener_report.md

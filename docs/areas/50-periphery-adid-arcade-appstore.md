# FairPlay Periphery: CoreADI/adid, akd, notifyd, Arcade, App Store, Managed Apps, launchd and the Archived Trace

This chapter collects the "boundary" group of reports from the source repository `fp-reversing` (≈100 files, ≈23k lines). Unlike the chapters on the FairPlay core (kext `com.apple.driver.FairPlayIOKit`, the `fairplayd` daemon, the `CoreFP` library, the LSKD/AES pipeline), this one describes the **surroundings** through which FairPlay receives requests, identity, policy and notifications:

- **CoreADI `adid`** — the "Anisette/ADI" provider (machine identity and provisioning for Apple ID), its clients `akd` and `fairplayd`, and its own calls into IOKit (FairPlayIOKit selector 26 and `AvpFairPlayDriver` method 100);
- **libnotify / `notifyd`** — the ADID cache invalidation channel (names `com.apple.adid.midchanged*`);
- **Arcade** — registration and subscription between the kernel, `fairplayd` and the CoreFP XPC companion `com.apple.fpsd.arcadeservice` (receipt and app-signature checks);
- **App Store repair / AMS / managed apps** — the app "repair" route through `appstoreagent`, FairPlay keybag resync, and the managed-app → AMS FairPlay context bridge;
- **launchd / bootstrap / spawn** — how FairPlay services (`com.apple.fairplayd`, `com.apple.fpsd`, `com.apple.arcade.fpsd`, `com.apple.fpsd.sim`, `com.apple.unfreed`) obtain receive rights, how those rights come back when the process dies, and how the spawn descriptor is laid out;
- **the archived RAX trace (`zut`)** — a step-by-step walkthrough of the only "live" run of `fairplayd` under an emulator, which ended with a failure to open the UserClient;
- **small internal kext contracts** (buffers/DMA, the kernel stack adapter, lock cells, legacy records, FPSecureTunnel, text pager) that did not fit into the dedicated chapters;
- **summary hubs** (`analysis.md`, `analysis_corroboration.md`, `foundational_triage_report.md`, `interface_abi_report.md`, `mach_ports_report.md`, `interface_investigation_status.md`) — the entry points into the whole repository.

All conclusions below are architectural. Specific obfuscation constants, key material and procedures that appear in the reports as by-products are deliberately omitted; the corresponding reports are described at the level of "component X is responsible for Y".

---

## 1. Components

| Component | Image / location | Role relative to FairPlay | Main reports |
| --- | --- | --- | --- |
| `com.apple.driver.FairPlayIOKit` | kext (arm64e, `MH_KEXT_BUNDLE`) | Core: UserClient with 17 sparse selectors, AES provider, Mach-RPC upcalls into `fairplayd` | `analysis*.md`, `foundational_triage_report.md`, `mach_ports_report.md` |
| `adid` | `/System/Library/PrivateFrameworks/CoreADI.framework/adid`, two arm64e slices (`arm64e`, `arm64e.x1`) | XPC service `com.apple.adid`; 14 commands; per-EUID record collections; calls FairPlayIOKit sel.26 and `AvpFairPlayDriver` m.100 | `adid_*` (21 reports) |
| `akd` | AuthKit daemon | Main ADID client: `AKADIProxy` (provisioning, OTP, MID, routing info), `AKAppleIDCodeGenerator` | `akd_adid_client_report.md` |
| `fairplaydeviceidentityd` | separate daemon | Second selector 26 client, with a 96-byte request byte-identical to `adid`'s | `selector26_query_request_comparison_report.md` |
| `libsystem_notify` / `notifyd` | `/usr/lib/system`, `/usr/sbin/notifyd` | Shared-memory counters + Mach protocol; ADID cache invalidation in `akd` | `notify_ipc`, `notifyd_*` |
| `com.apple.fpsd.arcadeservice` | XPC service inside `CoreFP.framework/XPCServices` | Arcade policy: peer check, receipt entitlement, developer signatures, CMS receipts | `arcade_*`, `created_port_report.md` |
| `appstoreagent` / AppStoreDaemon | `com.apple.appstoreagent.xpc` | `RepairService` broker; events `ASDRepairBundleID`, `resync-fpkeybag` | `appstore_*` |
| AMS (AppleMediaServices) | shared cache | `AMSKeybag`, `AMSFairPlayContext`; protected record routines and dynamic loading of CoreFP | `ams_core_report.md`, `appstore_events_report.md` |
| `managedappdistributiond` / `-agent` | managed-app executables | `AMSKeybag → fairplayContextIDWithError:`; candidates for the RPC700 receiver (rejected) | `managed_*`, `managedapp_rpc700_*` |
| `launchd` | `/sbin/launchd`, slices `arm64e` and `arm64e.x1` | MachServices, check-in, receive-right return (notification 69), host special port publication, spawn | `launchd_*`, `bootstrap_*`, `endpoint_*`, `job_*`, `port_destroyed_*`, `receive_name_guard_*`, `coalition_*`, `spawn_*`, `exclaves_*` |
| libSystem / libxpc / libdispatch / dyld | shared cache | Process initialization: ProgramVars, voucher hooks, registered ports, self-entitlement, restartable ranges | `initializer_programvars`, `dispatch_voucher_hooks`, `registered_port_consumers`, `archived_*` |
| BootPolicy | `libbootpolicy` + kext `BootPolicy` + SEP | Source of the security mode for the `fairplayd` RPC502 path | `bootpolicy_backend_report.md` |
| RAX + `zut` trace | user-mode emulator with a Mach bridge to the host | The only "dynamic" run of `fairplayd`: FairPlayIOKit discovery and an unsuccessful Open | `archived_*`, `user_trap_interface_report.md` |

```mermaid
flowchart TD
  subgraph Clients["Identity clients"]
    akd["akd"]
    fpdi["fairplaydeviceidentityd"]
  end
  subgraph Core["FairPlay core"]
    fairplayd["fairplayd"]
    FPIOKit["FairPlayIOKit (kext)"]
  end
  subgraph Periphery["Periphery"]
    adid["adid (CoreADI)"]
    notifyd["notifyd"]
    arcadesvc["com.apple.fpsd.arcadeservice"]
    appstoreagent["appstoreagent"]
    AMS["AMS"]
    managed["managed apps"]
    launchd["launchd"]
    BootPolicy["BootPolicy"]
  end
  akd --> adid
  fairplayd --> adid
  adid --> FPIOKit
  fpdi --> FPIOKit
  adid --> notifyd
  FPIOKit --> fairplayd
  fairplayd --> arcadesvc
  fairplayd --> appstoreagent
  appstoreagent --> AMS
  managed --> AMS
  launchd --> fairplayd
  fairplayd --> BootPolicy
```

---

## 2. Hubs: what `analysis.md` is and how it was "corrected"

### 2.1 The original `analysis.md`

The very first document in the repository (163 lines) is a reconstruction of the FairPlayIOKit kext from `nm -C` output and call-graph screenshots. It splits the symbols into eight groups: IOService/UserClient lifecycle; UserClient external methods (sessions, provisioning/seed, sample/slice decryption, re-encryption vault, "dongle"); hardware AES (`IOAESAccelerator`, parallel `*LSKD` instances) and software AES-CBC; `FPMemoryDescriptor` and four global IOMD roles (Input/Output/Samples/SampleSizes); the `_kernel_*` OS shim; VFS/NVRAM/IORegistry; Mach/MIG imports; and the obfuscated core (random names, but parameter types visible through C++ mangling).

It draws strong conclusions from this: "21 methods = 21 selectors", "a five-step lock wrapper", "upcalls via a special port into `fairplayd`/Hoover", "zero-copy DMA for H.264/HEVC", "hardware AES with a software fallback", "J42d = Apple TV HD".

### 2.2 `analysis_corroboration.md` — the methodology reference

This document leaves `analysis.md` untouched and checks each claim against three artifacts (a 249,635-line Hex-Rays C export, a call-edges file, and the IDB plus the binary itself; all with SHA-256), with an assumption register AS1–AS5 and verdicts "Supported / Partial / Contradicted / Unsupported". Key corrections:

| `analysis.md` claim | Verdict | What was established |
| --- | --- | --- |
| 21 UserClient methods, all dispatched | **Contradicted** | The dispatcher `getTargetAndMethodForIndex` accepts selectors 1..40 via a bitmask; exactly **17** selectors are routed. Four bodies (`decryptSliceData*`, `decryptOneSampleWithCTR`, `LQ1N1WLcw`) have no route. |
| `FPMemoryDescriptor` inherits from `IOMemoryDescriptor` | **Contradicted** | The metaclass inherits from `OSObject`; it is composition (a wrapper that owns an IOMD, a mapping and, in copy mode, its own buffer). |
| All six provisioning methods go to the AES service | Contradicted for `KLzN` | `KLzN` (Hoover) goes to `AppleSTDP2700` via `OSData`, not to `IOAESAccelerator`. |
| Identical five-step "lock" wrapper | **Contradicted** | Some wrappers are plain forwards; the common pattern is "request fields → execute → response fields → cleanup", not a lock. |
| `sub_A5A2204` takes a privileged special port | Contradicted | This is an address inside another function; the two real RPC stubs have IDs **502** and **700**; the special port is taken elsewhere, conditionally slot 17 or 34. |
| Hoover/fairplayd upcall "for keys" | Unsupported | The Hoover interface is the `AppleSTDP2700` driver; RPC502/700 exist, but the purpose of their payload is not established. |
| Zero-copy with physical aliasing | Unsupported | `InputIOMDEqualsOutputIOMD` compares only pointers; explicit copy paths exist. |
| Hardware AES with automatic fallback | Partial | Both backends coexist; there is no "HW failure → SW" branch. |
| J42d / HDCP / Lightning-HDMI / "Downstream Session" | Partial | A product-id comparison (20 bytes) exists; the expansions of the abbreviations and the hardware are not established. |
| Calls from AppleAVD | Confirmed later | A separate live check of the installed AppleAVD linked three members of the provider's vtable. |

Also recorded: admission in `initWithTask` requires **one of three** private entitlements to be exactly `kOSBooleanTrue` (`FairPlayIOKitUserClient.access`, `ProvInfoIOKitUserClient.access`, `…Virtual.access`; the last one enables the "virtual" client mode); `_arc4random` is a stub that always returns 0 and logs "not implemented" (real entropy comes through `_kernel_read_random`); `FPDebugDisplayStatusMsg` is not just a log call but also a "status == 0" predicate.

### 2.3 The other hubs

| Hub | Contents | How to read it |
| --- | --- | --- |
| `foundational_triage_report.md` (2,259 lines) | Kext identity (SHA-256, UUID, 753 nlist entries, 4,359 IDB functions, 8,028 native branches, 17% "orphaned" code bytes), interface table, admission, all 17 selectors with structure sizes, `FPMemoryDescriptor`, the NVRAM bridge `com.apple.System.fp-state`, VFS helpers, decompilation limitations | Lines 1–620 are a "Subsequent … evidence" log (newest increments on top); the report proper starts at `## Identity, measurement, and assumptions` |
| `interface_abi_report.md` (2,396) | ABI at the daemon ↔ UserClient ↔ protected core ↔ MIG boundaries: selector 26 passes an **address+length**, not a payload; the kernel copies N bytes into a kernel buffer, calls the `_PRnut72j9` core, and copies back; kernel/user representations of RPC502 | Contract tables in sections labeled "(date)" |
| `mach_ports_report.md` (2,193) | All ports/directions/emission sites: outgoing RPC502/700 (`COPY_SEND` + `MAKE_SEND_ONCE`), the incoming IOKit connection, inherited async/notification/mapping interfaces (FairPlay answers `Unsupported`/`BadArgument` everywhere), host special ports 17/34 | The "Incoming/outgoing port interfaces" table is the best IPC map of the whole stack |
| `interface_investigation_status.md` (3,006) | Live "Active interface investigation" log: latest findings on top, then `## Current evidence coverage` — a list (report, contracts.json, checks.json, preservation.json) for each increment | Index of all artifacts; convenient for searching by topic name |

---

## 3. CoreADI `adid`: the machine identity provider

### 3.1 Role and lifecycle

`adid` is the launchd service `com.apple.adid` (an XPC listener on top of a libxpc Mach channel). Startup (`adid_startup_report.md`): preparation of the shared and private persistent contexts, transfer of "opaque record bytes", a `sysctl kern.hv_vmm_present` query (the virtual-machine flag is cached and later selects the IOKit route), installation of a SIGTERM source, creation of the XPC listener, `CFRunLoopRun`.

```mermaid
stateDiagram-v2
  [*] --> Contexts: launchd starts com.apple.adid
  Contexts: Prepare shared and private persistent contexts
  Contexts --> Records: transfer opaque record bytes
  Records --> VMM: sysctl kern.hv_vmm_present
  VMM: Cache VM flag (selects IOKit route)
  VMM --> Signal: install SIGTERM source
  Signal --> Listener: create XPC listener
  Listener --> RunLoop: CFRunLoopRun
  RunLoop --> [*]: SIGTERM
```

```mermaid
flowchart TD
  akd["akd (AKADIProxy, AKAppleIDCodeGenerator)"]
  fairplayd["fairplayd"]
  corefp["CoreFP routing setter"]
  xpc["com.apple.adid (synchronous XPC)"]
  peer["peer callback → audit token → entitlement adi-client"]
  codec["header/selector codec → command tree (14 commands)"]
  akd --> xpc
  fairplayd --> xpc
  corefp --> xpc
  xpc --> peer --> codec
  codec --> persist["persist/lock files<br/>(setup marker, filesystem type)"]
  codec --> coll["per-EUID record collections<br/>(96/176-byte holder/nested records)"]
  codec --> notify["notify_post(midchanged*)"]
  codec --> iokit["IOKit"]
  iokit --> m100["AvpFairPlayDriver m.100 (144 B)"]
  iokit --> avp26["[VMM] Avp sel.26 (96 B)"]
  iokit --> fp26["FairPlayIOKit sel.26 (16 B descriptor → 96 B)"]
```

### 3.2 Request intake and authorization

- **Peer classifier** (`adid_receiver_report.md`, `adid_peer_build_26C5047e_report.md`): audit token → `SecTask` → entitlement `adi-client`. The classifier accepts a fixed set of values (50 bit patterns in the reports); in `akd` the value is declared as a **string**, not a CFNumber, and is converted. A live audit showed that on build `26C5035r` the running `fairplayd` did **not** have this key, while on `26C5047e` it appeared in both formats (XML and DER) and matches the CodeDirectory — i.e. the daemon's entitlement set changed between builds.
- **Header/selector codec** (`adid_context_report.md`): a request starts with a 12-byte BE32 header; six client selectors were isolated locally, along with a shared producer of error −45025 (`0xffff501f`). Every tested path without a valid context ends at exactly this error.
- **Command tree** (`adid_command_dispatch_report.md`): the BE32 word at offset 4 selects exactly **14** commands out of the entire 32-bit domain (proven by exhaustively walking a 107-instruction comparison tree); everything else goes to a common error path.
- **Context gate and state codec** (`adid_context_gate_report.md`, `adid_state_producer_report.md`): a 64-byte state window is stored in a reversibly encoded form (an address-dependent state word + a permutation of eight words + a per-byte phase). For aligned records the permutation collapses into a rotation; a complete local inverse codec was built and checked on 32 aligned and 3 unaligned control cases. This is an example of how the repository proves a "data representation" without making claims about the validity of the native context.

```mermaid
flowchart LR
  req["XPC request"] --> auth{"adi-client<br/>entitlement accepted?"}
  auth -- no --> rej["rejected"]
  auth -- yes --> hdr["12-byte BE32 header<br/>+ selector codec"]
  hdr --> cmd{"BE32 word at offset 4<br/>one of 14 commands?"}
  cmd -- no --> errpath["common error path"]
  cmd -- yes --> gate{"valid context?"}
  gate -- no --> e45025["error −45025"]
  gate -- yes --> handler["command handler"]
```

### 3.3 State: collections, records, persistence

- `adid_request_report.md`: the path request → per-user files → lock file → filesystem type check → setup marker → unlock/close → 4-byte reply. All six selectors share these preconditions.
- `adid_context_lookup_report.md`: a collection of 16-byte elements → holder → nested records; the first record whose 64-bit key **and** EUID (from the audit token) both match is selected; the second request field is written to nested+0x98. 18 matches → payload `0`, 17 misses → −45025.
- `adid_record_lifecycle_report.md`: the holder/nested constructor (96 and 176 bytes) via a custom allocator (no `malloc`; large requests go down to an anonymous `mmap`), key classes (reserved −16..−2, −1, and the rest), and a VMM flag in the record.

```mermaid
flowchart LR
  coll["collection<br/>(16-byte elements)"] --> holder["holder (96 B)"]
  holder --> nested["nested record (176 B)"]
  key{"64-bit key and EUID<br/>from audit token match?"}
  nested --> key
  key -- "first match" --> write["write 2nd request field<br/>to nested+0x98 → payload 0"]
  key -- miss --> miss["−45025"]
```

### 3.4 Calling into the kernel: two IOKit routes

`adid_iokit_report.md`, `adid_iokit_caller_report.md`, `adid_driver_dispatch_report.md`, `adid_avp_packet_report.md`, `adid_selector26_*`:

| Stage | Class / method | Format | Condition |
| --- | --- | --- | --- |
| Primary | `FairPlayIOKit` UserClient, **selector 26** | 16-byte structure {u64 address, u32 length, u32 0} → 96-byte record in task memory | always |
| Avp (optional) | `AvpFairPlayDriver`, selector 26 | 96 bytes directly | nonzero `kern.hv_vmm_present` (VM) |
| Avp packet | `AvpFairPlayDriver`, **method 100** | 144-byte packet of 4 outer and 5 nested typed records | separate connection helper |

An important architectural correction: when the VMM flag is set, **both** stages run back to back (Avp sel.26, then primary sel.26), not "one of the two"; the result of the Avp stage is kept regardless of what happens to the primary stage. The sel.26 reply is consumed in the order "reply count → descriptor extent → address" and is copied before the encoded status is published. If the method 100 reply is shorter than 144 bytes, `adid` makes a second call with a 320-byte packet (all 12 saved instances are identical). Bytes 94..97 of the first packet depend on time/randomness; what is computed between them is unknown. Searching for Avp strings in the corresponding kernel collection returned nothing — the `AvpFairPlayDriver` implementation was not found in the available corpus.

```mermaid
sequenceDiagram
  participant A as adid
  participant Avp as AvpFairPlayDriver
  participant FP as FairPlayIOKit UserClient
  opt kern.hv_vmm_present nonzero (VM)
    A->>Avp: selector 26 (96 bytes directly)
    Avp-->>A: result (kept regardless of primary stage)
  end
  A->>FP: selector 26 {u64 address, u32 length, u32 0}
  FP-->>A: 96-byte record in task memory
  Note over A: consume reply count, descriptor extent, address, then publish encoded status
  A->>Avp: method 100 (144-byte packet, separate helper)
  Avp-->>A: reply
  opt reply shorter than 144 bytes
    A->>Avp: method 100 again (320-byte packet)
  end
```

`selector26_query_request_comparison_report.md`: the 96-byte selector 26 payloads of `adid` and `fairplaydeviceidentityd` **match byte for byte** across 16 captures — both clients use a common request format to the kernel.

### 3.5 Transport `fairplayd` → `adid`

- **XPC (normal path)** — `adid_transport_build_26C5047e_report.md`: on `26C5047e`, libdispatch takes the destination from the channel and the thread special reply port; the request and reply go through the same Mach2 trap (−47); trap −50 allocates the reply-port name.
- **Legacy Mach 1200** — `adid_legacy_mach_receive_report.md`, `adid_send_once_notification_report.md`: `fairplayd` contains a path that sends a "raw" MIG message 1200 to the `adid` service. libxpc demultiplexes it as a Mach notification and, for a sender with a nonzero audit PID, **destroys** the message without a 1300 reply. Destroying the send-once right makes the kernel send notification 71 (send-once) to the `fairplayd` reply port; the daemon's wrapper returns `MIG_SERVER_DIED` (−308). Conclusion: the legacy path is "dead" on current builds, with an observable error code.

```mermaid
sequenceDiagram
  participant F as fairplayd
  participant L as launchd
  participant K as kernel
  participant X as adid / libxpc
  X->>L: check-in
  L-->>X: service receive right
  F->>L: lookup
  L-->>F: service send right
  F->>X: Mach 1200 + OOL + send-once reply right
  Note over X: nonzero audit PID, message destroyed, no 1300 reply
  K-->>F: notification 71 (send-once right died)
  Note over F: wrapper returns MIG_SERVER_DIED (−308)
```

### 3.6 OTP and notifications

- `adid_otp_ingress_report.md`: the "Request OTP" command reads a BE64 operand, places it into an encoded frame cell and calls the VMM helper; both saved runs return 4 bytes of error and do **not** reach IOKit. The same wire format is used by the `fairplayd` "clock-success" request.
- `adid_notification_report.md`: `adid` posts one of three names, `com.apple.adid.midchangedV1/V1.5/V3` (selected by DSID class). `akd` registers check tokens and calls `notify_check` before a cache lookup; "changed" → a new synchronous XPC request to `adid`, "unchanged" → a lookup in two 40-byte cache records with a clock check. The report shows that the time arithmetic differs between publication and lookup, and that cached MID/OTP buffers can be reused for larger lengths without a resize — three synthetic witnesses go past the bounds of the original `malloc`. This is a **conditional** finding in a private model; no native defect is claimed.

```mermaid
sequenceDiagram
  participant A as adid
  participant N as notifyd / shared memory
  participant K as akd
  K->>N: register check tokens (midchanged names)
  A->>N: notify_post com.apple.adid.midchangedV1 / V1.5 / V3
  K->>N: notify_check before cache lookup
  alt changed
    K->>A: new synchronous XPC request
    A-->>K: fresh reply
  else unchanged
    Note over K: lookup in two 40-byte cache records with clock check
  end
```

### 3.7 `akd` as a client

`akd_adid_client_report.md` maps 10 Objective-C methods of `AKADIProxy`/`AKAppleIDCodeGenerator` (get/set IDMS routing info, request OTP, isMachineProvisioned, start/end provisioning, destroy session, synchronize, erase provisioning, generate login code) to 10 of the provider's 14 commands (+2 C entry points with no proven caller). Format: a 12-byte header + body (DSID64, 32-bit lengths, SPIM/CPIM/PTM/TK/SIM/SRM/MID/OTP byte blocks, session32). 12 client–provider pairs were executed in separate private guests with a byte-level bridge. The meaning of the abbreviations is only contextual (derived from selector names).

---

## 4. libnotify and `notifyd`

| Report | What was established |
| --- | --- |
| `notify_ipc_report.md` | `libsystem_notify` looks up `com.apple.system.notification_center`, registers check tokens with message 1012, and maps the shared memory `apple.shm.notification_center`; a successful `notify_check` **sends no** Mach messages — it only reads a counter. `notifyd` has a separate MIG subsystem for Mach notifications and an active sender. |
| `notifyd_admission_report.md` | The original `libnotify` and `notifyd` were run in two private guests with a linked shared byte: three ADID sequences go through registration, post, counter observation and cancellation via the real server code. |
| `notifyd_policy_report.md` | Parse of the real `/etc/notify.conf` (557 bytes): two "controlled" prefixes, four monitors, five initial states; owner/group/access permissions, 64-bit state get/set (Mach 1017/1019), audit decoding via libbsm. ADID names do not fall under this policy. |
| `notifyd_monitor_report.md` | File monitors: configuration ones publish by name, per-client ones by PID/token; VNODE coalescing, deferred resume, two unusual branches (early exit of the credential helper, skipping the cancellation loop when there are zero observers). |

Significance for FairPlay: notifyd is the only channel for **invalidating** Anisette/MID caches in clients; it takes no part in cryptography itself.

---

## 5. Arcade: registration, subscription and policy

### 5.1 Ports and messages

`created_port_report.md`, `arcade_handoff_build_26C5047e_report.md`, `arcade_endpoint_refresh_26C5047e_report.md`:

```mermaid
sequenceDiagram
  participant K as kernel proper
  participant D as fairplayd (com.apple.arcade.fpsd)
  participant S as com.apple.fpsd.arcadeservice
  K->>D: 41471 on host special port 31 (registration kobject send)
  Note over D: CFMachPortCreate, MAKE_SEND
  D->>K: 51471 with anonymous send right
  K->>D: 51571 reply
  Note over K: kernel caches the anonymous right
  K->>D: 61471 [4096 B path + u64]
  D->>S: sync XPC, data dictionary key
  S-->>D: reply (96 B or 144 B)
  D-->>K: 61571 {status, decision}
```

- Slot 31 is the **named** registration endpoint; subscription RPCs go to the **anonymous** port that the daemon itself created and handed to the kernel. The kernel keeps a single cached send right; when the cache is "unusable", one of the launching threads sends 41471 and waits for publication, while the others wait on a separate event (`arcade_endpoint_refresh`).
- The 61471 input is the path to the process's executable (a producer with the diagnostic name `proc_pidpathinfo_internal`, 4096 bytes) and an opaque u64 from the proc object. In other words, the kernel asks the daemon "may this Arcade binary be launched?".

```mermaid
stateDiagram-v2
  [*] --> NoEndpoint
  NoEndpoint --> Registering: launching thread sends 41471 on slot 31
  Registering --> Cached: 51471 anonymous send right / 51571 reply
  Cached --> Cached: 61471 subscription RPCs on anonymous port
  Cached --> Unusable: cached right becomes unusable
  Unusable --> Registering: one launching thread sends 41471
  note right of Unusable
    other threads wait on a separate event
    until the endpoint is republished
  end note
```

### 5.2 Companion policy

`arcade_subscription_report.md` → `arcade_service_report.md` → `arcade_reply_report.md` → `arcade_policy_report.md` → `arcade_receipt_report.md`:

1. The daemon copies the path, checks the anonymous service name, builds an 80-byte record and a nested tagged message, and sends a synchronous XPC request to `com.apple.fpsd.arcadeservice`.
2. The companion sets a code-signing requirement on the connection: "Apple anchor + identifier `com.apple.fairplayd` **or** `com.apple.lskdd`".
3. From the peer's audit token — `SecCodeCopyGuestWithAttributes` + a check of the requirement "entitlement `com.apple.fp.receipt` exists". Three identities are kept separate: the connection peer, its code reference, and the **target application** (the path from the payload).
4. For the target path — a developer-signature check. "Yes" → 96-byte reply → the daemon answers status 0 / decision 0. "No" → path `…/_MASReceipt/receipt` → the `FP_ISPurchaseReceipt` methods (file load, CMS decoding, token parsing, certificate/trust).
5. Receipt failure → 144-byte reply → the daemon builds an **App Store repair request** (§6) and answers status 0 / decision 1.
6. The daemon checks the XPC reply type and requires a signed64 `status`, but uses only the low 32 bits in its zero predicate.

```mermaid
flowchart TD
  st["fairplayd: sync XPC<br/>(80-byte record + tagged message)"] --> csreq{"peer meets requirement?<br/>Apple anchor + com.apple.fairplayd or com.apple.lskdd"}
  csreq -- no --> refused["connection refused"]
  csreq -- yes --> ent{"peer has entitlement<br/>com.apple.fp.receipt?"}
  ent -- no --> refused
  ent -- yes --> dev{"target app has<br/>developer signature?"}
  dev -- yes --> r96["96-byte reply"] --> d0["status 0 / decision 0"]
  dev -- no --> rcpt["_MASReceipt/receipt<br/>FP_ISPurchaseReceipt (CMS, tokens, trust)"]
  rcpt --> ok{"receipt valid?"}
  ok -- yes --> r96
  ok -- no --> r144["144-byte reply"] --> repair["build App Store repair request"] --> d1["status 0 / decision 1"]
```

Two conditional ownership conflicts were also identified in the companion's CMS code relative to the reference Security implementation (an uninitialized output slot before `Create`; destroying the context after a nonzero `Finish`, which already frees the context). This is a comparison of contracts, not observed memory corruption.

---

## 6. App Store repair, AMS and managed apps

### 6.1 The repair route

`appstore_repair_report.md`, `appstore_receiver_report.md`, `appstore_events_report.md`:

```mermaid
flowchart TD
  fpd["fairplayd: ASDRepairOptions<br/>(path, exitReason=16, FairPlay status)"]
  fpd --> sess{"session type"}
  sess -- "Aqua" --> nsxpc["NSXPC com.apple.appstoreagent.xpc"]
  nsxpc --> broker["XPCServiceBroker → audit token → SecTask"]
  broker --> entchk{"entitlement com.apple.private.appstored<br/>(array) contains Repair?"}
  entchk -- yes --> rs["RepairService"]
  rs --> task1["RepairApplicationTask<br/>order: ArcadeRepair, then FairPlayRepair"]
  sess -- "other" --> dn["distributed notification<br/>com.apple.appstored.ASDRepairBundleID"]
  dn --> relay["XPCEventRelay → NSNotificationCenter → ArcadeManager"]
  relay --> task2["RepairApplicationTask<br/>(no peer-capability predicate!)"]
```

- The two routes are selected by session type (`Aqua` vs. everything else). The second (event-based) route does not go through the broker's peer check; the effective sender restrictions at the launchd/distnoted level are not established — so the report explicitly does **not** claim that an arbitrary sender can trigger a repair.
- The repair status set by the daemon is not among the five values recognized by `ArcadeRepair`.

### 6.2 Keybag resync and AMS

- The event `com.apple.fairplayd.resync-fpkeybag` creates a `RefetchKeybag` task: a request to the `authorizeMachine` bag URL, the `keybag` and `diversitybag` reply fields, `AMSKeybag`, four obfuscated context/import/disposal routines, then a distributed notification about the account pair.
- `ams_core_report.md`: the protected AMS core — a record-release routine, a context-creation wrapper (48-byte record, encoded operation), a shared once/lock initializer, and **dynamic loading of CoreFP** (`dlsym` of five exports out of the eight available; one export is called first, then a second one with an embedded DER certificate). In other words, AMS is a "client-side" consumer of CoreFP, not one that goes through the daemon.

```mermaid
sequenceDiagram
  participant AG as appstoreagent
  participant Bag as authorizeMachine bag URL
  participant AMS as AMSKeybag
  participant CFP as CoreFP (dlopen/dlsym)
  Note over AG: event com.apple.fairplayd.resync-fpkeybag
  AG->>AG: create RefetchKeybag task
  AG->>Bag: request
  Bag-->>AG: keybag, diversitybag
  AG->>AMS: hand over keybag data
  AMS->>CFP: context / import / disposal routines
  AG-->>AG: distributed notification (account pair)
```

### 6.3 Managed apps and the search for the RPC700 receiver

- `managed_fairplay_bridge_report.md`: both managed-app executables call `AMSKeybag sharedInstance → fairplayContextWithError:` → `AMSFairPlayContext fairplayContextIDWithError:`; the result is a **u32 context identifier**, not a port or a pointer. `managed_adapter_dispatch_report.md` analyzes the local dispatch of the obfuscated adapter (10 BLRAA sites → 6 local functions, 12 status gates).
- The kext picks host special port **17** (→ RPC502) or **34** (→ RPC700) depending on the request "mode". The RPC502 receiver is `fairplayd` (the MIG stub was found). The RPC700 receiver was searched for among managed-app services: `managedapp_rpc700_ingress_26C5047e_report.md` shows that their libxpc callback destroys ID 700 without an 800 reply, and `managedapp_rpc700_dependencies_26C5047e_report.md` scanned 807 dependency images (16,082 sections) — the only MIG-like candidate turned out to be SwiftUI metadata. **The publisher of slot 34 and the receiver of RPC700 remain unknown.**

```mermaid
flowchart LR
  kext["FairPlayIOKit"] --> mode{"request mode"}
  mode -- "slot 17" --> rpc502["RPC502"] --> fpd["fairplayd (MIG stub found)"]
  mode -- "slot 34" --> rpc700["RPC700"] --> unk["receiver unknown"]
  mgd["managed-app services"] -. "libxpc destroys ID 700, no 800 reply" .-> rpc700
  deps["807 dependency images"] -. "only candidate: SwiftUI metadata" .-> unk
```

---

## 7. launchd: the life of FairPlay service ports

| Mechanism | Report | Essence |
| --- | --- | --- |
| Endpoint construction | `launchd_service_endpoint_report.md` | `_mach_port_construct` (trap −24 or MIG 3231) with service-name/domain metadata; wrapped into XPC (disposition 17); a dispatch Mach-receive source with callback/cookie |
| Plist → endpoint | `job_factory_lineage_report.md` | Regular plist import and the UUID factory install the same table of 8 callbacks; `MachServices` binds a job to an endpoint. For FairPlay — `com.apple.fairplayd`, `.xpc`, `com.apple.fpsd`, `com.apple.arcade.fpsd`, `com.apple.fpsd.sim`, `com.apple.unfreed` |
| Check-in | `bootstrap_checkin_handoff_report.md` | interface 5 / routine 206: the handler places the receive right into the XPC reply; the trace shows five request/reply pairs for the daemon's five names |
| Audit context | `launchd_audit_context_report.md` | The XPC and raw-Mach dispatchers copy the 32-byte audit token (from the dictionary or the trailer) into a single global cell before the callback |
| Receive-right return | `port_destroyed_return_report.md`, `receive_name_guard_report.md` | Before handing out the right, launchd registers notification 69 (`PORT_DESTROYED`); when the process dies, the kernel returns the receive right as `MOVE_RECEIVE`; on republication the kernel may reuse the same name and restore the guard/context from a separate service-label record |
| Coalition privilege | `coalition_service_gate_report.md` | The predicate "bit 0 of byte +0x28 of the task's jetsam coalition" takes part in constructing the service port (not PID 1, not an entitlement) |
| Activations and restart | `endpoint_job_lifecycle_report.md` | Reason 0 — a direct start request; reason 1 — an activation decrement; neither means an unconditional relaunch |
| Slice variants | `launchd_variant_binding_report.md` | Host-special publication roles were found in both slices; which slice PID 1 actually runs is undetermined (`EPERM`) |
| Spawn | `spawn_conclave_abi_report.md`, `spawn_port_actions_report.md` | Spawn descriptor: Conclave identifier (+0x80/+0x88), MAC extensions (+0x30/+0x38), port actions (+0x20/+0x28, 24-byte records, `COPY_SEND`, registered-port publication) |
| Exclaves | `exclaves_notification_contract_report.md` | Trap 88 in the captured kernel collection unconditionally returns `KERN_NOT_SUPPORTED`; launchd tolerates this. Field job+0x570 is a copy of the Conclave identifier |
| Registered ports | `registered_port_consumers_report.md` | The FairPlay image does not use `mach_ports_lookup/register`; the bootstrap port comes from the imported `bootstrap_port` |
| Process initialization | `initializer_programvars_report.md`, `dispatch_voucher_hooks_report.md` | dyld → libSystem → libc: 40-byte ProgramVars; installation of libdispatch voucher hooks |

```mermaid
stateDiagram-v2
  [*] --> Constructed: plist MachServices → _mach_port_construct
  Constructed --> HeldByLaunchd: dispatch Mach-receive source
  HeldByLaunchd --> CheckedIn: check-in (routine 206), notification 69 registered
  CheckedIn --> Returned: process dies → MOVE_RECEIVE back to launchd
  Returned --> HeldByLaunchd: republish (same name may be reused, guard/context restored)
  HeldByLaunchd --> CheckedIn: next check-in
```

---

## 8. The archived RAX trace (`zut`)

The only "dynamic" artifact of the original work is the text trace `annotated-strace-rax-user.txt` (1,748 lines) of a run of `fairplayd.arm64e` under the user-mode emulator **RAX** with a Mach bridge to the host kernel. The `archived_*` series explains each message of the trace by matching it against the installed library code:

```mermaid
flowchart TD
  s1["dyld: sysctl hw.optional.arm.caps<br/>(archived_fairplay_dyld_sysctl)"]
  s2["libSystem: host priority, clock, semaphore<br/>(archived_libsystem_startup_ports)"]
  s3["objc: task MIG 8000/8001 restartable ranges<br/>(archived_objc_restartable_ranges)"]
  s4["task special ports: bootstrap(4), debug-control(10)<br/>(archived_task_special_ports)"]
  s5["audit token + csops_audittoken(16) self-entitlements<br/>(archived_xpc_self_entitlement)"]
  s6["host-special HOST_PORT → KERN_INVALID_ARGUMENT<br/>→ voucher from mach_host_self (archived_checkin_voucher)"]
  s7["3 VM RPCs (2 vm_map + deferred reclamation)<br/>(archived_fairplay_vm_context)"]
  s8["5 launchd check-ins<br/>(fairplayd, fpsd, arcade.fpsd, fpsd.sim, unfreed)"]
  s9["IOKit main port (305) → IOServiceMatching<br/>com_apple_driver_FairPlayIOKit (2881/2981)"]
  s10["IOServiceOpen (2862) → reply 2962:<br/>connection = NULL, status 0xe00002c2 (kIOReturnBadArgument)"]
  s11["release service/iterator →<br/>host notification 65 (PORT_DELETED) x2"]
  s1 --> s2 --> s3 --> s4 --> s5 --> s6 --> s7 --> s8 --> s9 --> s10 --> s11
```

Key conclusions:
- `archived_fairplay_mach_bridge_ledger_report.md`: 22 guest request/reply pairs and 9 host send/receives; 13 guest pairs are served by the emulator without the host.
- `archived_iokit_task_translation_report.md`: the bridge substitutes **the emulator's own task port** into Open, i.e. the kernel checks the entitlements of the RAX process, not of `fairplayd`. A separate live experiment (`rax_fairplay_open_observation_report.md`) confirmed it: the kernel logged the missing entitlement and returned `kIOReturnBadArgument`. The Open failure is an artifact of the environment, not a property of the daemon.
- `archived_iokit_matching_dictionary_report.md`: the installed `IOServiceMatching`+`IOCFSerialize` reproduced all 64 bytes of the matching payload from the trace.
- `user_trap_interface_report.md`: 27 Mach2 trap observations = 22 sends + 5 RAX "restarts" (internal RESTART marker), not duplicates.

```mermaid
sequenceDiagram
  participant G as fairplayd (RAX guest)
  participant R as RAX Mach bridge
  participant H as host kernel
  G->>R: IOServiceOpen (2862)
  R->>H: Open with the emulator's own task port
  Note over H: entitlements of the RAX process are checked, not fairplayd
  H-->>R: missing entitlement, kIOReturnBadArgument
  R-->>G: reply 2962, connection = NULL, 0xe00002c2
```

---

## 9. Small internal kext and kernel contracts

| Topic | Reports | Architectural conclusion |
| --- | --- | --- |
| Shared AES buffer | `buffer_construction_flow`, `descriptor_prepare_lifecycle`, `dma_map_constraints`, `inner_write_frontier` | An `IOBufferMemoryDescriptor` with an 80 KiB capacity in the kernel task; `prepare(0)` is called twice (by the base init and by the kext), cleanup is a single `complete(0)`, the remainder is drained on free; the DMA specification updates only alignment/address bits. An internal routine (≈1,000 instructions) uses this global descriptor as both source and destination for `_performHWAESOnGlobalBuffer`. |
| Task context | `context_descriptor_task_flow_report.md` | Selector 26 passes both the client context and a `task *`; inside the `_PRnut72j9` core three consumers read the task from a 24-byte context and two read the mode; the task reaches `_createSamplesIOMD`. |
| Stack adapter | `core_stack_delta_abi_report.md` | Three calls into the core go through a single adapter that allocates 16..256 B and exports a "stack delta" (a multiple of 16, ≤ 1 MiB). |
| Locks | `cached_lock_origin`, `rw_lifecycle`, `legacy_stack` | A single global lock-pointer cell is used by `IOLockAlloc`, `IORWLock*` and `IOLockFree` on different paths — type agreement is not proven; alloc/free candidates are classified. |
| Legacy records | `legacy_tlv`, `carrier_control` | 12-byte TLV records in the context; a shared "preparer" for two sample builders; a 95-byte reset of the control record. |
| FPSecureTunnel | `secure_tunnel_allocation`, `secure_tunnel_table_insertion` | In the kernel — a typed 120 B allocation `site.FPSecureTunnel` and conditional insertion into a table keyed by u32 (UIDList). |
| Text pager | `text_pager_interface_report.md` | `AppleFairplayTextCrypterSession::fairplayOpen` (the kernel pager for apps' encrypted `__TEXT`) → vtable `0x8d8` → app-context constructor with mode=1 → host slot **17** / **RPC502**; the RPC payload is the file name, CPU type/subtype and origin. This is the main known source of RPC502. |
| Platform | `platform_iorpc`, `event_wait_table`, `startup_dispatch` | AppleARMIODevice IORPC packets; an event wait table (`wqsize`) in the `mach_ipc` phase of the kernel startup dispatcher. |
| BootPolicy | `bootpolicy_backend_report.md` | The daemon's RPC502 path queries the security mode: `libbootpolicy` → IOKit `BootPolicy` (type 0, sel. 0, command 0x11) → kext with an entitlement gate → SEP; the result falls into three marker classes. |
| fpsd tail | `fpsd_tail_retirement_report.md` | Slot cleanup order in the `fpsd` process-event callback. |
| Hygiene | `username_path_scrub_report.md` | Rewriting git history (77 commits) to remove paths containing the user name; independent audit of 6,846 objects. |

```mermaid
flowchart LR
  pager["AppleFairplayTextCrypterSession::fairplayOpen<br/>(encrypted __TEXT pager)"] --> vt["vtable 0x8d8 → app-context ctor (mode=1)"]
  vt --> slot17["host slot 17 / RPC502<br/>(file name, CPU type/subtype, origin)"]
  slot17 --> fpd["fairplayd"]
  fpd --> lbp["libbootpolicy"]
  lbp --> bpk["IOKit BootPolicy<br/>(type 0, sel. 0, cmd 0x11)"]
  bpk --> gate["kext entitlement gate"]
  gate --> sep["SEP"]
  sep --> marks["security mode: three marker classes"]
```

---

## 10. Consolidated periphery IPC map

```mermaid
flowchart LR
  akd["akd"] -- "XPC com.apple.adid" --> adid["adid"]
  fairplayd["fairplayd"] -- "XPC / legacy Mach 1200" --> adid
  adid -- "IOKit sel.26" --> FPIOKit["FairPlayIOKit"]
  adid -- "IOKit m.100 / sel.26" --> Avp["AvpFairPlayDriver"]
  fpdi["fairplaydeviceidentityd"] -- "IOKit sel.26" --> FPIOKit
  adid -- "notify_post" --> notifyd["notifyd"]
  notifyd -. "shm counters" .-> akd
  FPIOKit -- "RPC502 via host slot 17" --> fairplayd
  FPIOKit -- "RPC700 via host slot 34" --> unknown[("receiver unknown")]
  kernel["XNU"] -- "41471/61471 via slot 31 + anonymous port" --> fairplayd
  fairplayd -- "XPC" --> arcadesvc["com.apple.fpsd.arcadeservice"]
  fairplayd -- "NSXPC / dist. notification" --> appstoreagent["appstoreagent"]
  appstoreagent -- "RefetchKeybag" --> AMS["AMS"]
  AMS -- "dlopen/dlsym" --> CoreFP["CoreFP"]
  managedapp["managed apps"] -- "AMSFairPlayContext" --> AMS
  launchd["launchd"] -- "check-in, notif 69" --> fairplayd
  fairplayd -- "RPC502 path" --> BootPolicy["BootPolicy"] --> SEP["SEP"]
```

---

## 11. How the conclusions were obtained (for this group)

- **Original bytes** of the installed binaries (`adid`, `akd`, `launchd`, `notifyd`, `appstoreagent`, the Arcade companion, managed apps, the shared cache, the boot kernel collection) are read by Python readers with verification of SHA-256, slice UUID and chained fixups (cross-checked against `dyld_info`).
- **Private execution** of the original instructions in Unicorn with explicitly declared API fixtures (no native target is ever launched); client–provider pairs are executed in separate guests with a byte-level bridge.
- **SMT proofs** (Z3, `QF_BV` logic, full bit width) for codecs, selector predicates and field arithmetic.
- **Live audit** on the current machine: `sw_vers` (build), `launchctl`, unified log (`log` with process/subsystem predicates), export of running processes' entitlements and comparison against the CodeDirectory, `ioreg`; read-only.
- **Correlation** of IDA (via IDA Assist) with an independent native Capstone scan; where they disagree, the native code wins.

Details are in `docs/methodology.md`.

---

## 12. Open questions

1. Who publishes host special port **34** and who receives **RPC700**; what the RPC502/700 payload actually is.
2. The implementation of `AvpFairPlayDriver` (not found in the available kernel collection) and the relationship between the Avp stage and the primary FairPlayIOKit stage.
3. The semantics of the 96-byte selector 26 record inside the `_PRnut72j9` core, and the link between a specific ADID command and a specific core operation.
4. The valid grammar of the `adid` context (all paths run without native state end in −45025).
5. The effective sender restrictions for the event-based App Store repair route (distnoted/launchd).
6. The native outcome of an Arcade subscription (decision 0/1) on a real application; the real effect of the CMS ownership conflicts found.
7. Why `fairplayd` gained `adi-client` between `26C5035r` and `26C5047e`, and what that changed in request intake.
8. The native behavior of the FairPlayIOKit Open for the real `fairplayd` (the RAX trace cannot show this because of the task substitution).
9. Which `launchd` slice actually runs as PID 1; Conclave/Exclaves behavior beyond the "unsupported" trap.

---

## Sources

**Hubs and the original hypothesis:** `analysis.md`, `analysis_corroboration.md`, `analysis_corroboration_ida.json`, `analysis_corroboration_native.json`, `foundational_triage_report.md`, `interface_abi_report.md`, `mach_ports_report.md`, `interface_investigation_status.md`.

**CoreADI `adid`:** `adid_startup_report.md`, `adid_receiver_report.md`, `adid_request_report.md`, `adid_context_report.md`, `adid_context_gate_report.md`, `adid_state_producer_report.md`, `adid_context_lookup_report.md`, `adid_record_lifecycle_report.md`, `adid_command_dispatch_report.md`, `adid_driver_dispatch_report.md`, `adid_iokit_report.md`, `adid_iokit_caller_report.md`, `adid_avp_packet_report.md`, `adid_selector26_installed_report.md`, `adid_selector26_reply_consumption_report.md`, `adid_otp_ingress_report.md`, `adid_notification_report.md`, `adid_legacy_mach_receive_report.md`, `adid_send_once_notification_report.md`, `adid_transport_build_26C5047e_report.md`, `adid_peer_build_26C5047e_report.md`, `selector26_query_request_comparison_report.md`.

**akd:** `akd_adid_client_report.md`.

**notifyd:** `notify_ipc_report.md`, `notifyd_admission_report.md`, `notifyd_policy_report.md`, `notifyd_monitor_report.md`.

**Arcade:** `created_port_report.md`, `arcade_handoff_build_26C5047e_report.md`, `arcade_endpoint_refresh_26C5047e_report.md`, `arcade_subscription_report.md`, `arcade_service_report.md`, `arcade_reply_report.md`, `arcade_policy_report.md`, `arcade_receipt_report.md`.

**App Store / AMS / managed apps:** `appstore_repair_report.md`, `appstore_receiver_report.md`, `appstore_events_report.md`, `ams_core_report.md`, `managed_fairplay_bridge_report.md`, `managed_adapter_dispatch_report.md`, `managedapp_rpc700_ingress_26C5047e_report.md`, `managedapp_rpc700_dependencies_26C5047e_report.md`.

**launchd / bootstrap / spawn / process initialization:** `launchd_service_endpoint_report.md`, `launchd_audit_context_report.md`, `launchd_variant_binding_report.md`, `bootstrap_checkin_handoff_report.md`, `job_factory_lineage_report.md`, `endpoint_job_lifecycle_report.md`, `port_destroyed_return_report.md`, `receive_name_guard_report.md`, `coalition_service_gate_report.md`, `spawn_conclave_abi_report.md`, `spawn_port_actions_report.md`, `exclaves_notification_contract_report.md`, `registered_port_consumers_report.md`, `initializer_programvars_report.md`, `dispatch_voucher_hooks_report.md`.

**Archived RAX trace:** `archived_checkin_voucher_report.md`, `archived_fairplay_dyld_sysctl_report.md`, `archived_fairplay_mach_bridge_ledger_report.md`, `archived_fairplay_vm_context_report.md`, `archived_iokit_main_bridge_report.md`, `archived_iokit_matching_dictionary_report.md`, `archived_iokit_open_retirement_report.md`, `archived_iokit_reply_import_report.md`, `archived_iokit_task_translation_report.md`, `archived_libsystem_startup_ports_report.md`, `archived_objc_restartable_ranges_report.md`, `archived_task_special_ports_report.md`, `archived_xpc_self_entitlement_report.md`, `user_trap_interface_report.md`.

**Internal kext/kernel contracts:** `buffer_construction_flow_report.md`, `descriptor_prepare_lifecycle_report.md`, `dma_map_constraints_report.md`, `inner_write_frontier_report.md`, `context_descriptor_task_flow_report.md`, `core_stack_delta_abi_report.md`, `cached_lock_origin_report.md`, `rw_lifecycle_report.md`, `legacy_stack_report.md`, `legacy_tlv_report.md`, `carrier_control_report.md`, `secure_tunnel_allocation_report.md`, `secure_tunnel_table_insertion_report.md`, `text_pager_interface_report.md`, `platform_iorpc_report.md`, `event_wait_table_report.md`, `startup_dispatch_report.md`.

**RPC502 environment and miscellaneous:** `bootpolicy_backend_report.md`, `fpsd_tail_retirement_report.md`, `username_path_scrub_report.md`.

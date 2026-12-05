# FairPlay on macOS: architecture map

A summary of all chapters in `areas/`: who is who, how the components connect and where the trust
boundaries lie. Details and evidence live in the topic chapters (linked in every section).

The analyzed builds are macOS **26C5035r** and **26C5047e** (arm64e). The vast majority of findings
come from static analysis (IDA, native Capstone scans), emulation of original code (Unicorn) and SMT
proofs (Z3); **the researchers never observed a successful native daemon ↔ kext transaction** — see
[methodology.md](methodology.md).

## 1. Layers

```mermaid
flowchart TD
    subgraph U["Userland clients"]
        AVF["AVFoundation / CoreMedia / MediaToolbox<br/>(video, FPS)"]
        AMS["AMS / StoreAgent / App Store<br/>(purchases, apps)"]
        AKD["akd"]
    end
    subgraph F["Frameworks"]
        LSKDF["CoreLSKD.framework"]
        CFP["CoreFP.framework"]
        CKE["CoreKE"]
    end
    subgraph D["Daemons"]
        LSKDD["lskdd<br/>(NSXPC to fpassetmanagerd)"]
        FPD["fairplayd<br/>com.apple.fpsd / com.apple.fairplayd[.xpc]<br/>obfuscated protected core<br/>state in /var/db/fpsd/SC Info/*"]
        ADID["adid (CoreADI)"]
        FPDI["fairplaydeviceidentityd (FPDI)"]
    end
    subgraph K["Kernel"]
        KEXT["com.apple.driver.FairPlayIOKit<br/>(under IOResources; AvpFairPlayDriver in a VM)<br/>UserClient: 17 of 40 selectors · FPTTLV<br/>LSKD core · KBCrypt / FPAppSecurityInfo"]
        AES["IOAESAccelerator / AppleS8000AES (HW)"]
        AKS["AppleKeyStore / SEP"]
        IOAV["IOAV (HDCP)"]
        AVD["AppleAVD (video decoder)"]
    end

    AVF --> LSKDF
    AMS --> CFP
    AKD --> ADID
    LSKDF -- "Mach 1200/1300" --> LSKDD
    CFP -- "Mach 1200–1204 / XPC" --> FPD
    FPD -. "dlopen" .-> CKE
    CKE --> AKS
    FPD -- "XPC data" --> ADID
    LSKDD -- "IOKit user client" --> KEXT
    FPD -- "IOKit user client (MIG 2865, sync)" --> KEXT
    ADID -- "IOKit user client" --> KEXT
    FPDI -- "IOKit user client" --> KEXT
    KEXT -- "RPC 502 / Arcade 41471<br/>host special ports 17/31" --> FPD
    KEXT --> AES
    KEXT --> AKS
    KEXT --> IOAV
    KEXT --> AVD
```

## 2. Components

| Component | Where | Role | Chapters |
|---|---|---|---|
| **FairPlayIOKit** | kext | central hub: user client, LSKD, decryption of protected binaries, links to AES/HDCP/AVD, reverse RPCs into the daemon | [10](areas/10-kernel-aes-iokit-keystore.md), [11](areas/11-kernel-mach-transport-userclient.md), [31](areas/31-userclient-fpsd-lskd-protocols.md) |
| **fairplayd** | daemon | accepts client requests, hosts the obfuscated protected core, persists state to disk, serves RPCs from the kernel | [20](areas/20-fairplayd-init-admission-dispatch.md), [21](areas/21-fairplayd-selector21-mig-registries.md), [22](areas/22-fairplayd-ipc-lifecycle-disk-state.md) |
| **lskdd** | daemon | LSKD branch (keys for the media pipeline), kext client on selectors 1/6/18/19 | [30](areas/30-client-frameworks-corefp-corelskd-coreke.md), [31](areas/31-userclient-fpsd-lskd-protocols.md) |
| **adid** (CoreADI) | daemon | device/account identity, XPC from `akd`, selector 26 and the Avp path | [50](areas/50-periphery-adid-arcade-appstore.md) |
| **fairplaydeviceidentityd** | daemon | FPDI: DeviceIdentity via `mobileactivationd`, selectors 26/40 | [40](areas/40-live-topology.md) |
| **CoreFP** | framework | FairPlay client library for AMS/StoreAgent/App Store | [30](areas/30-client-frameworks-corefp-corelskd-coreke.md) |
| **CoreLSKD** | framework | `lskdd` client, loaded from MediaToolbox | [30](areas/30-client-frameworks-corefp-corelskd-coreke.md) |
| **CoreKE** | framework | loaded by the daemon in RPC 502 (operation 10), works with AppleKeyStore | [30](areas/30-client-frameworks-corefp-corelskd-coreke.md) |
| **IOAESAccelerator / AppleS8000AES** | kext/HW | hardware AES: 32 commands × 144 B, 32 KiB chunks, interrupt-driven completion | [10](areas/10-kernel-aes-iokit-keystore.md) |
| **AppleKeyStore / SEP** | kext/SEP | key store; the only example of asynchronous kernel → userland notifications | [10](areas/10-kernel-aes-iokit-keystore.md) |
| **launchd** | system | publishes services and host special ports (17 → `com.apple.unfreed`, 31, 34) | [30](areas/30-client-frameworks-corefp-corelskd-coreke.md), [50](areas/50-periphery-adid-arcade-appstore.md) |

## 3. Kext surface (UserClient)

Synchronous IOKit MIG 2865 only; async, map, traps and notification ports are inherited and
unsupported. Status comes back on two paths: the IOKit return code **and** a provider status inside
the output structure.

| Selector(s) | Purpose | Caller |
|---|---|---|
| 1, 6, 18, 19 | LSKD operations | `lskdd` |
| 20, 30, 32–35 | hardware AES | kernel / LSKD |
| 21 | `ucRunVersioned`, 552-byte structure, modes 0/2/5/8/9 | `fairplayd` |
| 22 / 23 | version / capabilities (4 B each) | `fairplayd` (chooses the selector-21 mode) |
| 26 | `ucSendFPMessage`: client buffer address + length (16 B), TLV → FPMessage/UIDList/FPSecureTunnel | `adid`, FPDI |
| 31 | HDCP/AUP via IOAV (`AppleSTDP2700`) | — |
| 40 | FPDI | `fairplaydeviceidentityd` |

```mermaid
flowchart LR
    LSKDD["lskdd"] --> S1["1 · 6 · 18 · 19<br/>LSKD"]
    FPD["fairplayd"] --> S2223["22 · 23<br/>version / caps"]
    FPD --> S21["21<br/>ucRunVersioned (552 B)"]
    ADID["adid"] --> S26["26<br/>ucSendFPMessage (TLV)"]
    FPDI["fairplaydeviceidentityd"] --> S26
    FPDI --> S40["40<br/>FPDI"]
    S1 --> AESHW["20 · 30 · 32–35<br/>hardware AES"]
    S31["31<br/>HDCP / AUP"] --> IOAV["IOAV / AppleSTDP2700"]
    S2223 -. "selects mode" .-> S21
```

Details: [41](areas/41-live-transport-observations.md), [31](areas/31-userclient-fpsd-lskd-protocols.md).

## 4. IPC channels

| Channel | Direction | Format | Chapters |
|---|---|---|---|
| fpsd Mach 1200–1204 | CoreFP → fairplayd | MIG; 1200 opens a session (slot + session port), 1201/1202 run inside it; client death via `kevent` | [31](areas/31-userclient-fpsd-lskd-protocols.md), [30](areas/30-client-frameworks-corefp-corelskd-coreke.md) |
| fpsd 1000–1002 | clients → fairplayd | MIG, TLV with a 10-byte header | [21](areas/21-fairplayd-selector21-mig-registries.md) |
| `com.apple.fairplayd.xpc` | clients → fairplayd | XPC, into the same protected adapter as MIG | [22](areas/22-fairplayd-ipc-lifecycle-disk-state.md) |
| RPC 502 → 602 | **kext → fairplayd** | host slot 17; request carries the file name (OOL) + cputype/origin; reply is a 136-byte `FPAppSecurityInfo` record + an OOL page | [11](areas/11-kernel-mach-transport-userclient.md), [22](areas/22-fairplayd-ipc-lifecycle-disk-state.md) |
| RPC 700 | kext → ? | host slot 34; **receiver not found** | [11](areas/11-kernel-mach-transport-userclient.md) |
| Arcade 41471 | kext → fairplayd | host slot 31, on `exec` with `AST_ARCADE`: may this app launch? | [50](areas/50-periphery-adid-arcade-appstore.md) |
| CoreLSKD 1200/1300 | MediaToolbox → lskdd | Mach | [30](areas/30-client-frameworks-corefp-corelskd-coreke.md) |
| XPC `data` | fairplayd ↔ adid | XPC, `adi-client` check | [50](areas/50-periphery-adid-arcade-appstore.md) |

The internal "language" is almost everywhere the same: **big-endian TLV (FPTTLV)**, stored in memory
XOR-masked by address.

### fpsd session (client → daemon)

```mermaid
sequenceDiagram
    participant C as CoreFP client
    participant D as fairplayd (com.apple.fpsd)
    C->>D: 1200 open session
    D-->>C: session slot + session port
    C->>D: 1201 request (looked up by session port + state marker)
    D-->>C: reply
    C->>D: 1202 request
    D-->>C: reply
    Note over D: client death detected via kevent → slot freed
```

### Reverse RPC 502 (kernel → daemon)

```mermaid
sequenceDiagram
    participant X as exec of protected binary
    participant K as FairPlayIOKit kext
    participant L as launchd host port 17
    participant D as fairplayd
    X->>K: page-in / constructor
    K->>L: RPC 502 (file name OOL, cputype, origin)
    L->>D: delivered with audit PID 0
    Note over D: checks .sinf/.supf, X.509 chain,<br/>RSA, BootPolicy (CoreKE op 10)
    D-->>K: RPC 602 reply: FPAppSecurityInfo (136 B) + OOL page
    K->>K: create KBCryptShared / KBCrypt
    K-->>X: text pager serves decrypted pages
```

## 5. Trust boundaries and admission

1. **Opening the kext**: `initWithTask` checks the owning task's entitlements (Ordinary / ProvInfo /
   Virtual; Virtual yields mode 1). Without them: null connection and `0xe00002c2`. Sandbox, via
   IOKit filter callbacks, checks the open **and every** method call.
2. **Admission into the daemon**: audit token → SecTask → entitlements
   (`com.apple.private.fpsd.client`, FPDI, `FairPlay-CoreML-Client`, `adi-client`) → PID → path
   (`proc_pidpath`).
3. **RPCs from the kernel**: the daemon accepts RPC 502 only when the audit PID is 0; the initiator
   is passed as the scalar `origin`.
4. **Inside the daemon**: statuses are encoded (success/failure are non-obvious 32-bit constants),
   FairPlay errors live in −42001…−49998; indirect branches go through PAC-authenticated tables.

```mermaid
flowchart LR
    APP["Client process"] -->|"IOServiceOpen"| G1{"Kext: entitlements<br/>Ordinary / ProvInfo / Virtual"}
    G1 -- "missing" --> R1["null connection<br/>0xe00002c2"]
    G1 -- "ok" --> G2{"Sandbox filter<br/>on open and every call"}
    G2 --> KEXT["FairPlayIOKit methods"]
    APP -->|"MIG / XPC"| G3{"fairplayd: audit token → SecTask<br/>entitlements → PID → path"}
    G3 -- "denied" --> R2["error status"]
    G3 -- "ok" --> CORE["protected core"]
    KERN["Kernel (host port 17)"] -->|"RPC 502"| G4{"audit PID == 0 ?"}
    G4 -- "yes" --> CORE
```

## 6. The three branches FairPlay serves

| Branch | Path | What is protected |
|---|---|---|
| **Media (FairPlay Streaming)** | AVFoundation/MediaToolbox → CoreLSKD → `lskdd` → kext LSKD → AES engine / AppleAVD; output via IOAV/HDCP | content keys, sample decryption on the protected path, output protection |
| **Apps** | `exec` of a protected binary → kext → RPC 502 → fairplayd (`.sinf`/`.supf`, X.509, RSA, BootPolicy checks) → `KBCrypt` → text-pager page decryption | App Store app code |
| **Account / device / subscriptions** | akd/AMS → adid, FPDI, CoreFP → fairplayd; Arcade check at launch; repair via App Store | identity, receipts, Arcade |

```mermaid
flowchart LR
    subgraph Media["Media branch"]
        M1["AVContentKeySession<br/>processContentKeyResponse"] --> M2["MediaToolbox → CoreLSKD"] --> M3["lskdd"] --> M4["kext LSKD"] --> M5["AES engine / AppleAVD"] --> M6["IOAV / HDCP output"]
    end
    subgraph Apps["App branch"]
        A1["exec protected binary"] --> A2["kext"] --> A3["RPC 502 → fairplayd"] --> A4["KBCrypt"] --> A5["text pager"]
    end
    subgraph Acct["Account branch"]
        C1["akd / AMS"] --> C2["adid · FPDI · CoreFP"] --> C3["fairplayd"] --> C4["Arcade check / App Store repair"]
    end
```

The media branch is the one streaming services go through (`AVContentKeySession` →
`processContentKeyResponse`): the content key is not returned to the app's process but travels down
this chain into the kernel and the hardware decoder.

## 7. Still unknown

* The receiver of RPC 700 (host slot 34).
* A natively successful selector-21 transaction, or any kext method call on a live system at all.
* The origin of the white-box AES key material in the daemon and which request uses it.
* The meaning of Avp selector 100 and its relation to selector 26.
* The exact cause of the open failure under emulation (most likely a substituted task without
  entitlements).

## 8. Corrections to the original `analysis.md`

Cross-checking (`analysis_corroboration.md`) refuted several claims of the initial overview: there
are **17 working selectors, not 21**; `FPMemoryDescriptor` derives from `OSObject`, not
`IOMemoryDescriptor`; there is no zero-copy, no "lock" wrapper and no automatic fallback from
hardware to software AES.

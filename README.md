# FairPlay Research

A structured architecture review of **Apple FairPlay on macOS** — from client frameworks and daemons
down to the `FairPlayIOKit` kext, the hardware AES engine and the protected decode path.

This is a **condensed synthesis** of the public research
[19h/fp-reversing](https://github.com/19h/fp-reversing) (~1,400 reports, ~12,000 files, 2 GB):
every report was read and distilled into topic chapters. The analyzed Apple binaries are kept
alongside in `binaries/`. SMT proofs, raw traces and the full reports are not included — see the
original for those.

> **Scope.** This material is for understanding the architecture: which components exist, how they
> connect and where the trust boundaries lie. Key material, secrets and procedures for extracting
> keys, decrypting protected content or bypassing checks are intentionally left out.

## At a glance

```mermaid
flowchart TD
    subgraph Clients["Userland clients"]
        AVF["AVFoundation / MediaToolbox"]
        AMS["AMS / StoreAgent / App Store"]
        AKD["akd"]
    end
    subgraph Frameworks["Client frameworks"]
        LSKDF["CoreLSKD"]
        CFP["CoreFP"]
        CKE["CoreKE"]
    end
    subgraph Daemons["Daemons"]
        LSKDD["lskdd"]
        FPD["fairplayd<br/>(com.apple.fpsd)"]
        ADID["adid (CoreADI)"]
        FPDI["fairplaydeviceidentityd"]
    end
    subgraph Kernel["Kernel"]
        KEXT["FairPlayIOKit kext<br/>17 sync selectors"]
        AES["IOAESAccelerator<br/>AppleS8000AES"]
        AKS["AppleKeyStore / SEP"]
        AVD["AppleAVD decoder"]
        IOAV["IOAV / HDCP"]
    end

    AVF --> LSKDF --> LSKDD
    AMS --> CFP --> FPD
    AKD --> ADID
    FPD -. "dlopen" .-> CKE --> AKS
    FPD -- "XPC data" --> ADID
    LSKDD -- "sel 1/6/18/19" --> KEXT
    FPD -- "sel 21/22/23" --> KEXT
    ADID -- "sel 26" --> KEXT
    FPDI -- "sel 26/40" --> KEXT
    KEXT -- "RPC 502 / Arcade<br/>host ports 17/31" --> FPD
    KEXT --> AES
    KEXT --> AVD
    KEXT --> IOAV
```

## Where to start

1. **[docs/architecture.md](docs/architecture.md)** — the overall map: layers, components, kext
   selectors, IPC channels, trust boundaries, the three FairPlay branches (media / apps / account).
2. **[docs/methodology.md](docs/methodology.md)** — how the original research was done (IDA,
   Capstone, Unicorn, Z3/SMT, live audits), what `triage_evidence/` contains, how to read the original.
3. The topic chapters below.

## Chapters

| # | Chapter | Covers |
|---|---|---|
| 10 | [Kernel: AES, IOKit, AppleKeyStore](docs/areas/10-kernel-aes-iokit-keystore.md) | hardware AES (`IOAESAccelerator`/`AppleS8000AES`), IOKit transport, Sandbox filters, AppleKeyStore |
| 11 | [Kernel: Mach transport & UserClient](docs/areas/11-kernel-mach-transport-userclient.md) | RPC 502/700 from the kext to the daemon, `FPAppSecurityInfo`/`KBCrypt`, FPTTLV, object model, workloop |
| 20 | [fairplayd: init & admission](docs/areas/20-fairplayd-init-admission-dispatch.md) | startup, client admission, dispatcher, allocators, embedded crypto primitives |
| 21 | [fairplayd: selector 21, MIG, registries](docs/areas/21-fairplayd-selector21-mig-registries.md) | main channel to the kext, open sequence, MIG 1000–1002/1200–1202, obfuscated computation |
| 22 | [fairplayd: IPC, lifecycle, disk state](docs/areas/22-fairplayd-ipc-lifecycle-disk-state.md) | single Mach callback, XPC, driver selection (VM), `/var/db/fpsd/SC Info/*` |
| 30 | [CoreFP, CoreLSKD, CoreKE](docs/areas/30-client-frameworks-corefp-corelskd-coreke.md) | client frameworks, the daemon's CF run loop, launchd and host special ports |
| 31 | [UserClient, fpsd, LSKD](docs/areas/31-userclient-fpsd-lskd-protocols.md) | selector table, fpsd session protocol, LSKD (12 operations, SecureTime), RPC 502 |
| 40 | [Live: topology](docs/areas/40-live-topology.md) | who is actually attached to the kext, entitlements, reverse channels |
| 41 | [Live: transport](docs/areas/41-live-transport-observations.md) | 17 working selectors, statuses, connection lifecycle, what was and wasn't observed |
| 50 | [Periphery](docs/areas/50-periphery-adid-arcade-appstore.md) | CoreADI/`adid`, `akd`, `notifyd`, Arcade, App Store, managed apps, archived trace |

Each chapter ends with a **Sources** section listing the original `fp-reversing` reports it covers.

## Key findings

* **`FairPlayIOKit`** is the hub. It exposes 17 synchronous selectors and carries LSKD (media),
  decryption of protected apps (`KBCrypt`), hardware AES, HDCP and AppleAVD.
* **`fairplayd`** is a heavily obfuscated daemon: white-box AES-128, encoded arithmetic, PAC-signed
  jump tables, encoded status codes. It serves clients and **reverse RPCs from the kernel**
  (host special ports 17/31/34).
* **Video** takes its own branch (MediaToolbox → CoreLSKD → `lskdd` → kext → AES/AVD): the content
  key never returns to the app's process.
* **Admission** is two-tier: entitlements when opening the kext, audit-token checks in the daemon.
  Sandbox checks every method call.
* **Honest caveat from the original research:** no successful native daemon ↔ kext transaction was
  ever observed. Everything was reconstructed via static analysis, emulation and SMT proofs.

## Subject

macOS **26C5035r** / **26C5047e**, arm64e: `fairplayd`, `CoreFP`, `com.apple.driver.FairPlayIOKit`
and related system components.

## Binaries

`binaries/` holds the analyzed images as found in `fp-reversing` (checksums in
`binaries/SHA256SUMS`):

| File | Type | Size |
|---|---|---|
| `CoreFP` | `CoreFP.framework`, universal: x86_64, arm64e, arm64e.x1 | 91 MB |
| `fairplayd` | daemon, universal: x86_64, arm64e, arm64e.x1 | 37 MB |
| `com.apple.driver.FairPlayIOKit` | kext, arm64e | 2 MB |
| `com.apple.driver.FairPlayIOKit_calls.txt` | kext call graph (text) | 21 KB |

The binaries are the property of Apple Inc. This repository is **private** — do not publish it.

## Layout

```
fairplay-research/
├── README.md
├── binaries/                # analyzed Apple images + SHA256SUMS
└── docs/
    ├── architecture.md      # overall map
    ├── methodology.md       # how the original research was done
    └── areas/               # 10 topic chapters
```

## Attribution

Primary analysis, proofs and reports are by the authors of
[19h/fp-reversing](https://github.com/19h/fp-reversing). This repository contains only a
restatement and restructuring, without copying the reports; Apple binaries are kept for private
research only. FairPlay is a trademark of Apple Inc.; this material is for research and educational
purposes.

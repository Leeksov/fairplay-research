# Methodology of the Original `fp-reversing` Research

This document describes **how** the original work on the Apple FairPlay stack, which `fairplay-research` summarizes, was carried out: which artifacts served as inputs, which tools processed them, how the `triage_evidence/` evidence directory is organized, what vocabulary expresses confidence, and how to find your way around the repository's ~1,400 reports. The content is methodological only; the specific obfuscation constants and key material that appear in the scripts are not reproduced.

---

## 1. Repository size and shape

| What | Count / size |
| --- | --- |
| Markdown reports at the root | ≈1,390 files (`*_report.md` + 3 hubs without the suffix) |
| `triage_evidence/` | ≈10,080 files, ≈930 MB |
| Python scripts in `triage_evidence/` | ≈3,500 |
| SMT-LIB queries (`.smt2`) | ≈2,900 |
| Compressed JSON evidence (`.json.zst`) | ≈3,300 |
| Root scripts `fairplay_*.py` | 6 (≈440 lines in total) |
| Root primary inputs | `com.apple.driver.FairPlayIOKit` (kext), `CoreFP`, `fairplayd`, `com.apple.driver.FairPlayIOKit_calls.txt`, `analysis.md`; the Hex-Rays C export `com.apple.driver.FairPlayIOKit.c` (≈10 MB, 249,635 lines) is kept locally and is not in git |
| Timeline | Increments are dated from 2026-11-01 through the end of November 2026; the git history (77 commits) was rewritten to remove paths containing the username (`username_path_scrub_report.md`) |

Distribution of reports by prefix (approximate): `daemon_*` ≈530 (fairplayd), `live_*` ≈275 (observations on a live system), `kernel_*` ≈90, `fairplay_*` ≈75, `userclient_*` ≈55, `corefp_*`/`corelskd_*`/`coreke_*` ≈60, `lskd_*`/`lskdd_*` ≈35, `aes_*` ≈20, `adid_*` ≈20, `rpc502_*`/`rpc700_*` ≈25, `fpsd1200..1202_*` ≈30, `archived_*`/`rax_*`/`zut_*` ≈20, plus small groups (arcade, appstore, notifyd, launchd, spawn, iokit, cf, xpc, mixed, sample, versioned).

---

## 2. Builds under study and image identity

### 2.1 OS builds

| Build | Where it appears | Role |
| --- | --- | --- |
| **`26C5035r`** | ≈180 reports, ≈65 scripts with a hard `sw_vers -buildVersion` check | The primary "live" host system of the first wave; the kernel collection was matched against the running kernel (UUID); live experiments with RAX. Several reports describe the host as "macOS 27.3, build 26C5035r" |
| **`26C5047e`** | ≈200 reports, ≈140 scripts; `_26C5047e` suffix in file names | The current build of the second wave: repeated audits of transport, entitlements, Arcade, managed apps, and ADID on the updated system |
| Historical `fairplayd` image from `zut` | archived RAX trace | The producing build is unknown; the link to the IDB was established by matching the UUID and the hashes of all 13 `__TEXT` sections |

Mentions of `26B1`, `26C0`, `26C4` are isolated. For the kext itself, **the OS build is formally not established** (`foundational_triage_report.md`): the module version `1.0.0d1` from `_kmod_info` does not identify a release, and whether the loaded kext matches the file was not checked. Kext addresses in the reports are therefore addresses within a specific file (SHA-256 `2ec5e76f…`, UUID `227f9df7-…`), not "addresses of build X".

### 2.2 Identity pinning principle

Every report opens with an "Identity / Provenance" section: path, SHA-256 of the universal file, the selected slice (offset, size, CPU subtype), the slice's SHA-256 and UUID, the base (`0x100000000` for user-space images, unslid kernel VA for the kernel), the shared cache UUID, and the UUIDs of specific dylibs. Addresses are always "preferred/unslid" within that particular slice; different slices (`arm64e` and `arm64e.x1`) are analyzed **independently**, with no assumption of a constant delta. Scripts begin with `assert sha(raw) == SOURCE_SHA`.

---

## 3. Toolchain

### 3.1 Overview

| Layer | Tool | Purpose | Where it shows up |
| --- | --- | --- | --- |
| Static (decompilation) | IDA Pro + Hex-Rays, IDB `com.apple.driver.FairPlayIOKit.i64` (identity `a90cf8ec0d88`), daemon IDB (`6b117c693e3b`) | Functions, names, vtables, xrefs, C export | `fairplay_capture_ida.py`, `*_live_ida*.json.zst`, `ida_*.json` |
| Bridge to IDA | **IDA Assist** (MCP server to a live IDA) | Read-only queries against the IDB: bytes, disassembly, xrefs; sometimes unavailable, in which case the report says so explicitly and relies on the original bytes | phrases like "IDA Assist was unreachable during this increment" |
| Static (native) | Python + **Capstone** (ARM64), custom Mach-O/fat/chained-fixup readers | IDA-independent scanning of code, branches (`BL/B/BLRAA/BRAA/BR`), pointers, nlist, load commands | `fairplay_native_scan.py`, ≈400 scripts with `import capstone` |
| Apple metadata | `dyld_info` (`-fixups`, `-dependents`), `otool`, `codesign`, `nm` | Cross-checking chained fixups and imports, CodeDirectory, entitlements | `*_fixups.txt`, `*_entitlements.xml/.plist`, `*.der` |
| Compiler as ABI oracle | `clang`/`xcrun` with the SDK: analyst declarations → `.s`/`.ll`/`.o` | Checking sizes/offsets/calling conventions against real SDK headers (`_Static_assert`, generated assembly) | `*_layouts.c` → `*_layouts.s`, `*_sdk.ll`, `*_sdk_probe.cpp/.s`, `abi_layout_contracts.c` |
| Emulation | **Unicorn** (≈640 scripts) | Executing the **original** instructions in private memory under explicit fixtures; read/write hooks; "retained profiles" | `probe_*.py`, `replay_*.py`, `capture_*.py` |
| Process emulation | **RAX** (`rax-user`, a user-mode emulator with a Mach bridge to the host) | The only "run" of `fairplayd`; the trace `annotated-strace-rax-user.txt`; later, controlled live Open runs | `zut_trace_report.md`, `archived_*`, `rax_*` |
| SMT | **Z3** (Python API, ≈1,200 scripts) + saved `.smt2` files | Full-width proofs of equivalences/predicates (QF_BV) | `prove_*.py`, `*.smt2` |
| Live system (read-only) | `sw_vers`, `launchctl`, unified log (`log` with `process`/`subsystem` predicates), `ioreg`, `codesign`, `proc_pidinfo`/`PROC_PIDARCHINFO`, LLDB (selectively), an attempt at DTrace (blocked by SIP) | Process identity, in-kernel vs. signed entitlements, the IOKit registry, launch reasons, XPC connections | `audit_live_*.py`, `audit_*_26C5047e.py`, `live_*_report.md` |
| References | Downloaded XNU, CF, dyld, objc4 sources (apple-oss-distributions) at pinned revisions | Values of MIG/Mach constants and structures; interpretation, not proof | `xnu_*_reference_*.txt`, `cf_historical_reference_*.txt`, `xnu_osfmk_*.h` |
| Storage | `zstd --ultra -22` for large JSON; hashes are computed over the decompressed bytes | Compactness with full reproducibility | `*.json.zst` |

How the independent sources of evidence relate to one another (only the relationships stated in this document are shown):

```mermaid
flowchart TB
    BIN["Original image bytes<br/>(hash-pinned slice)"]

    subgraph STATIC["Static analysis"]
        IDA["IDA Pro + Hex-Rays<br/>(IDB, C export)"]
        NAT["Native scan<br/>(Python + Capstone, own Mach-O readers)"]
        META["Apple metadata<br/>(dyld_info, otool, codesign, nm)"]
        ABI["Compiler as ABI oracle<br/>(clang/xcrun + SDK headers)"]
    end

    subgraph DYN["Private execution"]
        UNI["Unicorn<br/>(original code under declared fixtures)"]
        RAX["RAX rax-user<br/>(archived and controlled runs)"]
    end

    SMT["Z3 / SMT<br/>(local bit-vector proofs)"]
    LIVE["Live read-only audits<br/>(sw_vers, launchctl, log, ioreg, codesign)"]
    REF["Pinned Apple OSS references<br/>(interpretation, not proof)"]

    BIN --> IDA
    BIN --> NAT
    BIN --> META
    BIN --> UNI
    NAT -- "cross-checks; native instructions<br/>outweigh pseudocode" --> IDA
    META -- "fixups and imports cross-check" --> NAT
    ABI -- "sizes, offsets, registers" --> NAT
    UNI -- "formulas extracted from<br/>original code" --> SMT
    LIVE -- "native-side confirmation<br/>of metadata" --> META
    REF -.-> ABI
```

### 3.2 Root scripts `fairplay_*.py` (the first, "foundational" kext wave)

Run from the repository root; none of them executes the driver or modifies the IDB.

| Script | What it does | Input → output |
| --- | --- | --- |
| `fairplay_capture_ida.py` | Runs **inside IDA**. Read-only export: all functions with their chunks, names, segments; disassembly of selected simple functions; the provider's vtable slots; the full ranges of the two RPC stubs; UserClient start/stop contexts; SHA-256 of the input | IDB → `native_function_layout.json`, `native_detail.json`, `lifecycle_native.json`, `capture_identity.json` |
| `fairplay_triage_index.py` | Parses the Hex-Rays C export using `// --- Function: …` markers; for each function collects strings, textual calls, globals, the count of `__arm64e_auth_branch_ia` PAC branches, and `__asm` branches; resolves calls by short name; mechanically classifies "obfuscated" names **without** assigning semantics | `.c` + `_calls.txt` → `function_index.json` and others |
| `fairplay_native_scan.py` | An IDA-independent Mach-O parser (load commands, segments/sections, nlist, UUID) and a Capstone pass over `__text`/`__auth_stubs`: every branch with its owning function (binary search over chunks; "owner unknown" for unowned bytes), a mnemonic histogram, `mach_msg_rpc_from_kernel_proper` call sites, function pointers in data, external "canonical" pointers | binary + layout → `native_scan_summary.json`, `native_transfers.json`, `local_function_pointer_refs.json`, `external_pointer_values.json` |
| `fairplay_dispatch_algebra.py` | Reproduces the normalization of the obfuscated dispatcher's "frame tags": algebraic identities modulo 2³² (XOR reduction, additive inverses) plus a regression over 100,005 values as a **separate** cross-check; explicitly limited to "local frame encoding only" | → `dispatch_algebra.json` |
| `fairplay_routine_catalog.py` | Joins the C index, native branches, pointer references and vtables into a catalog covering **every** IDB function (4,359), with a role and a confidence level for ≈45 key routines | → `routine_catalog.json` |
| `fairplay_validate_triage.py` | An independent validator: primary input hashes are unchanged; all `fairplay_*.py` parse; all JSON is valid; every link in the hubs points to an existing file; gates QG1–QG7 are present in the hubs; function counts; a **byte-by-byte** check of the selector table, RPC IDs 502/700, pointer slots and dispatch records against the binary file | → `validation.json` |

Reproduction order given in `foundational_triage_report.md`: `triage_index → native_scan → dispatch_algebra → routine_catalog → validate_triage` (with `capture_ida` used only to regenerate the layout inside IDA).

### 3.3 IDA ↔ native corroboration (`analysis_corroboration*`)

`analysis_corroboration.md` is the model document for the method. The inputs are listed with SHA-256 (A = `analysis.md`, C = the C export, G = the calls file, B = the binary). References take the form `A:line`, `C:line`, `G:line`. Two JSON files:

- `analysis_corroboration_ida.json` — keys `identity`, `dispatch` (17 records: selector, record address, entry point, flags, count0/count1), `record_region`, `unrouted_records`, `class_init`, `imports`, `build_lookup` — what was read from the IDB;
- `analysis_corroboration_native.json` — `build_lookup_native_calls`, `file_comparison` — what was read from the file without IDA.

The conflict-resolution rule (assumption T2/AS2): **native instructions outweigh pseudocode**. The classic example is `_buildLookupTbl`: the C export has no successful VFS path, while the machine code contains six `vn_rdwr` calls. A second example is Hex-Rays "UNDEF placeholder" arithmetic, which makes an inherited call look like `mig_put_reply_port`. The method's conclusion: "absence in the C output is not proof of absence in the binary".

---

## 4. The pipeline of a single "increment" and the layout of `triage_evidence/`

### 4.1 Lifecycle of a topic `P`

Nearly every second-wave topic (≈250 topics) goes through a fixed pipeline of scripts sharing the same prefix `P` (for example `adid_avp_packet`, `buffer_construction_flow`):

```text
recover_P.py   — reads original bytes/fixups/symbols, extracts functions, ranges,
                 "compiler envelopes" (function bounds from LC_FUNCTION_STARTS), spans  -> P_source.json(.zst), P_contracts.json(.zst)
probe_P.py     — executes the original code in Unicorn under explicit fixtures,
                 saves "retained profiles" (visits, reads/writes, byte epochs)           -> P_profiles.json(.zst)
replay_P.py    — independent re-run ("fresh replays"), checked against the profiles     -> P_replays.json(.zst)
prove_P.py     — Z3: local bit-vector equivalences/predicates                            -> P_proofs.json(.zst), *.smt2
validate_P.py  — independent checks: recomputed formulas, byte "banks" (all 256 values),
                 mutation controls (a corrupted source must be rejected)                  -> P_checks.json(.zst)
seal_P.py      — checks the manifest of ALL previous artifacts: all are unchanged
                 except an explicitly permitted list (usually 5–6 hubs/indexes)           -> P_delivery.json, P_manifest.json.zst, P_preservation.json(.zst)
verify_P_publication.py — final publication audit: hashes, links, gates                -> P_quality_gates.json(.zst)
audit_P.py     — for live topics: read-only observation of the installed system          -> P_audit.json.zst ("receipt")
```

The same pipeline as a flowchart:

```mermaid
flowchart LR
    REC["recover_P.py<br/>original bytes, fixups, symbols"]
    PRB["probe_P.py<br/>Unicorn under explicit fixtures"]
    RPL["replay_P.py<br/>fresh replays"]
    PRV["prove_P.py<br/>Z3 bit-vector proofs"]
    VAL["validate_P.py<br/>recomputation, 256-value banks,<br/>mutation controls"]
    SEAL["seal_P.py<br/>manifest of all prior artifacts"]
    VER["verify_P_publication.py<br/>hashes, links, gates"]
    AUD["audit_P.py<br/>live topics only, read-only"]

    REC --> PRB --> RPL --> PRV --> VAL --> SEAL --> VER

    REC -.-> O1["P_source, P_contracts"]
    PRB -.-> O2["P_profiles"]
    RPL -.-> O3["P_replays"]
    PRV -.-> O4["P_proofs, *.smt2"]
    VAL -.-> O5["P_checks"]
    SEAL -.-> O6["P_delivery, P_manifest,<br/>P_preservation"]
    VER -.-> O7["P_quality_gates"]
    AUD -.-> O8["P_audit receipt"]
```

Statistics by `.py` prefix: `audit_*` ≈840, `recover_*` ≈650, `validate_*` ≈530, `verify_*` ≈530, `probe_*` ≈310, `seal_*` ≈240, `replay_*` ≈150, `prove_*` ≈100, `capture_*` ≈30, plus shared library modules (`daemon_receive_tools.py`, `kernel_vm_mig_tools.py`, `adid_reader.py`, `appstore_agent_reader.py`, `resolve_kernel_collection_interfaces.py`, etc.) reused across topics.

### 4.2 File types

| Extension | Count | What it is |
| --- | ---: | --- |
| `.py` | ≈3,500 | Pipeline scripts (see above) and shared readers. The docstring always states what the script does, what it does **not** do ("No native target … executes"), and its time/memory complexity |
| `.json.zst` | ≈3,300 | The main evidence. Suffixes: `_source`, `_contracts`, `_profiles`, `_replays`, `_checks`, `_proofs`, `_audit`, `_manifest`, `_preservation`, `_quality_gates`, `_identity`, `_readback`, `_live_ida`, `_byte_audit` |
| `.json` | ≈150 | Early (uncompressed) first-wave artifacts (`native_*`, `routine_catalog`, `validation`, `dispatch_*`) and `*_delivery.json`/`*_quality_gates.json` |
| `.smt2` | ≈2,900 | SMT-LIB queries generated from Python (`; benchmark generated from python API`) or written by hand; ≈1,300 carry the `_original.smt2` suffix — queries over formulas extracted from the original code. Typical suffixes: `…8/16/32/64.smt2` (bit width), `_gate`, `_index`, `_key`, `_codec`, `_arguments`, `_words` |
| `.c` | ≈100 | "Analyst ABI declarations; compile to assembly only" — structure/call declarations against SDK headers with `_Static_assert`; compiled to `.s` to check offsets and registers |
| `.s`, `.ll`, `.o`, `.cpp` | ≈50 | Output of compiling the declarations and SDK probes (`*_sdk_probe.cpp/.s`, `*_sdk.ll`) |
| `.txt` | ≈35 | `dyld_info -fixups` output (`*_fixups.txt`), copies of XNU/CF reference sources at pinned revisions, auxiliary dumps (`native_fairplayd_launchctl.txt`) |
| `.xml`, `.plist`, `.der` | ≈7 | Extracted entitlements (XML/DER) and embedded certificates, exactly as they appear in the signature |
| `.arm64e`, `.macho` | 4 | Saved thin slices (`appstore_agent.arm64e`, `arcade_service.arm64e`, `CoreKE.arm64e.macho`, `libbootpolicy.arm64e.macho`) — for cases where the original system file might change |
| `.log` | 6 | Logs of live probes and their validation |
| `.bin`, `.pdf`, `.conf` | 3 | Initial fixture state; a reference standard (FIPS 180-4) for one SHA check; a copy of `notify.conf` |

### 4.3 Naming scheme

`<subsystem>_<topic>[_<build>]_<kind>.<ext>`, where the subsystem is `daemon`, `kernel`, `kext`, `userclient`, `lskd`, `corefp`, `corelskd`, `coreke`, `aes`, `sample`, `rpc502`, `rpc700`, `fpsd1200..1202`, `adid`, `akd`, `ams`, `appstore`, `arcade`, `notifyd`, `launchd`, `spawn`, `xpc`, `cf`, `iokit`, `iorpc`, `mixed`, `versioned`, `legacy`, `live`, `archived`, `zut`, and so on. Numbers in names such as `fpsd1200`, `rpc502`, `61471` are **MIG message IDs**. A root report `X_report.md` almost always corresponds to the set `triage_evidence/*X*` and links to those files with explicit markdown links at the end of its first paragraph.

### 4.4 Content samples (from `head`)

- `adid_avp_packet_byte8.smt2` — an 8-bit variable, two encoder expressions, `assert (or (distinct …))`, `check-sat`: **unsat** means the expressions are identical to the XOR mask over the entire domain. This is the standard form: the SMT query asserts the negation of what is being proven, and the expected answer is `unsat`; the timeout is 30 s.
- `adid_context_layouts.c` — CF declarations with `_Static_assert(sizeof(CFIndex) == 8, …)` and thin wrappers around `CFDataCreateWithBytesNoCopy`/`CFPropertyListCreateWithData`, so that the compiler shows the exact call ABI.
- `adid_avp_packet_quality_gates.json.zst` — `verified_counts` (retained cases, 10.7 million instruction visits, 147,690 assertions, 6 new `unsat` results), `"native_target_executed": false`, `"full_goal_complete": false`, QG1–QG7 statuses of the form `pass_for_stated_increment`.
- `adid_avp_packet_profiles.json.zst` — `scope`, the thin image hash, "watch extents" (memory observation windows, with the caveat that a window may span several allocation epochs).
- `*_manifest.json.zst` — `created_utc`, `goal_status: active`, `inputs_preserved` (path, size, SHA-256 of the original inputs), and a list of all previously published files with their hashes.

---

## 5. Proof methods in detail

### 5.1 "Original bytes first"

All readers re-read the image file, check its hash, parse the fat header, select the slice, reconstruct chained fixups (pointer-chain formats, authenticated pointers with diversity/key), and cross-check the result against `dyld_info` output. Imports are resolved down to the export in a specific shared-cache dylib. For arm64e, PAC is taken into account: indirect `BLRAA/BRAA` calls are not considered resolved until the target is proven through data or algebra.

### 5.2 Private execution in Unicorn

- **Only the original code** of the selected image is executed, in isolated memory; the loader, IPC, file system and host synchronization are never invoked.
- External APIs are replaced by **declared fixtures** (declared API results); the reports separate cases where "only API results vary" from cases with an explicit override of PC/frame/context — the latter are marked as not proving reachability.
- "Retained profiles" are recorded: PC sequences, digests of instruction words, reads/writes within watch windows, and "byte epochs" (which store produced each byte).
- "Fresh replays" independently repeat a run and compare prefixes (often "N exact predecessor prefixes preserved").
- "Banks" (bank rules): for byte tables/codecs, all 256 inputs are checked.
- Mutation controls: a deliberately corrupted source or a removed store must be **rejected** by the validator — a check that the tests actually test something.
- Cross-process pairs (for example `akd` ↔ `adid`, `libnotify` ↔ `notifyd`) are executed in **separate guests** with an explicitly declared byte-level bridge or a shared-memory alias.

### 5.3 SMT/Z3

Used for: full-width codec identities (8/16/32/64), completeness of predicate partitions (for example, "of the 2³² values, exactly 14 select a command"), frame-offset arithmetic and stack deltas, and size ranges. Every proof is explicitly scoped: "local bit-vector equivalences only; no path/native reachability proof". A finite regression (as in `fairplay_dispatch_algebra.py`) is always kept separate from the algebraic proof and labeled "finite implementation cross-check".

### 5.4 The compiler as an ABI oracle

To avoid guessing structure layouts and registers, the analyst writes minimal declarations against real SDK headers (`IOKit`, `CoreFoundation`, `mach/message.h`, `bootstrap.h`, `IOUserClient.h`), compiles them to assembly, and compares the result with the original code. `_Static_assert` pins sizes and enum values.

### 5.5 Live observation

The `audit_live_*` and `audit_*_26C5047e` scripts are read-only and run with user privileges only: `sw_vers` (a hard build assert), `launchctl print` (active endpoints, launch reasons), `log` with predicates (for example on the `adid`/`fairplayd` processes and the `com.apple.xpc` subsystem), dumping a running process's entitlements to XML and DER and comparing them byte-by-byte with the signed CodeDirectory data, `ioreg` before/after (boot-session stability), and `PROC_PIDARCHINFO` (often `EPERM`). LLDB was used selectively for the analyst's own probes; DTrace was tried and ran into SIP — this is documented as a limitation. A separate series consists of controlled runs under RAX (`rax_*_report.md`), where the emulator and its task-port substitution are themselves the subject of observation.

### 5.6 Archived trace

`annotated-strace-rax-user.txt` (SHA-256 pinned) was produced by the command `rax-user --strace --strace-pc --strace-mach-msg fairplayd.arm64e`. `analyze_zut_trace.py` decodes the **raw hex bytes** of headers and descriptors without trusting the printed annotations; the `archived_*` series then attributes each message to installed library code (by reproducing the request bytes: the matching dictionary, restartable ranges). The trace image is matched to the IDB through the UUID and `__TEXT` section hashes, even though the whole-file hashes differ.

### 5.7 Input preservation

No step modifies the binary, the IDB, `analysis.md`, the C export or previously published reports, except for an explicitly listed set of hubs. `seal_*` checks this against a manifest of thousands of files ("1626-artifact baseline preservation with six permitted reporting/index changes").

---

## 6. How confidence is expressed

### 6.1 Assumption register

Every report contains an "Assumption | Dependent results | Stress test / falsification probe" table with local labels (`AS1–AS5`, `T1–T5`, `P1–P10`, `D1–D10`, `AR1…`, `EV1…`). Section headings are tagged with the labels of the assumptions their conclusions depend on (for example "## Exact first request layout [P3,P5,P6]"). This lets the reader see which conclusions collapse if an assumption turns out to be false.

### 6.2 Verdicts and vocabulary

| Term | Meaning |
| --- | --- |
| **Supported / Supported with correction** | Confirmed within the stated assumptions and the cited static evidence |
| **Partial** | The observation is confirmed, the interpretation is not |
| **Contradicted** | Refuted by primary data |
| **Unsupported** | Insufficient data (does not mean "impossible") |
| *native confirmed* | Verified against machine code, not only pseudocode |
| *source established* | Established from the image's original code |
| *established interface role / interface established* | Role established at the interface level (arguments, calls, strings); the internal operation is not |
| *strong contextual inference* | A strong inference from context (fields, callers), without a full proof |
| *conditional* | True under explicitly named preconditions (for example "under explicit repair-return models") |
| *private / bounded / finite* | Obtained in a private model, over a finite set of cases |
| ***unknown*** | Explicitly unknown; highlighted in bold in the reports and always listed at the end of the paragraph ("Native delivery … remain unknown") |

The key distinction drawn throughout: **route ≠ delivery ≠ operation success**. A pointer being present in a table does not mean it is reachable; successful transport (IOKit status 0) does not mean the operation succeeded when the status is nested inside the output structure; a private run does not mean native behavior.

### 6.3 Quality gates QG1–QG7

Every increment ends with a "Quality gates" section (and a `*_quality_gates.json` file):

| Gate | Content |
| --- | --- |
| QG1 | Factual, descriptive analysis (no normative judgments) |
| QG2 | Assumptions are listed, and each has a stress test/falsifier |
| QG3 | Data flow, control flow, external control, environment, architecture and touch points are covered |
| QG4 | Numbers are reproducible: sizes, offsets, units, selector arithmetic, counters |
| QG5 | Contradictions are resolved or bounded; the unknown stays unknown |
| QG6 | Sources are distinguished: inputs, IDB, file bytes, primary references |
| QG7 | Extension is bounded by significance (High/Medium/Low impact) |

The status is usually `pass_for_stated_increment` with `full_goal_complete: false` — the increment is closed, but the overall goal ("active interface investigation") is not.

### 6.4 Accounting for performance and boundaries

Scripts state their complexity (`O(B+F+I)` and the like) and limits (hooks per case, a 30 s SMT timeout, API byte limits), and the reports separately list "stop boundaries" — where private execution was halted (an unbacked load, an unknown external call) — so that a stop is not passed off as behavior.

---

## 7. Evolution of the research

1. **Phase 0 — hypothesis.** `analysis.md`, based on `nm -C` and call-graph screenshots.
2. **Phase 1 — kext corroboration** (2026-11-01). Six root scripts, `analysis_corroboration.md`, `foundational_triage_report.md`, `mach_ports_report.md`, `interface_abi_report.md`, `obfuscated_routines_report.md`: the exact table of 17 selectors, admission, RPC502/700, decompilation limitations.
3. **Phase 2 — cross-layer interfaces.** The `fairplayd` daemon (≈530 `daemon_*` reports), CoreFP, CoreLSKD/LSKD, CoreKE, the AES pipeline, the XNU kernel (MIG, namespace, reply ports, copyout), launchd, CoreADI, Arcade, App Store; analysis of the `zut` trace.
4. **Phase 3 — live on `26C5035r`.** `live_*` (AppleAVD as a FairPlay client, entitlements, the IOKit registry, launch reasons), controlled RAX runs.
5. **Phase 4 — repeat on `26C5047e`.** Reports with the build suffix: what persisted and what changed (for example, `fairplayd` gaining `adi-client`).

Hubs are updated like journals: new findings are added **at the top** in "Subsequent … evidence" / "Latest increment" blocks, and historical sections are kept with the note "Earlier boundaries below retain their historical scopes".

---

## 8. Navigating the original repository

### 8.1 Where to start

| Goal | File |
| --- | --- |
| Understand the kext as a whole and its limitations | `foundational_triage_report.md` (from the `## Identity, measurement, and assumptions` section, ≈line 624) |
| See what was wrong in the original hypothesis | `analysis.md` → `analysis_corroboration.md` |
| Map of ports and messages | `mach_ports_report.md`, the "Incoming/outgoing port interfaces" table |
| ABI at the boundaries | `interface_abi_report.md` |
| Latest findings and an index of all artifacts | `interface_investigation_status.md` (newest at the top; `## Current evidence coverage` is the index) |
| Role of every kext function | `triage_evidence/routine_catalog.json.zst`, `userclient_provider_routes.json.zst` |
| Obfuscated routines | `obfuscated_routines_report.md` |

### 8.2 Navigation techniques

- **By prefix**: `ls *_report.md | grep ^adid_` gives a topic; `ls triage_evidence/ | grep ^adid_avp_packet` gives all of its evidence.
- **By MIG ID**: `grep -l "61471" *.md` finds all reports about the Arcade subscription; likewise `rpc502`, `fpsd1200`, `2862` (IOServiceOpen), `2865` (structure method), and so on.
- **By build**: `ls *26C5047e*` lists the repeat-wave reports.
- **Live vs. static**: `live_*`, `audit_live_*.py` are system observations; everything else is static analysis plus private execution.
- **Checking a claim**: in the report, find the assumption label → the assumption table → the link to `*_checks.json.zst` → the `validate_*.py` script that checks it; decompress with `zstd -dc file.json.zst | head`.
- **SMT**: `z3 file.smt2` should return `unsat` for proof queries.
- **Reproduction**: the root scripts read uncompressed `triage_evidence/*.json`, while in the published repository these files (`native_function_layout`, `function_index`, `routine_catalog`, `validation` and others) are stored as `*.json.zst` and must first be decompressed with `zstd -d`; `capstone` is required, and `fairplay_validate_triage.py` additionally needs the local C export, which is not in git; the `triage_evidence` scripts expect the original system paths and hashes — on a different build they **deliberately fail** on an assert.

The claim-checking path from the list above:

```mermaid
flowchart LR
    CLAIM["Claim in a report"] --> LABEL["Assumption label<br/>e.g. [P3,P5,P6]"]
    LABEL --> REG["Assumption register<br/>(assumption, dependent results, falsifier)"]
    REG --> CHK["*_checks.json.zst<br/>(decompress with zstd -dc)"]
    CHK --> SCR["validate_*.py<br/>that performs the check"]
    CLAIM --> SMTQ["Related *.smt2"]
    SMTQ --> Z3["z3 file.smt2<br/>expected: unsat"]
```

### 8.3 Limitations to keep in mind

- Addresses are unslid and tied to a specific slice/hash; another build requires recomputation.
- Most of the "execution" is a private model; native behavior was confirmed only by live metadata audits and a few RAX runs.
- A native Open of FairPlayIOKit by the real `fairplayd` and successful crypto operations were **not observed** in the repository.
- Abbreviation names (LSKD, FPDI, Hoover, SPIM/CPIM, MID/OTP) are contextual and not confirmed by Apple sources.

---

## 9. Anatomy of a typical report

Second-wave reports share an almost unchanging skeleton; once you know it, any of the ~1,400 files can be read in minutes.

| Section | What it contains |
| --- | --- |
| Heading `# <component>: <topic>` | The component and the subject of the increment |
| First 1–3 paragraphs | Summary: what is now established, what changed relative to the previous report, and the mandatory "… remain unknown" tail; links to the receipt/script |
| ASCII/Mermaid diagram | Data flow or message sequence; square brackets `[...]` denote modeled (fixture) segments |
| `## Identity / Provenance` | Paths, hashes, UUIDs, base, cache; what was read, what was compiled, what was executed privately, what was **not** executed |
| Topic sections tagged `[X1-X4]` | Tables of roles, ABI (offset / width / role), emission sites (PC), predicate partitions |
| `## Assumption register` | Assumption → dependent conclusions → falsifier |
| `## Verification / Reproduction` | Which scripts, how many cases, visits, assertions, `unsat` results; mutation controls |
| `## Bounded continuation` | Next steps, ranked by significance (High/Medium/Low) |
| `## Quality gates` | QG1–QG7 for this increment |

Live reports are shorter: "what was observed on build X" → a table of processes/objects → "Assumptions and verification".

## 10. Walkthrough of one increment: `adid_avp_packet`

An example of a "full cycle" for one topic (without disclosing packet contents):

1. `adid_reader.py` — the shared `adid` reader: checks the hash of the universal file and the selected slice, the `cafebabe` magic, function starts, and format-1 chained fixups, with an independent cross-check against the saved `adid_fixups.txt`.
2. `recover_adid_avp_packets.py` — extracts from the original code the local codecs for typed records (a 10-byte record header, three tags, scalar length checks) and generates six SMT queries with a 30 s timeout.
3. `probe_adid_avp_packets.py` — 32 complete original callbacks in which **only** the declared API results vary; no PC/frame/context overrides; up to 800,000 hooks per case; execution stops before the second method 100 reply.
4. Six `.smt2` files (`byte8`, `tag16`, `word32`, `scalar64`, `extent64`, `return_count64`) — all `unsat`.
5. `validate_*` — 147,690 assertions; a separate byte-audit case; 9 "fresh" callback runs (≈2.5 million steps).
6. Receipts: `_contracts`, `_profiles`, `_checks`, `_byte_audit`, `_preservation`, `_quality_gates` (`native_target_executed: false`, `full_goal_complete: false`).
7. The report `adid_avp_packet_report.md` states the conclusion (the structure of the 144-byte request, the role of the reply counter, the 320-byte repeat) and explicitly declines to attribute to the packets the meaning of a successful protected operation.

## 11. Distribution of evidence by subsystem

Rough number of `triage_evidence/` files by the first token of the name (scripts included): `daemon` ≈3,400, `audit` ≈840 (live/audits), `recover` ≈650, `lskd` ≈620, `kernel` ≈540, `validate`/`verify` ≈530 each, `rpc502` ≈340, `probe` ≈320, `live` ≈240, `seal` ≈240, `adid` ≈160, `kext` ≈150, `replay` ≈150, `userclient` ≈110, `corefp`/`cf` ≈100 each, `prove` ≈100, `sample` ≈100, `aes` ≈70, `fpsd1201` ≈55, `arcade` ≈50, `notifyd` ≈40, `legacy` ≈40. This reflects well where the main effort went: the `fairplayd` daemon (especially its obfuscated "mode one" computation pipeline), LSKD requests in the kext, and the XNU kernel.

---

## 12. Cross-references to `fairplay-research` chapters

- [`areas/50-periphery-adid-arcade-appstore.md`](areas/50-periphery-adid-arcade-appstore.md) — the periphery (ADID, akd, notifyd, Arcade, App Store, managed apps, launchd, the RAX archive) and the hubs.
- Kernel: [`10-kernel-aes-iokit-keystore`](areas/10-kernel-aes-iokit-keystore.md), [`11-kernel-mach-transport-userclient`](areas/11-kernel-mach-transport-userclient.md).
- The `fairplayd` daemon: [`20`](areas/20-fairplayd-init-admission-dispatch.md), [`21`](areas/21-fairplayd-selector21-mig-registries.md), [`22`](areas/22-fairplayd-ipc-lifecycle-disk-state.md).
- Frameworks and protocols: [`30-client-frameworks-corefp-corelskd-coreke`](areas/30-client-frameworks-corefp-corelskd-coreke.md), [`31-userclient-fpsd-lskd-protocols`](areas/31-userclient-fpsd-lskd-protocols.md).
- Live observations: [`40-live-topology`](areas/40-live-topology.md), [`41-live-transport-observations`](areas/41-live-transport-observations.md).

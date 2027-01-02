# Dependency Subgroup: OS Clock, Filesystem & Saga-Custody Process-Boundary Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Five OS host and durable saga-custody process-boundary adapter packages partitioned across **`L1-CT` (`torrent-core`, `4` packages)** and **`L2` (`host-platform`, `1` package)**, implementing the upstream `L1-CT` family ports of [process-and-custody-ports.md](./process-and-custody-ports.md) alongside `L1-CT` `adapter-entropy-os` in [cryptographic-and-process-concretes.md](./cryptographic-and-process-concretes.md):
- **`4` `L1-CT` (`torrent-core`) adapters:** `adapter-clock-os`, neutralized `adapter-filesystem-os` (`9` XDG base host scopes + `ExtensionPrivateStore` + canonicalized `ConsentedExternalPathGrant` / `ProvisionalBackupSwap`; `0` `idempotency-store-port` inner selection), `adapter-idempotency-store-redb`, and `adapter-at-rest-cipher-aes-gcm` (`IW-05` zero-churn `R-PORT-COMPAT`).
- **`1` `L2` (`host-platform`) adapter:** `adapter-operator-escalation-ipc` (daemon IPC implementation of neutralized `L1-CT` `IOperatorEscalationPort` for neutral protocol saga, unresolvable lapsed-lease, and compensation-failure escalation).
All five packages (`20` flat `<package>/<folder>` source-unit rows) are mapped at **source-unit** resolution (`settings` → `declaration` → `error` → `adapter`), carrying zero production edges to sibling concretes or adapters and zero production consumers outside per-layer composition roots (`L1-CT`/`L2`/`L3`/`L4` roots for the `4` `L1-CT` adapters; `L2`/`L3`/`L4` daemon-bearing roots only for `L2` `adapter-operator-escalation-ipc`).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers` in `chain-foundation`, evolved from `boundary-wrappers`)
- **Consumed by:** `L1-CT` `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`; `L2` `adapter-operator-escalation-ipc`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` + `ct-crypto-merkle` in `chain-foundation`, incl. 11-slot `ClaimVoucherProduct` with `claimant_key_commitment_64B`, & `L1-CT` `chaintorrent-products` in `torrent-core`, incl. outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, split from `protocol-products`)
- **Consumed by:** `L1-CT` `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`; `L2` `adapter-operator-escalation-ipc`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture) (native-host-only `[dev-dependencies]` `L0` `ct-test-support` in `chain-foundation`, housing evolved `telemetry-capture/capture` on `tracing-core >= 0.1.38` with zero `[patch.crates-io]`; `--exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked` across the `7` production `L0` crates)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-clock-os/adapter`, `adapter-filesystem-os/adapter`, `adapter-idempotency-store-redb/{settings,declaration,adapter}`, `adapter-at-rest-cipher-aes-gcm/{settings,adapter}`, `adapter-operator-escalation-ipc/adapter`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `adapter-at-rest-cipher-aes-gcm`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `adapter-clock-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `adapter-filesystem-os`, `adapter-idempotency-store-redb`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-idempotency-store-redb`, `adapter-operator-escalation-ipc`

### Import: at-rest-cipher-port
- **Upstream source:** [process-and-custody-ports.md — Export: at-rest-cipher-port](./process-and-custody-ports.md#export-at-rest-cipher-port)
- **Consumed by:** `adapter-at-rest-cipher-aes-gcm`, `adapter-idempotency-store-redb`

### Import: operator-escalation-port
- **Upstream source:** [process-and-custody-ports.md — Export: operator-escalation-port](./process-and-custody-ports.md#export-operator-escalation-port)
- **Consumed by:** `adapter-operator-escalation-ipc`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-clock-os/settings` | `L1-CT` Adapter (`torrent-core`): holder-scoped `ClockAuthorityScope` and retry-wait call-deadline admission narrowing untrusted JSON (`fuzz/fuzz_targets/settings.rs`); direct OS time reads carry no call deadline | [clock-port](#import-clock-port) | XA-06@v3, XA-10@v3 least-authority clock scope and retry-wait deadline settings admission |
| `adapter-clock-os/declaration` | `L1-CT` Adapter (`torrent-core`): static `ClockDeclaration` (`ClockIdentifier::OsClock`) and monotonic authority-scope narrowing for direct no-deadline OS time reads and separate deadlined retry-wait | `adapter-clock-os/settings`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port) | XA-06@v3, XA-10@v3 OS clock static declaration |
| `adapter-clock-os/error` | `L1-CT` Adapter (`torrent-core`): thread-safe `OsClockError` confining direct read refusals (unpermitted clock or out-of-range time; no `TimerUnavailable` or `CallDeadlineExceeded` on reads) and separate retry-wait timer/deadline failures | `adapter-clock-os/declaration`, [clock-port](#import-clock-port) | XA-06@v3, XA-10@v3 owned thread-safe OS clock error |
| `adapter-clock-os/adapter` | `L1-CT` Adapter (`torrent-core`): `IClockPort` implementation providing direct no-deadline OS wall-clock, monotonic, and freshness reads (zero telemetry durations) plus a separate `Send`-future deadlined cancel-safe retry-wait method + contract runners | `adapter-clock-os/settings`, `adapter-clock-os/declaration`, `adapter-clock-os/error`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-06@v3, XA-10@v3 OS clock port conformance |
| `adapter-filesystem-os/settings` | `L1-CT` Adapter (`torrent-core`): holder-scoped neutralized `FilesystemHolderScope` (`9` XDG base scopes + `ExtensionPrivateStore(ExtensionNamespaceId)` + `ConsentedExternalPathGrant`; `PackageManagerConfigScope` `Retired 2027-01-01`), root directory, operational deadline, and max-I/O admission (`fuzz/fuzz_targets/settings.rs`) | [filesystem-port](#import-filesystem-port) | SI-05, PR-04 holder-scoped neutralized filesystem settings admission |
| `adapter-filesystem-os/declaration` | `L1-CT` Adapter (`torrent-core`): static `FilesystemDeclaration` (`FilesystemIdentifier::Os`) across `9` XDG base scopes, `ExtensionPrivateStore` (custody secret envelopes forbidden), and `ProvisionalBackupSwap`-only `ConsentedExternalPathGrant` (`ProjectConfigReadWrite` `Retired 2027-01-01`; `compensable`/`resumable` finality; zero `idempotency-store-port` inner selection) | `adapter-filesystem-os/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port) | SI-05, PR-04 neutralized OS filesystem static declaration |
| `adapter-filesystem-os/error` | `L1-CT` Adapter (`torrent-core`): thread-safe `OsFilesystemError` preserving unconsumed single-use/secret wrappers and confining OS I/O, permission, and reserved-root canonicalization escape failures | `adapter-filesystem-os/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port) | SI-05, PR-04 filesystem error and single-use move recovery |
| `adapter-filesystem-os/adapter` | `L1-CT` Adapter (`torrent-core`): `Send`-future `IFilesystemPort` over principal-permissioned directories, same-volume `{holder_root}/tmp/` `.tmp`/`.bak` atomic temp-then-rename (`Fresh`/`ResumeByKey`), and canonicalized (symlink, bind-mount, Windows junction, UNC, case-insensitive volume) `ConsentedExternalPathGrant` `ProvisionalBackupSwap` + contract runners | `adapter-filesystem-os/settings`, `adapter-filesystem-os/declaration`, `adapter-filesystem-os/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-05@v2, PR-04@v2 neutralized OS filesystem, canonicalization, and atomic-rename conformance |
| `adapter-idempotency-store-redb/settings` | `L1-CT` Adapter (`torrent-core`): holder-scoped `IdempotencyNamespace`, lease/retention bounds, and call-deadline admission (`fuzz/fuzz_targets/settings.rs`) | [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2 holder-scoped idempotency-store settings admission |
| `adapter-idempotency-store-redb/declaration` | `L1-CT` Adapter (`torrent-core`): static `IdempotencyStoreDeclaration` (`IdempotencyStoreIdentifier::Redb`) declaring inner `clock-port`, `filesystem-port`, and `at-rest-cipher-port` selections over `L0`/`L1-CT` split products | `adapter-idempotency-store-redb/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2, CR-07@v3 `redb` idempotency-store declaration |
| `adapter-idempotency-store-redb/error` | `L1-CT` Adapter (`torrent-core`): thread-safe `RedbIdempotencyStoreError` preserving inner `ClockError`, `FilesystemError`, and `AtRestCipherError` and unconsumed single-use custody slots | `adapter-idempotency-store-redb/declaration`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [idempotency-store-port](#import-idempotency-store-port) | XA-03@v2, CR-07@v3 inner error preservation and single-use custody recovery |
| `adapter-idempotency-store-redb/adapter` | `L1-CT` Adapter (`torrent-core`): `Send`-future `IIdempotencyStorePort` over private `redb` 4.3.0 `stage_leases_and_outcomes` and `saga_runs` tables (monotonic `FencingToken`, encrypted custody, additive `@vN` data-only outcomes, zero stored errors) + contract runners | `adapter-idempotency-store-redb/settings`, `adapter-idempotency-store-redb/declaration`, `adapter-idempotency-store-redb/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2, CR-07@v3, XA-10@v3 durable lease-fenced idempotency store conformance |
| `adapter-at-rest-cipher-aes-gcm/settings` | `L1-CT` Adapter (`torrent-core`): holder-scoped `DeviceCustodyRole`, `AtRestCustodyPurpose`, and call-deadline admission (`fuzz/fuzz_targets/settings.rs`; `IW-05` zero-churn `R-PORT-COMPAT`) | [at-rest-cipher-port](#import-at-rest-cipher-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-07, IW-05 holder-scoped at-rest cipher settings admission |
| `adapter-at-rest-cipher-aes-gcm/declaration` | `L1-CT` Adapter (`torrent-core`): static `AtRestCipherDeclaration` (`AtRestCipherIdentifier::Aes256Gcm`) refusing `MemoryOnly` secrets and declaring inner `entropy-port` and `clock-port` selections over `L0`/`L1-CT` split products | `adapter-at-rest-cipher-aes-gcm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [at-rest-cipher-port](#import-at-rest-cipher-port) | CR-07@v3, IW-05@v3 `AES-256-GCM` at-rest custody declaration |
| `adapter-at-rest-cipher-aes-gcm/error` | `L1-CT` Adapter (`torrent-core`): thread-safe `Aes256GcmAtRestError` preserving inner `EntropyError` and `ClockError` and unconsumed `AtRestRecoverableInput` wrappers | `adapter-at-rest-cipher-aes-gcm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [at-rest-cipher-port](#import-at-rest-cipher-port) | CR-07@v3, IW-05@v3 at-rest cipher error and single-use recovery |
| `adapter-at-rest-cipher-aes-gcm/adapter` | `L1-CT` Adapter (`torrent-core`): `Send`-future `IAtRestCipherPort` (`Seal`, `Open`, `Erase`) over private RustCrypto `aes-gcm` with `Reader` role confinement and zeroized key-slot erasure + contract runners | `adapter-at-rest-cipher-aes-gcm/settings`, `adapter-at-rest-cipher-aes-gcm/declaration`, `adapter-at-rest-cipher-aes-gcm/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-07@v3, IW-05@v3, XA-10@v3 at-rest custody encryption and erasure conformance |
| `adapter-operator-escalation-ipc/settings` | `L2` Adapter (`host-platform`): daemon IPC escalation sink endpoint, pre-parse frame bounds (`<= 2 MiB`), and call-deadline admission (`fuzz/fuzz_targets/settings.rs`) | [operator-escalation-port](#import-operator-escalation-port) | XA-04, RO-05 bounded `L2` daemon IPC operator-escalation settings admission |
| `adapter-operator-escalation-ipc/declaration` | `L2` Adapter (`host-platform`): static `OperatorEscalationMemberDeclaration` (`OperatorEscalationIdentifier::Ipc`, `Resumable`, neutral saga/lease/compensation only; product/redirect/toolchain variants `Retired 2027-01-01`) declaring inner `idempotency-store-port` and `clock-port` selections | `adapter-operator-escalation-ipc/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port) | XA-03@v2, XA-04@v4, RO-05@v2 `resumable` `L2` daemon IPC operator-escalation declaration |
| `adapter-operator-escalation-ipc/error` | `L2` Adapter (`host-platform`): secret-free `IpcOperatorEscalationError` preserving inner `IdempotencyStoreError` and `ClockError` with neutralized closed `DegradedDependencyKind` and safe `OperatorRecoveryAction` (zero package-redirect/toolchain variants) | `adapter-operator-escalation-ipc/declaration`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port) | XA-04@v4, RO-05@v2 intact secret-free `L2` escalation error fidelity |
| `adapter-operator-escalation-ipc/adapter` | `L2` Adapter (`host-platform`): `Send`-future `IOperatorEscalationPort` (`escalate_incident`, `reconcile_incident`) over local daemon IPC, injected `idempotency-store-port/call`, and `clock-port/call` + contract runners | `adapter-operator-escalation-ipc/settings`, `adapter-operator-escalation-ipc/declaration`, `adapter-operator-escalation-ipc/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2, XA-04@v4, RO-05@v2, XA-10@v3 unresolvable-lease `L2` daemon IPC escalation conformance |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers (L0 ct-boundary-wrappers)"]
        u_pp["protocol-products (L0 ct-core-types/ct-crypto-merkle & L1-CT chaintorrent-products)"]
        u_tc["telemetry-capture (L0 ct-test-support, test-support)"]
        u_ent["entropy-port (L1-CT)"]
        u_clk["clock-port (L1-CT)"]
        u_fs["filesystem-port (L1-CT neutralized)"]
        u_ids["idempotency-store-port (L1-CT)"]
        u_arc["at-rest-cipher-port (L1-CT)"]
        u_esc["operator-escalation-port (L1-CT neutral)"]
    end

    subgraph os_host["L1-CT OS Clock & Neutralized Filesystem Process-Boundary Adapters (source-unit)"]
        direction TB
        clk_s["adapter-clock-os/settings"] --> clk_d["adapter-clock-os/declaration"] --> clk_e["adapter-clock-os/error"] --> clk_a["adapter-clock-os/adapter"]
        fs_s["adapter-filesystem-os/settings"] --> fs_d["adapter-filesystem-os/declaration"] --> fs_e["adapter-filesystem-os/error"] --> fs_a["adapter-filesystem-os/adapter"]
    end

    subgraph saga_custody["L1-CT Durable Saga-Custody / At-Rest Cipher & L2 Daemon IPC Escalation Adapters (source-unit)"]
        direction TB
        ids_s["adapter-idempotency-store-redb/settings"] --> ids_d["adapter-idempotency-store-redb/declaration"] --> ids_e["adapter-idempotency-store-redb/error"] --> ids_a["adapter-idempotency-store-redb/adapter"]
        arc_s["adapter-at-rest-cipher-aes-gcm/settings"] --> arc_d["adapter-at-rest-cipher-aes-gcm/declaration"] --> arc_e["adapter-at-rest-cipher-aes-gcm/error"] --> arc_a["adapter-at-rest-cipher-aes-gcm/adapter"]
        esc_s["adapter-operator-escalation-ipc/settings"] --> esc_d["adapter-operator-escalation-ipc/declaration"] --> esc_e["adapter-operator-escalation-ipc/error"] --> esc_a["adapter-operator-escalation-ipc/adapter"]
    end

    u_bw --> os_host
    u_pp --> fs_d
    u_clk --> clk_s
    u_fs --> fs_s
    u_bw --> saga_custody
    u_pp --> saga_custody
    u_clk --> saga_custody
    u_fs --> ids_d
    u_arc --> ids_d
    u_ids --> ids_s
    u_ent --> arc_d
    u_arc --> arc_s
    u_ids --> esc_d
    u_esc --> esc_s
    u_tc -.->|test-support| os_host
    u_tc -.->|test-support| saga_custody

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    os_host --> d_wf
    saga_custody --> d_wf
    os_host --> d_shells
    saga_custody --> d_shells
```

---

## Outbound Peer Connections

### Export: process-and-custody-adapters
- **Producers:** `L1-CT` (`torrent-core`, `4` packages) `adapter-clock-os/{settings,declaration,error,adapter}`, `adapter-filesystem-os/{settings,declaration,error,adapter}`, `adapter-idempotency-store-redb/{settings,declaration,error,adapter}`, `adapter-at-rest-cipher-aes-gcm/{settings,declaration,error,adapter}`; `L2` (`host-platform`, `1` package) `adapter-operator-escalation-ipc/{settings,declaration,error,adapter}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: process-and-custody-adapters](./workflows-and-composition.md#import-process-and-custody-adapters) (`L2` `chaintorrentd` and `apps/installer` wire both the `4` `L1-CT` adapters and `L2` `adapter-operator-escalation-ipc`)
  - [shells-services-and-release.md — Import: process-and-custody-adapters](./shells-services-and-release.md#import-process-and-custody-adapters) (`L1-CT` `apps/calibration` and non-daemon `L4` services wire strictly from the `4` `L1-CT` adapters with zero `L2` `adapter-operator-escalation-ipc` edge; `L3` roots wire across `L1-CT` & `L2`)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`20` internal nodes across `5` adapter packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges (or at Phase 3c repository amputation), split along the zero-edge `L1-CT` / `L2` parallel adapter seam into `core-os-and-saga-custody-adapters.md` (`L1-CT` `torrent-core` `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`) and `host-operator-escalation-adapters.md` (`L2` `host-platform` `adapter-operator-escalation-ipc`).

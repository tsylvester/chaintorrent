# Dependency Subgroup: OS Clock, Filesystem & Saga-Custody Process-Boundary Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Five OS host and durable saga-custody process-boundary adapter packages (`adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc`) implementing the upstream family ports of [process-and-custody-ports.md](./process-and-custody-ports.md) alongside `adapter-entropy-os` in [cryptographic-and-process-concretes.md](./cryptographic-and-process-concretes.md).
All five packages (`20` flat `<package>/<folder>` source-unit rows) are mapped at **source-unit** resolution (`settings` → `declaration` → `error` → `adapter`), carrying zero production edges to sibling concretes or adapters and zero production consumers outside composition roots.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `adapter-filesystem-os`, `adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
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
| `adapter-clock-os/settings` | Adapter: holder-scoped `ClockAuthorityScope` and retry-wait call-deadline admission narrowing untrusted JSON (`fuzz/fuzz_targets/settings.rs`); direct OS time reads carry no call deadline | [clock-port](#import-clock-port) | XA-06@v3, XA-10@v3 least-authority clock scope and retry-wait deadline settings admission |
| `adapter-clock-os/declaration` | Adapter: static `ClockDeclaration` (`ClockIdentifier::OsClock`) and monotonic authority-scope narrowing for direct no-deadline OS time reads and separate deadlined retry-wait | `adapter-clock-os/settings`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port) | XA-06@v3, XA-10@v3 OS clock static declaration |
| `adapter-clock-os/error` | Adapter: thread-safe `OsClockError` confining direct read refusals (unpermitted clock or out-of-range time; no `TimerUnavailable` or `CallDeadlineExceeded` on reads) and separate retry-wait timer/deadline failures | `adapter-clock-os/declaration`, [clock-port](#import-clock-port) | XA-06@v3, XA-10@v3 owned thread-safe OS clock error |
| `adapter-clock-os/adapter` | Adapter: `IClockPort` implementation providing direct no-deadline OS wall-clock, monotonic, and freshness reads (zero telemetry durations) plus a separate `Send`-future deadlined cancel-safe retry-wait method + contract runners | `adapter-clock-os/settings`, `adapter-clock-os/declaration`, `adapter-clock-os/error`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-06@v3, XA-10@v3 OS clock port conformance |
| `adapter-filesystem-os/settings` | Adapter: holder-scoped `FilesystemHolderScope` root directory, operational deadline, and max-I/O admission (`fuzz/fuzz_targets/settings.rs`) | [filesystem-port](#import-filesystem-port) | SI-05, PR-04 holder-scoped filesystem settings admission |
| `adapter-filesystem-os/declaration` | Adapter: static `FilesystemDeclaration` (`FilesystemIdentifier::Os`) across 10 holder scopes, 5 path forms, and `compensable`/`resumable` finality (zero `idempotency-store-port` inner selection) | `adapter-filesystem-os/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port) | SI-05, PR-04 OS filesystem static declaration |
| `adapter-filesystem-os/error` | Adapter: thread-safe `OsFilesystemError` preserving unconsumed single-use/secret wrappers and confining OS I/O and permission failures | `adapter-filesystem-os/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port) | SI-05, PR-04 filesystem error and single-use move recovery |
| `adapter-filesystem-os/adapter` | Adapter: `Send`-future `IFilesystemPort` over principal-permissioned directories and same-volume `{holder_root}/tmp/` `.tmp`/`.bak` atomic temp-then-rename (`Fresh`/`ResumeByKey`) + contract runners | `adapter-filesystem-os/settings`, `adapter-filesystem-os/declaration`, `adapter-filesystem-os/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-05@v2, PR-04@v2 OS filesystem and atomic-rename port conformance |
| `adapter-idempotency-store-redb/settings` | Adapter: holder-scoped `IdempotencyNamespace`, lease/retention bounds, and call-deadline admission (`fuzz/fuzz_targets/settings.rs`) | [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2 holder-scoped idempotency-store settings admission |
| `adapter-idempotency-store-redb/declaration` | Adapter: static `IdempotencyStoreDeclaration` (`IdempotencyStoreIdentifier::Redb`) declaring inner `clock-port`, `filesystem-port`, and `at-rest-cipher-port` selections | `adapter-idempotency-store-redb/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2, CR-07@v3 `redb` idempotency-store declaration |
| `adapter-idempotency-store-redb/error` | Adapter: thread-safe `RedbIdempotencyStoreError` preserving inner `ClockError`, `FilesystemError`, and `AtRestCipherError` and unconsumed single-use custody slots | `adapter-idempotency-store-redb/declaration`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [idempotency-store-port](#import-idempotency-store-port) | XA-03@v2, CR-07@v3 inner error preservation and single-use custody recovery |
| `adapter-idempotency-store-redb/adapter` | Adapter: `Send`-future `IIdempotencyStorePort` over private `redb` 4.3.0 `stage_leases_and_outcomes` and `saga_runs` tables (monotonic `FencingToken`, encrypted custody, data-only outcomes) + contract runners | `adapter-idempotency-store-redb/settings`, `adapter-idempotency-store-redb/declaration`, `adapter-idempotency-store-redb/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2, CR-07@v3, XA-10@v3 durable lease-fenced idempotency store conformance |
| `adapter-at-rest-cipher-aes-gcm/settings` | Adapter: holder-scoped `DeviceCustodyRole`, `AtRestCustodyPurpose`, and call-deadline admission (`fuzz/fuzz_targets/settings.rs`) | [at-rest-cipher-port](#import-at-rest-cipher-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-07, IW-05 holder-scoped at-rest cipher settings admission |
| `adapter-at-rest-cipher-aes-gcm/declaration` | Adapter: static `AtRestCipherDeclaration` (`AtRestCipherIdentifier::Aes256Gcm`) refusing `MemoryOnly` secrets and declaring inner `entropy-port` and `clock-port` selections | `adapter-at-rest-cipher-aes-gcm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [at-rest-cipher-port](#import-at-rest-cipher-port) | CR-07@v3, IW-05@v3 `AES-256-GCM` at-rest custody declaration |
| `adapter-at-rest-cipher-aes-gcm/error` | Adapter: thread-safe `Aes256GcmAtRestError` preserving inner `EntropyError` and `ClockError` and unconsumed `AtRestRecoverableInput` wrappers | `adapter-at-rest-cipher-aes-gcm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [at-rest-cipher-port](#import-at-rest-cipher-port) | CR-07@v3, IW-05@v3 at-rest cipher error and single-use recovery |
| `adapter-at-rest-cipher-aes-gcm/adapter` | Adapter: `Send`-future `IAtRestCipherPort` (`Seal`, `Open`, `Erase`) over private RustCrypto `aes-gcm` with `Reader` role confinement and zeroized key-slot erasure + contract runners | `adapter-at-rest-cipher-aes-gcm/settings`, `adapter-at-rest-cipher-aes-gcm/declaration`, `adapter-at-rest-cipher-aes-gcm/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [at-rest-cipher-port](#import-at-rest-cipher-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-07@v3, IW-05@v3, XA-10@v3 at-rest custody encryption and erasure conformance |
| `adapter-operator-escalation-ipc/settings` | Adapter: escalation sink endpoint, pre-parse frame bounds, and call-deadline admission (`fuzz/fuzz_targets/settings.rs`) | [operator-escalation-port](#import-operator-escalation-port) | XA-04, RO-05 bounded operator-escalation settings admission |
| `adapter-operator-escalation-ipc/declaration` | Adapter: static `OperatorEscalationMemberDeclaration` (`OperatorEscalationIdentifier::Ipc`, `Resumable`) declaring inner `idempotency-store-port` and `clock-port` selections | `adapter-operator-escalation-ipc/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port) | XA-03@v2, XA-04@v4, RO-05@v2 `resumable` operator-escalation declaration |
| `adapter-operator-escalation-ipc/error` | Adapter: secret-free `IpcOperatorEscalationError` preserving inner `IdempotencyStoreError` and `ClockError` with closed `DegradedDependencyKind` and safe `OperatorRecoveryAction` | `adapter-operator-escalation-ipc/declaration`, [boundary-wrappers](#import-boundary-wrappers), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port) | XA-04@v4, RO-05@v2 intact secret-free escalation error fidelity |
| `adapter-operator-escalation-ipc/adapter` | Adapter: `Send`-future `IOperatorEscalationPort` (`escalate_incident`, `reconcile_incident`) over injected `idempotency-store-port/call` and `clock-port/call` + contract runners | `adapter-operator-escalation-ipc/settings`, `adapter-operator-escalation-ipc/declaration`, `adapter-operator-escalation-ipc/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [operator-escalation-port](#import-operator-escalation-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2, XA-04@v4, RO-05@v2, XA-10@v3 unresolvable-lease operator escalation conformance |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_tc["telemetry-capture (test-support)"]
        u_ent["entropy-port"]
        u_clk["clock-port"]
        u_fs["filesystem-port"]
        u_ids["idempotency-store-port"]
        u_arc["at-rest-cipher-port"]
        u_esc["operator-escalation-port"]
    end

    subgraph os_host["OS Clock & Filesystem Process-Boundary Adapters (source-unit)"]
        direction TB
        clk_s["adapter-clock-os/settings"] --> clk_d["adapter-clock-os/declaration"] --> clk_e["adapter-clock-os/error"] --> clk_a["adapter-clock-os/adapter"]
        fs_s["adapter-filesystem-os/settings"] --> fs_d["adapter-filesystem-os/declaration"] --> fs_e["adapter-filesystem-os/error"] --> fs_a["adapter-filesystem-os/adapter"]
    end

    subgraph saga_custody["Durable Saga-Custody, At-Rest Cipher & Escalation Adapters (source-unit)"]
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
- **Producers:** `adapter-clock-os/{settings,declaration,error,adapter}`, `adapter-filesystem-os/{settings,declaration,error,adapter}`, `adapter-idempotency-store-redb/{settings,declaration,error,adapter}`, `adapter-at-rest-cipher-aes-gcm/{settings,declaration,error,adapter}`, `adapter-operator-escalation-ipc/{settings,declaration,error,adapter}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: process-and-custody-adapters](./workflows-and-composition.md#import-process-and-custody-adapters)
  - [shells-services-and-release.md — Import: process-and-custody-adapters](./shells-services-and-release.md#import-process-and-custody-adapters)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`20` internal nodes across `5` adapter packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel adapter seam into `os-clock-and-filesystem-adapters.md` (`adapter-clock-os`, `adapter-filesystem-os`) and `saga-custody-and-escalation-adapters.md` (`adapter-idempotency-store-redb`, `adapter-at-rest-cipher-aes-gcm`, `adapter-operator-escalation-ipc`).

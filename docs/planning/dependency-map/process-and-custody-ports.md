# Dependency Subgroup: Process-Boundary OS & Saga-Custody Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Six of the thirteen injected OS, process-boundary, and platform-boundary family port packages — operating-system process boundaries (`entropy-port`, `clock-port`, `filesystem-port`) and irreversible-effect saga custody (`idempotency-store-port`, `at-rest-cipher-port`, `operator-escalation-port`; `storage-port` in [ledger-and-swarm-ports.md](./ledger-and-swarm-ports.md), `{platform-paths,artifact-verifier,ipc}-port` in [host-and-stage-ports.md](./host-and-stage-ports.md), and `{lifecycle,credential-store,firewall}-port` in [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md) complete all thirteen).
Every port enforces holder-scoped least-authority handles ([least-authority.md](../../agents/standards/code/dependency-injection/least-authority.md)), zero concrete or adapter packages, and zero telemetry reporting (adapters alone report telemetry per [instrumentation.md](../../agents/standards/code/instrumentation.md)), mapped at flat `<package>/<folder>` **source-unit** resolution (`declaration` → `error` → cohesive `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` where irreversible → `test-support` `port_substitute`).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All six family port packages (`entropy-port`, `clock-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `operator-escalation-port`)

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `operator-escalation-port`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `entropy-port/declaration` | Family: `EntropyIdentifier` (`name()`), draw-width bounded form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers) | CR-05 declared entropy form bounds |
| `entropy-port/error` | Family: `EntropyDisposition`, `EntropyRefusalDetail`, and thread-safe `EntropyError` carrying opaque member source | `entropy-port/declaration`, [boundary-wrappers](#import-boundary-wrappers) | CR-05 fail-closed entropy error fidelity |
| `entropy-port/port` | Family: `dyn`-compatible `IEntropyPort` returning secret-wrapped random byte products | `entropy-port/declaration`, `entropy-port/error`, [boundary-wrappers](#import-boundary-wrappers) | CR-05 dynamically dispatchable OS entropy port |
| `entropy-port/acceptance` | Family: entropy slot form acceptance returning computed output form or composition refusal directly | `entropy-port/declaration`, [boundary-wrappers](#import-boundary-wrappers) | CR-05 pre-run and receipt entropy form check |
| `entropy-port/call` | Family: single `entropy-port` family call entrypoint keyed by `EntropyIdentifier` plus producer/consumer contract runners behind `test-support` | `entropy-port/declaration`, `entropy-port/error`, `entropy-port/port`, `entropy-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers) | CR-05 sole entropy draw entrypoint injected into concretes |
| `entropy-port/port_substitute` | Family (`test-support`): deterministic seeded and fault-injectable stateful `IEntropyPort` substitute plus port-contract test runner | `entropy-port/declaration`, `entropy-port/error`, `entropy-port/port`, `entropy-port/acceptance`, `entropy-port/call`, [boundary-wrappers](#import-boundary-wrappers) | CR-05 deterministic and failure-state entropy verification without live OS |
| `clock-port/declaration` | Family: `ClockIdentifier` (`name()`), direct wall/monotonic time-read (no deadline) and separate deadlined retry-wait form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers) | XA-06@v3, XA-10@v3 declared clock time-read and retry-wait form bounds |
| `clock-port/error` | Family: `ClockDisposition`, `ClockRefusalDetail` (no `TimerUnavailable` or `CallDeadlineExceeded` on direct time reads), and thread-safe `ClockError` carrying opaque member source | `clock-port/declaration`, [boundary-wrappers](#import-boundary-wrappers) | XA-06@v3, XA-10@v3 clock error fidelity |
| `clock-port/port` | Family: `dyn`-compatible `IClockPort` splitting direct no-deadline time reads (lease issue times, `τ_soft`/`τ_wallet` freshness checks) from a separate future-returning deadlined retry-wait method | `clock-port/declaration`, `clock-port/error`, [boundary-wrappers](#import-boundary-wrappers) | XA-06@v3, XA-10@v3 dynamically dispatchable OS clock port |
| `clock-port/acceptance` | Family: clock time-read and retry-wait form acceptance function | `clock-port/declaration`, [boundary-wrappers](#import-boundary-wrappers) | XA-06@v3, XA-10@v3 pre-run and receipt clock form check |
| `clock-port/call` | Family: `clock-port` family call entrypoints (direct time reads with no deadline; separate future-returning retry wait with a deadline) plus producer/consumer contract runners behind `test-support` | `clock-port/declaration`, `clock-port/error`, `clock-port/port`, `clock-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers) | XA-06@v3, XA-10@v3 sole clock entrypoints injected into stages and concretes |
| `clock-port/port_substitute` | Family (`test-support`): controllable advancing stateful `IClockPort` substitute covering direct time reads and future-returning deadlined retry waits plus port-contract test runner | `clock-port/declaration`, `clock-port/error`, `clock-port/port`, `clock-port/acceptance`, `clock-port/call`, [boundary-wrappers](#import-boundary-wrappers) | XA-06@v3, XA-10@v3 lease-expiry, `τ_soft` freshness, and retry-wait verification without wall-clock sleeps |
| `filesystem-port/declaration` | Family: `FilesystemIdentifier` (`name()`), path/permission/atomic-write form descriptors, and finality declaration (`compensable` / `resumable`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-05, PR-04 declared filesystem and atomic-commit forms |
| `filesystem-port/error` | Family: `FilesystemDisposition`, `FilesystemRefusalDetail`, and `FilesystemError` with single-use input recovery | `filesystem-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-05, PR-04 filesystem failure dispositions |
| `filesystem-port/port` | Family: `dyn`-compatible `IFilesystemPort` for holder-scoped least-authority directories, principal-permissioned reads, and atomic temp-then-rename writes | `filesystem-port/declaration`, `filesystem-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-05, PR-04 dynamically dispatchable least-authority filesystem port |
| `filesystem-port/acceptance` | Family: filesystem slot form and finality acceptance function | `filesystem-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-05, PR-04 pre-run and receipt filesystem form check |
| `filesystem-port/call` | Family: single `filesystem-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `filesystem-port/declaration`, `filesystem-port/error`, `filesystem-port/port`, `filesystem-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-05, PR-04 sole filesystem entrypoint |
| `filesystem-port/reconcile` | Family: lapsed-lease filesystem reconciliation entrypoint over `idempotency-store-port/call` and `IFilesystemPort` staged temp paths and committed targets | `filesystem-port/declaration`, `filesystem-port/error`, `filesystem-port/port`, `filesystem-port/acceptance`, `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, `idempotency-store-port/port_substitute`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 crash-safe atomic write reconciliation |
| `filesystem-port/port_substitute` | Family (`test-support`): in-memory permission- and crash-simulating stateful `IFilesystemPort` substitute plus port-contract runner | `filesystem-port/declaration`, `filesystem-port/error`, `filesystem-port/port`, `filesystem-port/acceptance`, `filesystem-port/call`, `filesystem-port/reconcile`, `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, `idempotency-store-port/port_substitute`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SI-05, PR-04 deterministic filesystem fault and permission verification |
| `idempotency-store-port/declaration` | See [idempotency-store-port/declaration ownership](#idempotency-store-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 fencing-token lease, custody, and outcome-record declarations |
| `idempotency-store-port/error` | Family: `IdempotencyStoreDisposition`, `IdempotencyStoreRefusalDetail` (`LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `ReplayedFailure`), and `IdempotencyStoreError` returning unconsumed single-use inputs on pre-custody failure | `idempotency-store-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 lease conflict, fingerprint mismatch, and single-use recovery errors |
| `idempotency-store-port/port` | Family: `dyn`-compatible `IIdempotencyStorePort` enforcing monotonic fencing tokens, superseded-token write rejection, single-use custody, and data-only outcome records | `idempotency-store-port/declaration`, `idempotency-store-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 durable idempotency and saga-progress store port |
| `idempotency-store-port/acceptance` | Family: idempotency-store form and retention acceptance function | `idempotency-store-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 pre-run and receipt store form check |
| `idempotency-store-port/call` | Family: single `idempotency-store-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 sole durable idempotency-store entrypoint |
| `idempotency-store-port/port_substitute` | Family (`test-support`): stateful in-memory `IIdempotencyStorePort` substitute tracking lease tokens, single-use custody, and outcome records plus port-contract runner | `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 full lease-lapse, fencing-token, and single-use custody verification |
| `at-rest-cipher-port/declaration` | Family: `AtRestCipherIdentifier` (`name()`), authenticated secret-custody ciphertext form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-07, IW-05 declared at-rest secret encryption forms |
| `at-rest-cipher-port/error` | Family: `AtRestCipherDisposition`, `AtRestCipherRefusalDetail`, and `AtRestCipherError` returning unconsumed secret/single-use wrappers | `at-rest-cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-07 secret-safe at-rest cipher failure dispositions |
| `at-rest-cipher-port/port` | Family: `dyn`-compatible `IAtRestCipherPort` encrypting secret-wrapped custody encodings at rest and erasing material on claim or expiry | `at-rest-cipher-port/declaration`, `at-rest-cipher-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-07, IW-05 at-rest secret custody encryption port |
| `at-rest-cipher-port/acceptance` | Family: at-rest cipher slot form acceptance function | `at-rest-cipher-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-07, IW-05 pre-run and receipt at-rest cipher form check |
| `at-rest-cipher-port/call` | Family: single `at-rest-cipher-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `at-rest-cipher-port/declaration`, `at-rest-cipher-port/error`, `at-rest-cipher-port/port`, `at-rest-cipher-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-07, IW-05 sole at-rest secret cipher entrypoint |
| `at-rest-cipher-port/port_substitute` | Family (`test-support`): stateful in-memory `IAtRestCipherPort` substitute tracking active and erased ciphertexts plus port-contract runner | `at-rest-cipher-port/declaration`, `at-rest-cipher-port/error`, `at-rest-cipher-port/port`, `at-rest-cipher-port/acceptance`, `at-rest-cipher-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-07 deterministic at-rest encryption and erasure verification |
| `operator-escalation-port/declaration` | Family: `OperatorEscalationIdentifier` (`name()`), unresolvable-lease and compensation-alert form descriptors, and `resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-04, RO-05 declared operator escalation forms |
| `operator-escalation-port/error` | Family: `OperatorEscalationDisposition`, `OperatorEscalationRefusalDetail`, and `OperatorEscalationError` | `operator-escalation-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-04 secret-free escalation failure dispositions |
| `operator-escalation-port/port` | Family: `dyn`-compatible `IOperatorEscalationPort` surfacing unresolvable lapsed records and compensation failures from the background completer | `operator-escalation-port/declaration`, `operator-escalation-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-04, RO-05 driven operator-escalation port |
| `operator-escalation-port/acceptance` | Family: operator-escalation form acceptance function | `operator-escalation-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-04, RO-05 pre-run and receipt escalation form check |
| `operator-escalation-port/call` | Family: single `operator-escalation-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `operator-escalation-port/declaration`, `operator-escalation-port/error`, `operator-escalation-port/port`, `operator-escalation-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-04, RO-05 sole driven escalation entrypoint |
| `operator-escalation-port/reconcile` | Family: lapsed-lease operator-escalation reconciliation entrypoint over `idempotency-store-port/call` and `IOperatorEscalationPort` | `operator-escalation-port/declaration`, `operator-escalation-port/error`, `operator-escalation-port/port`, `operator-escalation-port/acceptance`, `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, `idempotency-store-port/port_substitute`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03, XA-04 crash-safe resumable escalation reconciliation |
| `operator-escalation-port/port_substitute` | Family (`test-support`): stateful in-memory `IOperatorEscalationPort` substitute recording escalated incidents plus port-contract runner | `operator-escalation-port/declaration`, `operator-escalation-port/error`, `operator-escalation-port/port`, `operator-escalation-port/acceptance`, `operator-escalation-port/call`, `operator-escalation-port/reconcile`, `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, `idempotency-store-port/port_substitute`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-04 completer escalation verification |

#### idempotency-store-port/declaration ownership

- Declares `IdempotencyStoreIdentifier` (`name()`), holder-scoped namespace settings ([least-authority.md](../../agents/standards/code/dependency-injection/least-authority.md)), retention and lease-duration bounds, keyed-digest input fingerprint slots, encrypted single-use custody slots, and additive-versioned data-only settlement outcome records (holding output product encodings or observed service settlement facts, never stored errors or error codes per [errors-and-returns.md](../../agents/standards/code/errors-and-returns.md)).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
    end

    subgraph os_ports["OS Entropy, Clock & Filesystem Family Ports"]
        direction TB
        ent_d["entropy-port/declaration"] --> ent_e["entropy-port/error"] --> ent_p["entropy-port/port"] --> ent_c["entropy-port/call"] --> ent_s["entropy-port/port_substitute"]
        ent_d --> ent_a["entropy-port/acceptance"] --> ent_c

        clk_d["clock-port/declaration"] --> clk_e["clock-port/error"] --> clk_p["clock-port/port"] --> clk_c["clock-port/call"] --> clk_s["clock-port/port_substitute"]
        clk_d --> clk_a["clock-port/acceptance"] --> clk_c

        fs_d["filesystem-port/declaration"] --> fs_e["filesystem-port/error"] --> fs_p["filesystem-port/port"] --> fs_c["filesystem-port/call"] --> fs_s["filesystem-port/port_substitute"]
        fs_d --> fs_a["filesystem-port/acceptance"] --> fs_c
        fs_p --> fs_r["filesystem-port/reconcile"] --> fs_s
        fs_a --> fs_r
    end

    subgraph saga_ports["Durable Idempotency, At-Rest Cipher & Operator Escalation Ports"]
        direction TB
        ids_d["idempotency-store-port/declaration"] --> ids_e["idempotency-store-port/error"] --> ids_p["idempotency-store-port/port"] --> ids_c["idempotency-store-port/call"] --> ids_s["idempotency-store-port/port_substitute"]
        ids_d --> ids_a["idempotency-store-port/acceptance"] --> ids_c

        arc_d["at-rest-cipher-port/declaration"] --> arc_e["at-rest-cipher-port/error"] --> arc_p["at-rest-cipher-port/port"] --> arc_c["at-rest-cipher-port/call"] --> arc_s["at-rest-cipher-port/port_substitute"]
        arc_d --> arc_a["at-rest-cipher-port/acceptance"] --> arc_c

        esc_d["operator-escalation-port/declaration"] --> esc_e["operator-escalation-port/error"] --> esc_p["operator-escalation-port/port"] --> esc_c["operator-escalation-port/call"] --> esc_s["operator-escalation-port/port_substitute"]
        esc_d --> esc_a["operator-escalation-port/acceptance"] --> esc_c
        esc_p --> esc_r["operator-escalation-port/reconcile"] --> esc_s
        esc_a --> esc_r
    end

    ids_s --> fs_r
    ids_s --> esc_r
    u_bw --> ent_d
    u_bw --> clk_d
    u_bw --> fs_d
    u_pp --> fs_d
    u_bw --> ids_d
    u_pp --> ids_d
    u_bw --> arc_d
    u_pp --> arc_d
    u_bw --> esc_d
    u_pp --> esc_d

    subgraph downstream["Downstream Peer Consumers"]
        d_ledg["ledger-and-swarm-ports.md"]
        d_hostp["6 irreversible host/CAS/custody/settlement/stage port peers"]
        d_cconc["cryptographic-and-process-concretes.md + 5 split OS-adapter & crypto/delivery concrete peers"]
        d_swad["swarm-and-storage-adapters.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    clk_c --> d_ledg
    ids_c --> d_ledg
    ids_c --> d_hostp
    ent_c --> d_cconc
    clk_c --> d_cconc
    fs_c --> d_cconc
    ids_c --> d_cconc
    arc_c --> d_cconc
    esc_c --> d_cconc
    ent_c --> d_swad
    clk_c --> d_swad
    fs_c --> d_swad
    ids_c --> d_swad
    ent_c --> d_hcad
    clk_c --> d_hcad
    fs_c --> d_hcad
    ids_c --> d_hcad
    arc_c --> d_hcad
    ent_c --> d_wf
    clk_c --> d_wf
    fs_c --> d_wf
    ids_c --> d_wf
    arc_c --> d_wf
    esc_c --> d_wf
    ent_c --> d_shells
    clk_c --> d_shells
    fs_c --> d_shells
    ids_c --> d_shells
    arc_c --> d_shells
    esc_c --> d_shells
```

---

## Outbound Peer Connections

### Export: entropy-port
- **Producers:** `entropy-port/declaration`, `entropy-port/error`, `entropy-port/port`, `entropy-port/acceptance`, `entropy-port/call`, `entropy-port/port_substitute`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: entropy-port](./cryptographic-and-process-concretes.md#import-entropy-port)
  - [process-and-custody-adapters.md — Import: entropy-port](./process-and-custody-adapters.md#import-entropy-port)
  - [signature-and-chain-forms-concretes.md — Import: entropy-port](./signature-and-chain-forms-concretes.md#import-entropy-port)
  - [kem-concretes.md — Import: entropy-port](./kem-concretes.md#import-entropy-port)
  - [envelope-concretes.md — Import: entropy-port](./envelope-concretes.md#import-entropy-port)
  - [delivery-proof-concretes.md — Import: entropy-port](./delivery-proof-concretes.md#import-entropy-port)
  - [swarm-and-storage-adapters.md — Import: entropy-port](./swarm-and-storage-adapters.md#import-entropy-port)
  - [platform-boundary-adapters.md — Import: entropy-port](./platform-boundary-adapters.md#import-entropy-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: entropy-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-entropy-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: entropy-port](./onboarding-identity-and-resolution-stage-concretes.md#import-entropy-port)
  - [host-custody-and-submission-adapters.md — Import: entropy-port](./host-custody-and-submission-adapters.md#import-entropy-port)
  - [workflows-and-composition.md — Import: entropy-port](./workflows-and-composition.md#import-entropy-port)
  - [shells-services-and-release.md — Import: entropy-port](./shells-services-and-release.md#import-entropy-port)

### Export: clock-port
- **Producers:** `clock-port/declaration`, `clock-port/error`, `clock-port/port`, `clock-port/acceptance`, `clock-port/call`, `clock-port/port_substitute`
- **Downstream consumers:**
  - [ledger-and-swarm-ports.md — Import: clock-port](./ledger-and-swarm-ports.md#import-clock-port)
  - [process-and-custody-adapters.md — Import: clock-port](./process-and-custody-adapters.md#import-clock-port)
  - [swarm-and-storage-adapters.md — Import: clock-port](./swarm-and-storage-adapters.md#import-clock-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: clock-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-clock-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: clock-port](./onboarding-identity-and-resolution-stage-concretes.md#import-clock-port)
  - [host-custody-and-submission-adapters.md — Import: clock-port](./host-custody-and-submission-adapters.md#import-clock-port)
  - [workflows-and-composition.md — Import: clock-port](./workflows-and-composition.md#import-clock-port)
  - [shells-services-and-release.md — Import: clock-port](./shells-services-and-release.md#import-clock-port)

### Export: filesystem-port
- **Producers:** `filesystem-port/declaration`, `filesystem-port/error`, `filesystem-port/port`, `filesystem-port/acceptance`, `filesystem-port/call`, `filesystem-port/reconcile`, `filesystem-port/port_substitute`
- **Downstream consumers:**
  - [process-and-custody-adapters.md — Import: filesystem-port](./process-and-custody-adapters.md#import-filesystem-port)
  - [swarm-and-storage-adapters.md — Import: filesystem-port](./swarm-and-storage-adapters.md#import-filesystem-port)
  - [host-lifecycle-keystore-and-firewall-adapters.md — Import: filesystem-port](./host-lifecycle-keystore-and-firewall-adapters.md#import-filesystem-port)
  - [cas-package-ingest-and-redirect-adapters.md — Import: filesystem-port](./cas-package-ingest-and-redirect-adapters.md#import-filesystem-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: filesystem-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-filesystem-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: filesystem-port](./onboarding-identity-and-resolution-stage-concretes.md#import-filesystem-port)
  - [workflows-and-composition.md — Import: filesystem-port](./workflows-and-composition.md#import-filesystem-port)
  - [shells-services-and-release.md — Import: filesystem-port](./shells-services-and-release.md#import-filesystem-port)

### Export: idempotency-store-port
- **Producers:** `idempotency-store-port/declaration`, `idempotency-store-port/error`, `idempotency-store-port/port`, `idempotency-store-port/acceptance`, `idempotency-store-port/call`, `idempotency-store-port/port_substitute`
- **Downstream consumers:**
  - [ledger-and-swarm-ports.md — Import: idempotency-store-port](./ledger-and-swarm-ports.md#import-idempotency-store-port)
  - [host-service-and-redirect-ports.md — Import: idempotency-store-port](./host-service-and-redirect-ports.md#import-idempotency-store-port)
  - [cas-package-and-ingest-ports.md — Import: idempotency-store-port](./cas-package-and-ingest-ports.md#import-idempotency-store-port)
  - [custody-and-identity-ports.md — Import: idempotency-store-port](./custody-and-identity-ports.md#import-idempotency-store-port)
  - [settlement-and-claim-ports.md — Import: idempotency-store-port](./settlement-and-claim-ports.md#import-idempotency-store-port)
  - [consumption-and-delivery-stage-ports.md — Import: idempotency-store-port](./consumption-and-delivery-stage-ports.md#import-idempotency-store-port)
  - [resolution-install-and-publish-stage-ports.md — Import: idempotency-store-port](./resolution-install-and-publish-stage-ports.md#import-idempotency-store-port)
  - [process-and-custody-adapters.md — Import: idempotency-store-port](./process-and-custody-adapters.md#import-idempotency-store-port)
  - [swarm-and-storage-adapters.md — Import: idempotency-store-port](./swarm-and-storage-adapters.md#import-idempotency-store-port)
  - [host-lifecycle-keystore-and-firewall-adapters.md — Import: idempotency-store-port](./host-lifecycle-keystore-and-firewall-adapters.md#import-idempotency-store-port)
  - [cas-package-ingest-and-redirect-adapters.md — Import: idempotency-store-port](./cas-package-ingest-and-redirect-adapters.md#import-idempotency-store-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: idempotency-store-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-idempotency-store-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: idempotency-store-port](./onboarding-identity-and-resolution-stage-concretes.md#import-idempotency-store-port)
  - [host-custody-and-submission-adapters.md — Import: idempotency-store-port](./host-custody-and-submission-adapters.md#import-idempotency-store-port)
  - [workflows-and-composition.md — Import: idempotency-store-port](./workflows-and-composition.md#import-idempotency-store-port)
  - [shells-services-and-release.md — Import: idempotency-store-port](./shells-services-and-release.md#import-idempotency-store-port)

### Export: at-rest-cipher-port
- **Producers:** `at-rest-cipher-port/declaration`, `at-rest-cipher-port/error`, `at-rest-cipher-port/port`, `at-rest-cipher-port/acceptance`, `at-rest-cipher-port/call`, `at-rest-cipher-port/port_substitute`
- **Downstream consumers:**
  - [process-and-custody-adapters.md — Import: at-rest-cipher-port](./process-and-custody-adapters.md#import-at-rest-cipher-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: at-rest-cipher-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-at-rest-cipher-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: at-rest-cipher-port](./onboarding-identity-and-resolution-stage-concretes.md#import-at-rest-cipher-port)
  - [host-custody-and-submission-adapters.md — Import: at-rest-cipher-port](./host-custody-and-submission-adapters.md#import-at-rest-cipher-port)
  - [workflows-and-composition.md — Import: at-rest-cipher-port](./workflows-and-composition.md#import-at-rest-cipher-port)
  - [shells-services-and-release.md — Import: at-rest-cipher-port](./shells-services-and-release.md#import-at-rest-cipher-port)

### Export: operator-escalation-port
- **Producers:** `operator-escalation-port/declaration`, `operator-escalation-port/error`, `operator-escalation-port/port`, `operator-escalation-port/acceptance`, `operator-escalation-port/call`, `operator-escalation-port/reconcile`, `operator-escalation-port/port_substitute`
- **Downstream consumers:**
  - [process-and-custody-adapters.md — Import: operator-escalation-port](./process-and-custody-adapters.md#import-operator-escalation-port)
  - [workflows-and-composition.md — Import: operator-escalation-port](./workflows-and-composition.md#import-operator-escalation-port)
  - [shells-services-and-release.md — Import: operator-escalation-port](./shells-services-and-release.md#import-operator-escalation-port)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the strictly one-way saga-custody → OS-reconcile seam into `saga-custody-ports.md` (`idempotency-store-port`, `at-rest-cipher-port`) upstream of `os-and-escalation-ports.md` (`entropy-port`, `clock-port`, `filesystem-port`, `operator-escalation-port`).

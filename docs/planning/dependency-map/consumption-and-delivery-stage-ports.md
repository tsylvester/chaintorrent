# Dependency Subgroup: Consumption, Delivery, Identity & First-Finder Application Stage Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four in-process application plan-stage family port packages — separated cohesive non-irreversible read-path `consumption-stage-port` (zero `reconcile`, zero `port_substitute`) and write-path irreversible `delivery-stage-port`, `identity-stage-port`, and `first-finder-stage-port` (each `+ reconcile` over `idempotency-store-port`, zero `port_substitute`) — mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `{consumption,delivery,identity,first-finder}-stage-port/call`, `{delivery,identity,first-finder}-stage-port/reconcile`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `delivery-stage-port/reconcile`, `identity-stage-port/reconcile`, `first-finder-stage-port/reconcile` (non-irreversible `consumption-stage-port` declares zero `reconcile`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `consumption-stage-port/declaration` | Family: `ConsumptionStageIdentifier` (`name()`: `read_path`), pre-decapsulation/piece receipt forms (`EC-01`, `EC-02`), `AttemptContext`, 2-of-3 quorum & `HARD` zeroization forms (zero `reconcile`, zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-01 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10 declared read-path consumption forms |
| `consumption-stage-port/error` | Family: `ConsumptionStageDisposition`, `ConsumptionStageRefusalDetail`, and thread-safe `ConsumptionStageError` returning unconsumed single-use decrypt inputs | `consumption-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-03 to EC-08, CR-07, XA-04, XA-06, XA-10 read-path consumption refusal fidelity |
| `consumption-stage-port/port` | Family: `dyn`-compatible `Send`-future `IConsumptionStagePort` enforcing per-attempt 2-of-3 quorum authorization, envelope unwrap, streaming decrypt, and `HARD`-tier zeroization | `consumption-stage-port/declaration`, `consumption-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10 dynamically dispatchable consumption stage port |
| `consumption-stage-port/acceptance` | Family: consumption-stage sidecar/quorum/tier-freshness and cipher-geometry acceptance function | `consumption-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, EC-01 to EC-08, CR-01, CR-04, CR-08, XA-06 pre-run and receipt consumption form check |
| `consumption-stage-port/call` | Family: single `consumption-stage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `consumption-stage-port/declaration`, `consumption-stage-port/error`, `consumption-stage-port/port`, `consumption-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10 sole read-path consumption entrypoint |
| `delivery-stage-port/declaration` | Family: `DeliveryStageIdentifier` (`name()`: `settlement_delivery`), mint (`CD-01`), resale/asset-scope grant (`CD-02`, `CD-05`, `CD-08`), archive `E_n` (`CD-04`), claim-lineage (`CD-06`), and `compensable`/`terminal`/`resumable` finality declarations (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CD-01 to CD-06, CD-08, LC-05, LC-11 declared write-path delivery forms |
| `delivery-stage-port/error` | Family: `DeliveryStageDisposition`, `DeliveryStageRefusalDetail`, and thread-safe `DeliveryStageError` returning unconsumed single-use credential/witness wrappers | `delivery-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CD-01 to CD-06, CD-08, XA-04 delivery refusal and single-use recovery fidelity |
| `delivery-stage-port/port` | Family: `dyn`-compatible `Send`-future `IDeliveryStagePort` authoring `issue` mint, `reissue` resale, asset-scope grant, archive `E_n` pickup, and claim-lineage deliveries | `delivery-stage-port/declaration`, `delivery-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CD-01 to CD-06, CD-08, LC-05, LC-11 dynamically dispatchable write-path delivery stage port |
| `delivery-stage-port/acceptance` | Family: delivery-stage `IdentityScope` (`CD-08` entitlement refusal), verifier-form, and finality ordering acceptance function | `delivery-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CD-01 to CD-06, CD-08, LC-11 pre-run and receipt delivery form check |
| `delivery-stage-port/call` | Family: single `delivery-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `delivery-stage-port/declaration`, `delivery-stage-port/error`, `delivery-stage-port/port`, `delivery-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CD-01 to CD-06, CD-08 sole write-path delivery stage entrypoint |
| `delivery-stage-port/reconcile` | Family: lapsed-lease delivery settlement reconciliation over `idempotency-store-port/call` and `IDeliveryStagePort` | `delivery-stage-port/declaration`, `delivery-stage-port/error`, `delivery-stage-port/port`, `delivery-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, CD-01 to CD-06 crash-safe delivery stage reconciliation |
| `identity-stage-port/declaration` | Family: `IdentityStageIdentifier` (`name()`: `account_lifecycle`), identity binding, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` pairing, device admission/revocation/purge forms, and finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01 to IW-07, EC-04, LC-13, X33 declared identity lifecycle forms |
| `identity-stage-port/error` | Family: `IdentityStageDisposition`, `IdentityStageRefusalDetail`, and thread-safe `IdentityStageError` returning unconsumed single-use identity/pairing inputs | `identity-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01 to IW-07, EC-04, XA-04, X33 identity stage failure dispositions |
| `identity-stage-port/port` | Family: `dyn`-compatible `Send`-future `IIdentityStagePort` executing account binding, `ML-DSA-87` commitment rotation, pairing coordination, device admission/revocation, and local purge | `identity-stage-port/declaration`, `identity-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01 to IW-07, EC-04, LC-13, X33 dynamically dispatchable identity stage port |
| `identity-stage-port/acceptance` | Family: identity-stage scheme, `ML-DSA-87` rotation guard (`X33`), device-role, and finality acceptance function | `identity-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-01 to IW-07, EC-04, LC-13, X33 pre-run and receipt identity-stage form check |
| `identity-stage-port/call` | Family: single `identity-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `identity-stage-port/declaration`, `identity-stage-port/error`, `identity-stage-port/port`, `identity-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | IW-01 to IW-07, EC-04, LC-13, X33 sole identity lifecycle stage entrypoint |
| `identity-stage-port/reconcile` | Family: lapsed-lease identity binding/rotation/revocation reconciliation over `idempotency-store-port/call` and `IIdentityStagePort` | `identity-stage-port/declaration`, `identity-stage-port/error`, `identity-stage-port/port`, `identity-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, IW-01 to IW-07, LC-13, X33 crash-safe identity stage reconciliation |
| `first-finder-stage-port/declaration` | Family: `FirstFinderStageIdentifier` (`name()`: `bootstrap`), foreground CAS + `FF-04` registry-assigned `deployment_id` + KEM/encrypt/escrow/seed/self-grant forms, and `compensable`/`terminal`/`resumable` finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01 to FF-09, CR-05 declared First Finder bootstrap forms |
| `first-finder-stage-port/error` | Family: `FirstFinderStageDisposition`, `FirstFinderStageRefusalDetail`, and thread-safe `FirstFinderStageError` returning unconsumed single-use issuance/key inputs | `first-finder-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01 to FF-09, CR-05, XA-04 First Finder refusal and single-use recovery fidelity |
| `first-finder-stage-port/port` | Family: `dyn`-compatible `Send`-future `IFirstFinderStagePort` running foreground CAS serve, state-locked `FF-04` `deployment_id` registration, `k_j`-zeroized encrypt, race-safe escrow, seeding, and self-grant | `first-finder-stage-port/declaration`, `first-finder-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01 to FF-09, CR-05 dynamically dispatchable First Finder stage port |
| `first-finder-stage-port/acceptance` | Family: first-finder-stage compatibility-suite, `FF-04` `deployment_id`, escrow, and finality acceptance function | `first-finder-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, FF-01 to FF-09, CR-05 pre-run and receipt First Finder form check |
| `first-finder-stage-port/call` | Family: single `first-finder-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `first-finder-stage-port/declaration`, `first-finder-stage-port/error`, `first-finder-stage-port/port`, `first-finder-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | FF-01 to FF-09, CR-05 sole First Finder bootstrap stage entrypoint |
| `first-finder-stage-port/reconcile` | Family: lapsed-lease First Finder bootstrap and escrow reconciliation over `idempotency-store-port/call` and `IFirstFinderStagePort` | `first-finder-stage-port/declaration`, `first-finder-stage-port/error`, `first-finder-stage-port/port`, `first-finder-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, FF-03 to FF-07 crash-safe First Finder stage reconciliation |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_tc["telemetry-capture (test-support)"]
        u_ids["idempotency-store-port"]
    end

    subgraph core_stage_ports["Consumption, Delivery, Identity & First-Finder Application Stage Ports (source-unit)"]
        direction TB
        cn_d["consumption-stage-port/declaration"] --> cn_e["consumption-stage-port/error"] --> cn_p["consumption-stage-port/port"] --> cn_c["consumption-stage-port/call"]
        cn_d --> cn_a["consumption-stage-port/acceptance"] --> cn_c

        dl_d["delivery-stage-port/declaration"] --> dl_e["delivery-stage-port/error"] --> dl_p["delivery-stage-port/port"] --> dl_c["delivery-stage-port/call"]
        dl_d --> dl_a["delivery-stage-port/acceptance"] --> dl_c
        dl_p --> dl_r["delivery-stage-port/reconcile"]
        dl_a --> dl_r

        is_d["identity-stage-port/declaration"] --> is_e["identity-stage-port/error"] --> is_p["identity-stage-port/port"] --> is_c["identity-stage-port/call"]
        is_d --> is_a["identity-stage-port/acceptance"] --> is_c
        is_p --> is_r["identity-stage-port/reconcile"]
        is_a --> is_r

        ff_d["first-finder-stage-port/declaration"] --> ff_e["first-finder-stage-port/error"] --> ff_p["first-finder-stage-port/port"] --> ff_c["first-finder-stage-port/call"]
        ff_d --> ff_a["first-finder-stage-port/acceptance"] --> ff_c
        ff_p --> ff_r["first-finder-stage-port/reconcile"]
        ff_a --> ff_r
    end

    u_bw --> core_stage_ports
    u_pp --> core_stage_ports
    u_tc -.->|test-support| core_stage_ports
    u_ids --> dl_r
    u_ids --> is_r
    u_ids --> ff_r

    subgraph downstream["Downstream Peer Consumers"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    core_stage_ports --> d_hcad
    core_stage_ports --> d_wf
    core_stage_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: consumption-and-delivery-stage-ports
- **Producers:** `consumption-stage-port/{declaration,error,port,acceptance,call}`, `delivery-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `identity-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `first-finder-stage-port/{declaration,error,port,acceptance,call,reconcile}`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: consumption-and-delivery-stage-ports](./host-custody-and-submission-adapters.md#import-consumption-and-delivery-stage-ports)
  - [workflows-and-composition.md — Import: consumption-and-delivery-stage-ports](./workflows-and-composition.md#import-consumption-and-delivery-stage-ports)
  - [shells-services-and-release.md — Import: consumption-and-delivery-stage-ports](./shells-services-and-release.md#import-consumption-and-delivery-stage-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`23` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `consumption-and-delivery-ports.md` (`consumption-stage-port`, `delivery-stage-port`) and `identity-and-first-finder-stage-ports.md` (`identity-stage-port`, `first-finder-stage-port`).

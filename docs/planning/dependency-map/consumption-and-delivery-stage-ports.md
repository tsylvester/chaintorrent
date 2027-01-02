# Dependency Subgroup: Consumption, Delivery, Identity & First-Finder Application Stage Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Four in-process **`L1-CT` (`torrent-core`)** application plan-stage family port packages — separated cohesive non-irreversible read-path `consumption-stage-port` (enforcing BEP-52 outer-free `p == 0` vs. inner-priced `p > 0` per-deployment `Entitlement` isolation over outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct`, zero `reconcile`, zero `port_substitute`) and write-path irreversible `delivery-stage-port`, `identity-stage-port`, and `first-finder-stage-port` (operating on neutral `u64` streaming Content Objects with `O(log N)` `CT-MERKLE-512-4K-V1` outboard sessions and `<= 1 MiB` verified slices / `<= 2 MiB` frames; each `+ reconcile` over `idempotency-store-port`, zero `port_substitute`) — mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers` in `chain-foundation`, evolved from `boundary-wrappers`)
- **Consumed by:** `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` + `ct-canonical-frame` + `ct-crypto-merkle` in `chain-foundation` & `L1-CT` 20-slot `BS33` `chaintorrent-products` in `torrent-core`, split from `protocol-products`)
- **Consumed by:** `consumption-stage-port`, `delivery-stage-port`, `identity-stage-port`, `first-finder-stage-port`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `delivery-stage-port/reconcile`, `identity-stage-port/reconcile`, `first-finder-stage-port/reconcile` (non-irreversible `consumption-stage-port` declares zero `reconcile`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `consumption-stage-port/declaration` | `L1-CT` Family (`torrent-core`): `ConsumptionStageIdentifier` (`read_path`), outside-in 20-slot `BS33` `DeploymentHashCardProduct` (`b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` to `L0` `HashCardProduct`; 24-slot `EvmAbiCodec` layout `Retired 2027-01-01`), BEP-52 outer-free (`p == 0`) vs. inner-priced (`p > 0`) per-deployment `Entitlement` isolation, `<= 1 MiB` verified-slice (`EC-01`, `EC-02`), `AttemptContext`, 2-of-3 quorum & `HARD` zeroization forms (zero `reconcile`, zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-01 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06@v3, XA-10@v3 declared read-path consumption & BEP-52 `p == 0`/`p > 0` isolation forms |
| `consumption-stage-port/error` | `L1-CT` Family (`torrent-core`): `ConsumptionStageDisposition`, `ConsumptionStageRefusalDetail` (including BEP-52 `p == 0` preview `Entitlement` reuse refusal on `p > 0` `PricedPayload` deployments), and thread-safe `ConsumptionStageError` returning unconsumed single-use decrypt inputs | `consumption-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-03 to EC-08, CR-07, XA-04, XA-06@v3, XA-10@v3 read-path consumption refusal fidelity |
| `consumption-stage-port/port` | `L1-CT` Family (`torrent-core`): `dyn`-compatible `Send`-future `IConsumptionStagePort` enforcing per-attempt 2-of-3 quorum authorization, BEP-52 `p == 0` vs. `p > 0` per-deployment `Entitlement` isolation, envelope unwrap, `<= 1 MiB` `O(log N)` streaming decrypt, and `HARD`-tier zeroization | `consumption-stage-port/declaration`, `consumption-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06@v3, XA-10@v3 dynamically dispatchable consumption stage port |
| `consumption-stage-port/acceptance` | `L1-CT` Family (`torrent-core`): consumption-stage `(card_id_64B, target_member_index)` slot coherence, BEP-52 `p == 0`/`p > 0` `Entitlement` isolation, sidecar/quorum/tier-freshness, and cipher-geometry acceptance function | `consumption-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, EC-01 to EC-08, CR-01, CR-04, CR-08, XA-06@v3 pre-run and receipt consumption form check |
| `consumption-stage-port/call` | `L1-CT` Family (`torrent-core`): single `consumption-stage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `consumption-stage-port/declaration`, `consumption-stage-port/error`, `consumption-stage-port/port`, `consumption-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06@v3, XA-10@v3 sole read-path consumption entrypoint |
| `delivery-stage-port/declaration` | `L1-CT` Family (`torrent-core`): `DeliveryStageIdentifier` (`settlement_delivery`), mint (`CD-01`), resale/asset-scope grant (`CD-02`, `CD-05`, `CD-08`), archive `E_n` (`CD-04`), object-hash-bound 11-slot `L0` `ClaimVoucherProduct` (`claimant_key_commitment_64B`) claim-lineage (`CD-06`), 20-slot `BS33` `DeploymentHashCardProduct` BEP-52 `p == 0`/`p > 0` isolation, and `compensable`/`terminal`/`resumable` finality declarations (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CD-01 to CD-06, CD-08, LC-05, LC-11 declared write-path delivery forms |
| `delivery-stage-port/error` | `L1-CT` Family (`torrent-core`): `DeliveryStageDisposition`, `DeliveryStageRefusalDetail`, and thread-safe `DeliveryStageError` returning unconsumed single-use credential/witness wrappers | `delivery-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CD-01 to CD-06, CD-08, XA-04 delivery refusal and single-use recovery fidelity |
| `delivery-stage-port/port` | `L1-CT` Family (`torrent-core`): `dyn`-compatible `Send`-future `IDeliveryStagePort` authoring `issue` mint, `reissue` resale, asset-scope grant, archive `E_n` pickup, and claim-lineage deliveries | `delivery-stage-port/declaration`, `delivery-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CD-01 to CD-06, CD-08, LC-05, LC-11 dynamically dispatchable write-path delivery stage port |
| `delivery-stage-port/acceptance` | `L1-CT` Family (`torrent-core`): delivery-stage `IdentityScope` (`CD-08` entitlement refusal), BEP-52 `p == 0`/`p > 0` deployment binding, verifier-form, and finality ordering acceptance function | `delivery-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CD-01 to CD-06, CD-08, LC-11 pre-run and receipt delivery form check |
| `delivery-stage-port/call` | `L1-CT` Family (`torrent-core`): single `delivery-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `delivery-stage-port/declaration`, `delivery-stage-port/error`, `delivery-stage-port/port`, `delivery-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CD-01 to CD-06, CD-08 sole write-path delivery stage entrypoint |
| `delivery-stage-port/reconcile` | `L1-CT` Family (`torrent-core`): lapsed-lease delivery settlement reconciliation over `idempotency-store-port/call` and `IDeliveryStagePort` | `delivery-stage-port/declaration`, `delivery-stage-port/error`, `delivery-stage-port/port`, `delivery-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, CD-01 to CD-06 crash-safe delivery stage reconciliation |
| `identity-stage-port/declaration` | `L1-CT` Family (`torrent-core`): `IdentityStageIdentifier` (`account_lifecycle`), identity binding, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` pairing, device admission/revocation/purge, `IW-05` `.ctrecovery.json` `v1` backup/restore/round-trip conformance forms (`R-PORT-COMPAT`), and finality declaration (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01 to IW-07, EC-04, LC-13@v2, X33 declared identity lifecycle forms |
| `identity-stage-port/error` | `L1-CT` Family (`torrent-core`): `IdentityStageDisposition`, `IdentityStageRefusalDetail`, and thread-safe `IdentityStageError` returning unconsumed single-use identity/pairing inputs | `identity-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01 to IW-07, EC-04, XA-04, X33 identity stage failure dispositions |
| `identity-stage-port/port` | `L1-CT` Family (`torrent-core`): `dyn`-compatible `Send`-future `IIdentityStagePort` executing account binding, `ML-DSA-87` commitment rotation, pairing coordination, device admission/revocation, local purge, and `IW-05` recovery above committed `ICustodyPort` | `identity-stage-port/declaration`, `identity-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01 to IW-07, EC-04, LC-13@v2, X33 dynamically dispatchable identity stage port |
| `identity-stage-port/acceptance` | `L1-CT` Family (`torrent-core`): identity-stage scheme, `ML-DSA-87` rotation guard (`X33`), device-role, and finality acceptance function | `identity-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, IW-01 to IW-07, EC-04, LC-13@v2, X33 pre-run and receipt identity-stage form check |
| `identity-stage-port/call` | `L1-CT` Family (`torrent-core`): single `identity-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `identity-stage-port/declaration`, `identity-stage-port/error`, `identity-stage-port/port`, `identity-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IW-01 to IW-07, EC-04, LC-13@v2, X33 sole identity lifecycle stage entrypoint |
| `identity-stage-port/reconcile` | `L1-CT` Family (`torrent-core`): lapsed-lease identity binding/rotation/revocation reconciliation over `idempotency-store-port/call` and `IIdentityStagePort` | `identity-stage-port/declaration`, `identity-stage-port/error`, `identity-stage-port/port`, `identity-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, IW-01 to IW-07, LC-13@v2, X33 crash-safe identity stage reconciliation |
| `first-finder-stage-port/declaration` | `L1-CT` Family (`torrent-core`): `FirstFinderStageIdentifier` (`bootstrap`), neutral `u64` streaming Content Object (`0`-byte valid, `<= 1 MiB` slice / `<= 2 MiB` frame, `O(log N)` streaming `CT-MERKLE-512-4K-V1` outboard sessions, fail-closed missing-`Content-Length` byte counting, adapter `ContentByteLimitPolicy`, zero logical-object cap beyond `u64` Merkle framing; monolithic caps `Retired 2027-01-01`), foreground CAS + `FF-04` `deployment_id` + outside-in 20-slot `BS33` `DeploymentHashCardProduct` (`(card_id_64B, target_member_index)`) + KEM/encrypt/`p == 0` escrow/seed/self-grant forms, and `compensable`/`terminal`/`resumable` finality (zero `port_substitute`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01 to FF-09, CR-05 declared neutral `u64` streaming First Finder bootstrap forms |
| `first-finder-stage-port/error` | `L1-CT` Family (`torrent-core`): `FirstFinderStageDisposition`, `FirstFinderStageRefusalDetail` (including streaming slice/outboard, missing-`Content-Length`, and `ContentByteLimitPolicy` refusals), and thread-safe `FirstFinderStageError` returning unconsumed single-use issuance/key inputs | `first-finder-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01 to FF-09, CR-05, XA-04 First Finder refusal and single-use recovery fidelity |
| `first-finder-stage-port/port` | `L1-CT` Family (`torrent-core`): `dyn`-compatible `Send`-future `IFirstFinderStagePort` running foreground streaming `u64` Content Object CAS serve, state-locked `FF-04` `deployment_id` registration, `k_j`-zeroized streaming `AES-256-CTR` encrypt, race-safe `p == 0` escrow, seeding, and self-grant | `first-finder-stage-port/declaration`, `first-finder-stage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01 to FF-09, CR-05 dynamically dispatchable streaming First Finder stage port |
| `first-finder-stage-port/acceptance` | `L1-CT` Family (`torrent-core`): first-finder-stage compatibility-suite, neutral `u64` Content Object / `ContentByteLimitPolicy`, 20-slot `BS33` `DeploymentHashCardProduct` `(card_id_64B, target_member_index)`, `FF-04` `deployment_id`, `p == 0` escrow, and finality acceptance function | `first-finder-stage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, FF-01 to FF-09, CR-05 pre-run and receipt First Finder form check |
| `first-finder-stage-port/call` | `L1-CT` Family (`torrent-core`): single `first-finder-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `first-finder-stage-port/declaration`, `first-finder-stage-port/error`, `first-finder-stage-port/port`, `first-finder-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01 to FF-09, CR-05 sole First Finder bootstrap stage entrypoint |
| `first-finder-stage-port/reconcile` | `L1-CT` Family (`torrent-core`): lapsed-lease First Finder streaming bootstrap and escrow reconciliation over `idempotency-store-port/call` and `IFirstFinderStagePort` | `first-finder-stage-port/declaration`, `first-finder-stage-port/error`, `first-finder-stage-port/port`, `first-finder-stage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, FF-03 to FF-07 crash-safe First Finder stage reconciliation |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers (L0 ct-boundary-wrappers)"]
        u_pp["protocol-products (L0 ct-core-types/ct-crypto-merkle & L1-CT 20-slot BS33 chaintorrent-products)"]
        u_ids["idempotency-store-port (L1-CT)"]
    end

    subgraph core_stage_ports["L1-CT Consumption, Delivery, Identity & First-Finder Application Stage Ports (source-unit)"]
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
    u_ids --> dl_r
    u_ids --> is_r
    u_ids --> ff_r

    subgraph downstream["Downstream Peer Consumers"]
        d_oirsc["onboarding-identity-and-resolution-stage-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    core_stage_ports --> d_oirsc
    core_stage_ports --> d_hcad
    core_stage_ports --> d_wf
    core_stage_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: consumption-and-delivery-stage-ports
- **Producers (`L1-CT` `torrent-core`):** `consumption-stage-port/{declaration,error,port,acceptance,call}`, `delivery-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `identity-stage-port/{declaration,error,port,acceptance,call,reconcile}`, `first-finder-stage-port/{declaration,error,port,acceptance,call,reconcile}`
- **Downstream consumers:**
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: consumption-and-delivery-stage-ports](./onboarding-identity-and-resolution-stage-concretes.md#import-consumption-and-delivery-stage-ports)
  - [host-custody-and-submission-adapters.md — Import: consumption-and-delivery-stage-ports](./host-custody-and-submission-adapters.md#import-consumption-and-delivery-stage-ports)
  - [workflows-and-composition.md — Import: consumption-and-delivery-stage-ports](./workflows-and-composition.md#import-consumption-and-delivery-stage-ports)
  - [shells-services-and-release.md — Import: consumption-and-delivery-stage-ports](./shells-services-and-release.md#import-consumption-and-delivery-stage-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`23` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `consumption-and-delivery-ports.md` (`consumption-stage-port`, `delivery-stage-port`) and `identity-and-first-finder-stage-ports.md` (`identity-stage-port`, `first-finder-stage-port`).

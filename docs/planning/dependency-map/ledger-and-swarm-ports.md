# Dependency Subgroup: Ledger State, Embedded Storage & Swarm Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Family port packages for ledger state and archive reads (`chain-port` across Stage-1 `Base` and Stage-2 `Chain_PQ`, including 2-of-3 quorum view aggregation), local embedded transactional storage (`storage-port`, one of the thirteen injected OS/process-boundary port families), swarm object transport (`transport-port`), peer discovery (`discovery-port`), and ciphertext seed hosting (`seed-host-port`).
All five packages export holder-scoped least-authority settings ([least-authority.md](../../agents/standards/code/dependency-injection/least-authority.md)), `test-support` stateful `port_substitute` implementations, and reusable port-contract test runners, with zero concrete or adapter packages, zero lock guards across `await`, and zero cross-family engine capability sharing (`transport-port` and `discovery-port` exchange only locator and verified-piece data products); mapped at flat `<package>/<folder>` **source-unit** resolution.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `chain-port`, `storage-port`, `transport-port`, `discovery-port`, `seed-host-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `chain-port`, `storage-port`, `transport-port`, `discovery-port`, `seed-host-port`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `chain-port/quorum_view` (`τ_soft` freshness direct time read; separate retry-wait future with deadline)

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `seed-host-port/reconcile`, `seed-host-port/port_substitute`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `chain-port/ledger_views`, `chain-port/declaration`, `chain-port/acceptance`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `chain-port/ledger_views`, `chain-port/declaration`, `chain-port/acceptance` (recovered calldata/event envelope product forms)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `chain-port/ledger_views` | See [chain-port/ledger_views ownership](#chain-portledger_views-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port) | LC-01 to LC-13, FF-04, LI-01, R10, R11, R13, LC04, LC09, BS20, BS29, BS36, BX09, BX12, S23, S43, X33 post-admission ledger, settlement-reference, authorization, locator, proof-packet, archive, and estimation views |
| `chain-port/declaration` | See [chain-port/declaration ownership](#chain-portdeclaration-ownership) below | `chain-port/ledger_views`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port) | LC-01, LC-03 to LC-08, LC-10, LC-11, FF-04, LI-01, R10, R11, R13, LC04, LC09, BS29, S23, S43, X33 least-authority scope, pre-fold service-capability declarations, stage plan parameters, and slot forms |
| `chain-port/error` | Family: `ChainDisposition`, `ChainRefusalDetail`, `ServiceDeclarationRefusal`, and `ChainError` carrying opaque member source | `chain-port/ledger_views`, `chain-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, XA-04, XA-06 distinct pre-fold service-declaration vs post-admission chain failure and quorum refusal fidelity |
| `chain-port/port` | Family: `dyn`-compatible `IChainPort` (zero-gas paginated `evaluate_authorization_batch` views `BS36`, `FF-04` registry-assigned `deployment_id`, `R10` dynamic unbounded supply, `LI-01` `ContentTermsProduct` & `BS20` `Deployment.locators` reads, `< 4 KiB` `CT-JMT-512` `ct_getProof`/`receipts_root_64B` state/event checks, archive `E_n` recovery `CD-04`, fee/3D-vector estimation) returning heap-allocated `Send` future | `chain-port/ledger_views`, `chain-port/declaration`, `chain-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-01 to LC-13, FF-04, CD-04, LI-01, R10, BS20, BS36 dynamically dispatchable chain state port |
| `chain-port/acceptance` | Family: chain slot form acceptance checking `chain-forms` (`evm` vs `pq`) alignment and service-read chain capabilities | `chain-port/ledger_views`, `chain-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port) | IC-05 fold and receipt chain form check |
| `chain-port/call` | Family: single `chain-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `chain-port/ledger_views`, `chain-port/declaration`, `chain-port/error`, `chain-port/port`, `chain-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | LC-01 to LC-13, FF-04, CD-04, LI-01, XA-06, R10, BS20, BS36 sole chain state and archive read entrypoint |
| `chain-port/quorum_view` | Family: lock-free-across-`await` 2-of-3 quorum view aggregation across configured `Base` or `Chain_PQ` RPC endpoints at a common settlement reference within `τ_soft` via `clock-port/call` direct time reads | `chain-port/ledger_views`, `chain-port/declaration`, `chain-port/error`, `chain-port/port`, `chain-port/acceptance`, `chain-port/call`, `chain-port/port_substitute`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port) | XA-06@v3, BS36 quorum authorization and event view failing closed on divergence or staleness |
| `chain-port/port_substitute` | Family (`test-support`): stateful in-memory `IChainPort` substitute simulating settlement tiers (`INCLUDED`, `SOFT`, `HARD`, `SETTLED`), reorgs, and stale/divergent nodes plus port-contract runner | `chain-port/ledger_views`, `chain-port/declaration`, `chain-port/error`, `chain-port/port`, `chain-port/acceptance`, `chain-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-06, EC-08 deterministic tier, reorg, and quorum-refusal verification |
| `storage-port/declaration` | Family: `StorageIdentifier` (`name()`), table/transaction/checkpoint form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03, SW-05 declared transactional storage forms |
| `storage-port/error` | Family: `StorageDisposition`, `StorageRefusalDetail`, and `StorageError` | `storage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 storage failure dispositions |
| `storage-port/port` | Family: `dyn`-compatible `IStoragePort` for crash-consistent tables, transactions, and checkpoints with zero vendor leakage | `storage-port/declaration`, `storage-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03, SW-05 dynamically dispatchable embedded storage port |
| `storage-port/acceptance` | Family: storage table-schema and transaction form acceptance function | `storage-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, XA-03, SW-05 pre-run and receipt storage form check |
| `storage-port/call` | Family: single `storage-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `storage-port/declaration`, `storage-port/error`, `storage-port/port`, `storage-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 sole embedded storage entrypoint |
| `storage-port/port_substitute` | Family (`test-support`): stateful transactional in-memory `IStoragePort` substitute simulating crash rollback and conflict refusals plus port-contract runner | `storage-port/declaration`, `storage-port/error`, `storage-port/port`, `storage-port/acceptance`, `storage-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03 deterministic transaction and rollback verification |
| `transport-port/declaration` | See [transport-port/declaration ownership](#transport-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-01, SW-06, EC-02 locator and verified-piece product forms (zero engine handle leaked) |
| `transport-port/error` | Family: `TransportDisposition`, `TransportRefusalDetail`, and `TransportError` | `transport-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-01, SW-06 transport and piece-verification failure dispositions |
| `transport-port/port` | Family: `dyn`-compatible `ITransportPort` exchanging `protocol-products/swarm_locators` locator products, peer-address products, and streaming-Merkle-verified piece payloads | `transport-port/declaration`, `transport-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-01, SW-06 dynamically dispatchable swarm transport port |
| `transport-port/acceptance` | Family: transport locator-form and commitment-scheme acceptance function | `transport-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SW-01 pre-run and receipt transport form check |
| `transport-port/call` | Family: single `transport-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `transport-port/declaration`, `transport-port/error`, `transport-port/port`, `transport-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-01 sole swarm object transport entrypoint |
| `transport-port/port_substitute` | Family (`test-support`): stateful in-memory swarm `ITransportPort` substitute simulating peer transfers, corrupted pieces, and disconnects plus port-contract runner | `transport-port/declaration`, `transport-port/error`, `transport-port/port`, `transport-port/acceptance`, `transport-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-01, EC-02 deterministic piece-corruption refusal verification |
| `discovery-port/declaration` | Family: `DiscoveryIdentifier` (`name()`: `local`, `dht`, `pex`, `tracker`, `seeder_map`), Layer-2 `seeder_map` (`BS16`) and `protocol-products/swarm_locators` (`BS20`) locator-query and candidate-peer form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-02, BS16, BS20 declared peer-discovery locator and peer-address product forms |
| `discovery-port/error` | Family: `DiscoveryDisposition`, `DiscoveryRefusalDetail`, and `DiscoveryError` | `discovery-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-02 non-authoritative discovery failure dispositions |
| `discovery-port/port` | Family: `dyn`-compatible `IDiscoveryPort` consuming locator data products and returning source-tagged candidate peer products | `discovery-port/declaration`, `discovery-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-02 dynamically dispatchable peer-discovery port |
| `discovery-port/acceptance` | Family: discovery locator-form acceptance function | `discovery-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SW-02, BS16, BS20 pre-run and receipt discovery form check |
| `discovery-port/admit_peers` | Family: peer-address validation and first-arrival deduplication helper refusing malformed or bogon endpoints | `discovery-port/declaration`, `discovery-port/error`, [protocol-products](#import-protocol-products) | SW-02@v3 malicious and malformed peer-address filtering |
| `discovery-port/aggregate` | Family: lock-free-across-`await` concurrent union across configured discovery identifiers where no single source is authoritative | `discovery-port/declaration`, `discovery-port/error`, `discovery-port/port`, `discovery-port/admit_peers`, `discovery-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-02@v3 resilient lock-free multi-source peer aggregation |
| `discovery-port/call` | Family: single `discovery-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `discovery-port/declaration`, `discovery-port/error`, `discovery-port/port`, `discovery-port/aggregate`, `discovery-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-02@v2 sole peer-discovery entrypoint |
| `discovery-port/port_substitute` | Family (`test-support`): stateful in-memory `IDiscoveryPort` substitute injecting overlapping, unavailable, and malicious peer sets plus port-contract runner | `discovery-port/declaration`, `discovery-port/error`, `discovery-port/port`, `discovery-port/acceptance`, `discovery-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-02@v2 deterministic discovery resilience verification |
| `seed-host-port/declaration` | Family: `SeedHostIdentifier` (`name()`: `owned`, `rqbit`), `bytes64`-keyed ciphertext custody/holding-reason (`obligated`, `voluntary`) & Option C1 random streaming Merkle challenge (`SW-04`) forms, and `compensable`/`resumable` finality declarations | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-03, SW-04, SW-05, SW-07, PR-05 declared ciphertext seed-host forms and finality |
| `seed-host-port/error` | Family: `SeedHostDisposition`, `SeedHostRefusalDetail`, and `SeedHostError` with single-use input recovery | `seed-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-03, SW-04 seed-host failure and custody-challenge refusal dispositions |
| `seed-host-port/port` | Family: `dyn`-compatible `ISeedHostPort` for ciphertext pin/evict/seed lifecycle and Option C1 verified-streaming Merkle custody challenges (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`) | `seed-host-port/declaration`, `seed-host-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-03, SW-04, SW-07 dynamically dispatchable seed-host port |
| `seed-host-port/acceptance` | Family: seed-host commitment-scheme, quota, and finality acceptance function | `seed-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, SW-03, SW-04, SW-05, SW-07, PR-05 pre-run and receipt seed-host form check |
| `seed-host-port/call` | Family: single `seed-host-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-03 sole ciphertext seed-host entrypoint |
| `seed-host-port/reconcile` | Family: lapsed-lease seed-host custody reconciliation entrypoint over `idempotency-store-port/call` and `ISeedHostPort` | `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, SW-03 crash-safe seeding custody reconciliation |
| `seed-host-port/port_substitute` | Family (`test-support`): stateful in-memory `ISeedHostPort` substitute simulating quota eviction and failed custody challenges plus port-contract runner | `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, `seed-host-port/call`, `seed-host-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | SW-04, SW-05 deterministic custody-challenge and quota verification |

#### chain-port/ledger_views ownership

- Owns `ChainIdentifier` (`name()`: `base`, `chain_pq`; `20`/`32` B `Base` vs `64` B `Chain_PQ` widths `LC04`, `$0.00` public-plaintext + public dogfood `Base` policy `LC-03`/`S23`, standalone classical capability refusal on `Chain_PQ` `BS29`) and the domain-closed ledger/view policy identifiers (`BaseCatalogPricingPolicy`, `PqPairingPrecompileMode`, `PqUtilityPrecompilePosture`, `PqStarkVerifierPosture`, `BFreezeContinuityPosture` `LC09`/`S43`/`R11`/`R13`, `AuthorizationDecision` & `AuthorizationDenialReason` `BS36`, `ParameterSetLifecycleState`, `EntitlementTransitionKind` `LC-11`, `PaymentLockStatus` `LC-10`, `GrantRequestStatus` `LC-12`, `SponsorshipQuotaStatus` `LC-07`, `ArchiveEnvelopeSourceKind`).
- Owns monotonic settlement-tier and header-root references (`SettlementReference`, `ReferenceTierInspectionView` `LC-04`), per-attempt context and zero-gas zero-session-lock paginated three-state `BS36` authorization views (`AttemptContext`, `AuthorizationEvaluationBatchRequest`, `AuthorizationItemEvaluation`, `AuthorizationBatchPageView` `LC-02`, `LC-06`, `LC-11`–`LC-13`, `X33`), and registry state-locked deployment and read-only magnet-sufficient `Deployment.locators` views (`DeploymentSidecarLocatorEntry`, `DeploymentLocatorsView`, `DeploymentLedgerRecordView` `FF-04`, `LI-01`, `LC-09`, `R11`, `BS20`, with zero on-chain raw Layer-1 `ip:port` or static seeder snapshots `BX09`, `BX12`).
- Owns asset, append-only alias, parameter-set lifecycle, escrow/claim, and dynamic post-registration unbounded supply views (`AliasBindingRecordView`, `AssetParameterSetRecordView`, `EscrowAndClaimStateView`, `EntitlementSupplyStateView`, `AssetLedgerStateView` `LC-01`, `LC-03`, `LC-07`–`LC-09`, `R10`, `X33`) plus single-asset entitlement intervals, bound payment locks, delivery-only reentrancy-guarded transitions, durable zero-authority grant-request pages, and `ML-DSA-87`-anchored device/envelope-key account views (`EntitlementIntervalStateView`, `PaymentLockStateView`, `EntitlementTransitionRecordView`, `GrantRequestRecordView`, `GrantRequestBatchPageView`, `AccountDeviceSignerEntry`, `RegisteredEnvelopeKeyRecordView`, `ChainAccountStateView` `LC-01`, `LC-02`, `LC-05`, `LC-08`, `LC-10`–`LC-13`, `X33`).
- Owns `< 4 KiB` `CT-JMT-512` `ct_getProof` state and `receipts_root_64B` event-log proof packets (`CtJmtStateProofPacket`, `ChainReceiptEventProofPacket`, `VerifiedChainProofBundle` `LC-06`), recipient-delivery archive `E_n` recovery views (`ArchiveEnvelopeLookupKey`, `RecoveredArchiveEnvelope` `LC-05`, `LC-06`), fee, 3D-vector `[exec_gas, transient_witness_bytes, archive_bytes]`, sponsorship-cap, and keyed-digest observation views (`BaseFeeEstimate`, `ChainPqVectorResourceEstimate`, `SponsorshipAllowanceEvaluation`, `ChainResourceEstimate`, `ChainReadObservationContext` `LC-07`, `LC-10`, `R13`), and `ChainLedgerViewError`, together with infallible constructors, `test-support` `Option`-override builders, and multi-sample seeded `proptest` strategies.
- Deferred additive seam `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` ([../../research/root-custody-recovery-ux-deferred-requirements.md](../../research/root-custody-recovery-ux-deferred-requirements.md), outside `custody-port` and Milestone `#16a`): until `chain-port` + `adapter-chain-base` implement `AccountBindingLookupOutcome::{Bound(Box<ChainAccountStateView>), Unbound { account_principal: PrincipalId }}` on `ReadAccountAndEnvelopeKeysOutput`, Stage-1 `Base` pre-binding `S4B` fresh-profile `Root` restore stays fail-closed rather than guessing on `InsufficientReachableAgreement` (`Chain_PQ` proves non-existence natively via `CtJmtStateProofPacket { is_inclusion: false }`).

#### chain-port/declaration ownership

- Depends acyclically on `chain-port/ledger_views` and declares operation, input/output-slot (`consumes_single_use_input == false`, borrowed single-use inspection solely on `ResourceEstimationTarget`), cross-slot-relation, and read-only effect/finality/crash-repetition identifiers (`ChainOperation` across all 13 cohesive `IChainPort` operations, `ChainInputSlot`, `ChainOutputSlot`, `ChainCrossSlotRelation`, `ChainEffectPosture`, `ChainFinalityMode`, `ChainCrashRepetitionPolicy`) plus holder-scoped least-authority `ChainAccessScope` (`ChainContractTargetScope`, `ChainNamespaceTargetScope` `LC-01`, `LC04`).
- Declares pre-fold service-read capability descriptors across Stage-1 `base` (`BaseServiceCapabilities`: `$0.00` public-plaintext + public dogfood policy `LC-03`/`S23`, mandatory `LI-01` `ContentTermsProduct` forms, mandatory Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation self-signature guard `LC-01`/`X33`, `RIP-7212` `P-256` `LC-08`, `LC-11` delivery-only/reentrancy guards, `R10` dynamic unbounded supply, `FF-04` state-locked `deployment_id`, `>= 3` quorum `LC-06`/`R13`) and Stage-2 `chain_pq` (`ChainPqBFreezeContinuitySummary` & `ChainPqServiceCapabilities`: `64 B` `bytes64` native accounts `LC04`, `0x01`/`0x07` disabled from genesis & conjunctive-only `0x10`–`0x19` `BS29`, `< 4 KiB` `CT-JMT-512` `ct_getProof` & `receipts_root_64B` proof transport `LC-06`, native sponsorship & 3D vector metering `LC-07`/`LC-10`, `HARD` `B_freeze` snapshot continuity `LC09`/`S43`/`R11`/`R13`).
- Declares `ChainServiceCapabilities`, `ChainDeclaredEffect` (`ReadOnlyExternalView`), `ChainMemberDeclaration` (`FF-04` single-use `DeploymentIdFormDescriptor` projection and recipient-only `admitted_archive_envelope_forms` `LC-05`), `ResourceEstimationInputForm`, `ChainStagePlanParams` (`LC-04`), the 13-operation `*InputForms` / `*OutputForms` / `ChainInputForms` / `ChainOutputForms`, `ChainOutputSlotInheritance`, `ChainOperationSlotDeclaration` / `CHAIN_OPERATION_DECLARATIONS`, `ChainDeclarationError` wrapping `ChainLedgerViewError`, and `test-support` `Option`-override builders and `proptest` form strategies.

#### transport-port/declaration ownership

- Declares `TransportIdentifier` (`name()`: `rqbit`), `bytes64`-root-to-`protocol-products/swarm_locators` translation products, per-object swarm transfer envelopes (ciphertext and each live parameter set's header sidecar transferred as independent swarm objects), and verified-piece output products — passing strictly typed data objects across family boundaries with zero engine handle shared with `discovery-port` ([composition.md](../../agents/standards/code/composition.md), [families.md](../../agents/standards/families.md)).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_clk["clock-port"]
        u_ids["idempotency-store-port"]
        u_cf["chain-forms-port"]
        u_env["envelope-port"]
    end

    subgraph chain_storage["chain-port & storage-port"]
        direction TB
        ch_lv["chain-port/ledger_views"] --> ch_d["chain-port/declaration"] --> ch_e["chain-port/error"] --> ch_p["chain-port/port"] --> ch_c["chain-port/call"] --> ch_q["chain-port/quorum_view"]
        ch_d --> ch_a["chain-port/acceptance"] --> ch_c
        ch_c --> ch_s["chain-port/port_substitute"] --> ch_q
        ch_p --> ch_q
        ch_a --> ch_q

        st_d["storage-port/declaration"] --> st_e["storage-port/error"] --> st_p["storage-port/port"] --> st_c["storage-port/call"] --> st_s["storage-port/port_substitute"]
        st_d --> st_a["storage-port/acceptance"] --> st_c
    end

    subgraph swarm_ports["transport-port, discovery-port & seed-host-port"]
        direction TB
        tr_d["transport-port/declaration"] --> tr_e["transport-port/error"] --> tr_p["transport-port/port"] --> tr_c["transport-port/call"] --> tr_s["transport-port/port_substitute"]
        tr_d --> tr_a["transport-port/acceptance"] --> tr_c

        di_d["discovery-port/declaration"] --> di_e["discovery-port/error"] --> di_p["discovery-port/port"] --> di_g["discovery-port/aggregate"] --> di_c["discovery-port/call"] --> di_s["discovery-port/port_substitute"]
        di_d --> di_a["discovery-port/acceptance"] --> di_g
        di_e --> di_adm["discovery-port/admit_peers"] --> di_g

        sh_d["seed-host-port/declaration"] --> sh_e["seed-host-port/error"] --> sh_p["seed-host-port/port"] --> sh_c["seed-host-port/call"] --> sh_s["seed-host-port/port_substitute"]
        sh_d --> sh_a["seed-host-port/acceptance"] --> sh_c
        sh_p --> sh_r["seed-host-port/reconcile"] --> sh_s
        sh_a --> sh_r
    end

    u_bw --> ch_lv
    u_pp --> ch_lv
    u_cf --> ch_lv
    u_env --> ch_lv
    u_clk --> ch_q
    u_bw --> st_d
    u_pp --> st_d
    u_bw --> swarm_ports
    u_pp --> swarm_ports
    u_ids --> sh_r

    subgraph downstream["Downstream Peer Consumers"]
        d_swad["swarm-and-storage-adapters.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    ch_c --> d_swad
    st_c --> d_swad
    tr_c --> d_swad
    di_c --> d_swad
    sh_c --> d_swad
    ch_q --> d_hcad
    st_c --> d_hcad
    tr_c --> d_hcad
    di_c --> d_hcad
    sh_c --> d_hcad
    ch_q --> d_wf
    st_c --> d_wf
    tr_c --> d_wf
    di_c --> d_wf
    sh_c --> d_wf
    ch_c --> d_shells
    st_c --> d_shells
    tr_c --> d_shells
    di_c --> d_shells
    sh_c --> d_shells
```

---

## Outbound Peer Connections

### Export: chain-port
- **Producers:** `chain-port/ledger_views`, `chain-port/declaration`, `chain-port/error`, `chain-port/port`, `chain-port/acceptance`, `chain-port/call`, `chain-port/quorum_view`, `chain-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: chain-port](./swarm-and-storage-adapters.md#import-chain-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: chain-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-chain-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: chain-port](./onboarding-identity-and-resolution-stage-concretes.md#import-chain-port)
  - [host-custody-and-submission-adapters.md — Import: chain-port](./host-custody-and-submission-adapters.md#import-chain-port)
  - [workflows-and-composition.md — Import: chain-port](./workflows-and-composition.md#import-chain-port)
  - [shells-services-and-release.md — Import: chain-port](./shells-services-and-release.md#import-chain-port)

### Export: storage-port
- **Producers:** `storage-port/declaration`, `storage-port/error`, `storage-port/port`, `storage-port/acceptance`, `storage-port/call`, `storage-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: storage-port](./swarm-and-storage-adapters.md#import-storage-port)
  - [cas-package-ingest-and-redirect-adapters.md — Import: storage-port](./cas-package-ingest-and-redirect-adapters.md#import-storage-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: storage-port](./onboarding-identity-and-resolution-stage-concretes.md#import-storage-port)
  - [workflows-and-composition.md — Import: storage-port](./workflows-and-composition.md#import-storage-port)
  - [shells-services-and-release.md — Import: storage-port](./shells-services-and-release.md#import-storage-port)

### Export: transport-port
- **Producers:** `transport-port/declaration`, `transport-port/error`, `transport-port/port`, `transport-port/acceptance`, `transport-port/call`, `transport-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: transport-port](./swarm-and-storage-adapters.md#import-transport-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: transport-port](./onboarding-identity-and-resolution-stage-concretes.md#import-transport-port)
  - [host-custody-and-submission-adapters.md — Import: transport-port](./host-custody-and-submission-adapters.md#import-transport-port)
  - [workflows-and-composition.md — Import: transport-port](./workflows-and-composition.md#import-transport-port)
  - [shells-services-and-release.md — Import: transport-port](./shells-services-and-release.md#import-transport-port)

### Export: discovery-port
- **Producers:** `discovery-port/declaration`, `discovery-port/error`, `discovery-port/port`, `discovery-port/acceptance`, `discovery-port/admit_peers`, `discovery-port/aggregate`, `discovery-port/call`, `discovery-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: discovery-port](./swarm-and-storage-adapters.md#import-discovery-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: discovery-port](./onboarding-identity-and-resolution-stage-concretes.md#import-discovery-port)
  - [host-custody-and-submission-adapters.md — Import: discovery-port](./host-custody-and-submission-adapters.md#import-discovery-port)
  - [workflows-and-composition.md — Import: discovery-port](./workflows-and-composition.md#import-discovery-port)
  - [shells-services-and-release.md — Import: discovery-port](./shells-services-and-release.md#import-discovery-port)

### Export: seed-host-port
- **Producers:** `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, `seed-host-port/call`, `seed-host-port/reconcile`, `seed-host-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: seed-host-port](./swarm-and-storage-adapters.md#import-seed-host-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: seed-host-port](./onboarding-identity-and-resolution-stage-concretes.md#import-seed-host-port)
  - [host-custody-and-submission-adapters.md — Import: seed-host-port](./host-custody-and-submission-adapters.md#import-seed-host-port)
  - [workflows-and-composition.md — Import: seed-host-port](./workflows-and-composition.md#import-seed-host-port)
  - [shells-services-and-release.md — Import: seed-host-port](./shells-services-and-release.md#import-seed-host-port)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel port seam into `ledger-and-storage-ports.md` (`chain-port`, `storage-port`) and `swarm-and-seed-host-ports.md` (`transport-port`, `discovery-port`, `seed-host-port`).

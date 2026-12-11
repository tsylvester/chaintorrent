# Dependency Subgroup: Application Workflows & Daemon/Installer Composition

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** The entire application workflow ring (`crates/workflows`), the `apps/daemon` and `apps/installer` composition roots, and the **demonstrable dogfood checkpoint**. Sidecar key-derivation/wrapping modules (`derivation_context`, `wrap`, `unwrap`) are mapped at **source-unit** resolution (3 units); sidecar build/validate resides at **module-cluster** resolution (1 cluster); and durable jobs, identity, First Finder, credential delivery, resolution, installation, publishing, escrow claim, composition, and the demonstrable dogfood checkpoint reside at **subsystem-cluster** resolution (10 clusters). Every unit consumes adapters solely through their admission and factory surfaces (`Rule A` & `Rule B`).

---

## Inbound Peer Connections

### Import: domain/deployment_identity
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/deployment_identity](./foundation-and-core-primitives.md#export-domaindeployment_identity)
- **Consumed by:** `workflows/sidecar/derivation_context`

### Import: domain/suite_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/suite_identifier](./foundation-and-core-primitives.md#export-domainsuite_identifier)
- **Consumed by:** `workflows/sidecar/derivation_context`

### Import: domain/parameter_set_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/parameter_set_identifier](./foundation-and-core-primitives.md#export-domainparameter_set_identifier)
- **Consumed by:** `workflows/sidecar/derivation_context`

### Import: domain/group_index
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/group_index](./foundation-and-core-primitives.md#export-domaingroup_index)
- **Consumed by:** `workflows/sidecar/derivation_context`

### Import: domain/piece_geometry
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/piece_geometry](./foundation-and-core-primitives.md#export-domainpiece_geometry)
- **Consumed by:** `workflows/sidecar/derivation_context`

### Import: random/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: random/factory](./foundation-and-core-primitives.md#export-randomfactory)
- **Consumed by:** `First Finder ingest`, `Explicit publisher`, `Daemon composition`

### Import: hashing/lookup_hashing_declaration
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/lookup_hashing_declaration](./foundation-and-core-primitives.md#export-hashinglookup_hashing_declaration)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `workflows/sidecar/derivation_context`, `Sidecar build, validation, and sample deployment`, `Resolution orchestrator`, `Daemon composition`

### Import: encoding/lookup_encoding_declaration
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/lookup_encoding_declaration](./foundation-and-core-primitives.md#export-encodinglookup_encoding_declaration)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: encoding/admit_encoding_selection
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/admit_encoding_selection](./foundation-and-core-primitives.md#export-encodingadmit_encoding_selection)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `workflows/sidecar/derivation_context`, `workflows/sidecar/wrap`, `Durable jobs and configuration workflows`, `Daemon composition`

### Import: kdf/admit_kdf_selection
- **Upstream source:** [foundation-and-core-primitives.md — Export: kdf/admit_kdf_selection](./foundation-and-core-primitives.md#export-kdfadmit_kdf_selection)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: kdf/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: kdf/factory](./foundation-and-core-primitives.md#export-kdffactory)
- **Consumed by:** `workflows/sidecar/wrap` (Option H1 `KMAC256`; `blake3_keyed` legacy), `Identity workflow`, `Explicit publisher`, `Daemon composition`

### Import: signature/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: signature/factory](./foundation-and-core-primitives.md#export-signaturefactory)
- **Consumed by:** `Identity workflow`, `Daemon composition`

### Import: kem/lookup_kem_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/lookup_kem_declaration](./cryptographic-delivery-families.md#export-kemlookup_kem_declaration)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: kem/admit_kem_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/admit_kem_selection](./cryptographic-delivery-families.md#export-kemadmit_kem_selection)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: kem/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/factory](./cryptographic-delivery-families.md#export-kemfactory)
- **Consumed by:** `workflows/sidecar/wrap`, `Sidecar build, validation, and sample deployment`, `First Finder ingest`, `Credential delivery`, `Daemon composition`

### Import: envelope/lookup_envelope_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/lookup_envelope_declaration](./cryptographic-delivery-families.md#export-envelopelookup_envelope_declaration)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: envelope/admit_envelope_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/admit_envelope_selection](./cryptographic-delivery-families.md#export-envelopeadmit_envelope_selection)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: envelope/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/factory](./cryptographic-delivery-families.md#export-envelopefactory)
- **Consumed by:** `Identity workflow`, `First Finder ingest`, `Credential delivery`, `Daemon composition`

### Import: chain-forms/lookup_chain_forms_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/lookup_chain_forms_declaration](./cryptographic-delivery-families.md#export-chain-formslookup_chain_forms_declaration)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: chain-forms/admit_chain_forms_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/admit_chain_forms_selection](./cryptographic-delivery-families.md#export-chain-formsadmit_chain_forms_selection)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: chain-forms/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/factory](./cryptographic-delivery-families.md#export-chain-formsfactory)
- **Consumed by:** `Identity workflow`, `First Finder ingest`, `Credential delivery`, `Daemon composition`

### Import: proof/lookup_proof_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/lookup_proof_declaration](./cryptographic-delivery-families.md#export-prooflookup_proof_declaration)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: proof/admit_proof_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/admit_proof_selection](./cryptographic-delivery-families.md#export-proofadmit_proof_selection)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: proof/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/factory](./cryptographic-delivery-families.md#export-prooffactory)
- **Consumed by:** `First Finder ingest`, `Credential delivery`, `Daemon composition`

### Import: domain-model
- **Upstream source:** [cryptographic-delivery-families.md — Export: domain-model](./cryptographic-delivery-families.md#export-domain-model)
- **Consumed by:** `Sidecar build, validation, and sample deployment`, `Durable jobs and configuration workflows`, and all downstream workflows

### Import: cipher/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: cipher/factory](./cryptographic-delivery-families.md#export-cipherfactory)
- **Consumed by:** `Sidecar build, validation, and sample deployment`, `Credential delivery` (`workflows/decrypt`), `Daemon composition`

### Import: chain/lookup_chain_declaration
- **Upstream source:** [chain-client-family.md — Export: chain/lookup_chain_declaration](./chain-client-family.md#export-chainlookup_chain_declaration)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: chain/admit_chain_selection
- **Upstream source:** [chain-client-family.md — Export: chain/admit_chain_selection](./chain-client-family.md#export-chainadmit_chain_selection)
- **Consumed by:** `Daemon composition` (`workflows/compose`)

### Import: chain/factory
- **Upstream source:** [chain-client-family.md — Export: chain/factory](./chain-client-family.md#export-chainfactory)
- **Consumed by:** `Identity workflow`, `First Finder ingest`, `Credential delivery`, `Daemon composition`

### Import: chain/quorum_view
- **Upstream source:** [chain-client-family.md — Export: chain/quorum_view](./chain-client-family.md#export-chainquorum_view)
- **Consumed by:** `Credential delivery` (`workflows/attempt` per-attempt quorum view)

### Import: contracts/evm/registry-and-entitlements
- **Upstream source:** [contract-suites.md — Export: contracts/evm/registry-and-entitlements](./contract-suites.md#export-contractsevmregistry-and-entitlements)
- **Consumed by:** `First Finder ingest`, `Credential delivery`, `Escrow claim`

### Import: contracts/evm/adapter-registry
- **Upstream source:** [contract-suites.md — Export: contracts/evm/adapter-registry](./contract-suites.md#export-contractsevmadapter-registry)
- **Consumed by:** `Credential delivery`, `Daemon composition`

### Import: contracts/pq/suite-and-migration
- **Upstream source:** [contract-suites.md — Export: contracts/pq/suite-and-migration](./contract-suites.md#export-contractspqsuite-and-migration)
- **Consumed by:** `First Finder ingest`, `Credential delivery`, `Escrow claim`, `Daemon composition`

### Import: transport/factory
- **Upstream source:** [swarm-and-storage-adapters.md — Export: transport/factory](./swarm-and-storage-adapters.md#export-transportfactory)
- **Consumed by:** `First Finder ingest`, `Resolution orchestrator`, `Demonstrable dogfood checkpoint`

### Import: discovery/factory
- **Upstream source:** [swarm-and-storage-adapters.md — Export: discovery/factory](./swarm-and-storage-adapters.md#export-discoveryfactory)
- **Consumed by:** `First Finder ingest`, `Resolution orchestrator`, `Daemon composition`

### Import: storage/factory
- **Upstream source:** [swarm-and-storage-adapters.md — Export: storage/factory](./swarm-and-storage-adapters.md#export-storagefactory)
- **Consumed by:** `Durable jobs and configuration workflows` (`workflows/jobs`, `workflows/config`)

### Import: seed-host/factory
- **Upstream source:** [swarm-and-storage-adapters.md — Export: seed-host/factory](./swarm-and-storage-adapters.md#export-seed-hostfactory)
- **Consumed by:** `First Finder ingest`, `Resolution orchestrator`, `Demonstrable dogfood checkpoint`

### Import: host-and-ipc-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: host-and-ipc-families](./host-custody-and-submission-adapters.md#export-host-and-ipc-families)
- **Consumed by:** `Durable jobs and configuration workflows`, `Installation coordinator workflow`, `Daemon composition`

### Import: cas-package-and-ingest-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: cas-package-and-ingest-families](./host-custody-and-submission-adapters.md#export-cas-package-and-ingest-families)
- **Consumed by:** `First Finder ingest`, `Resolution orchestrator`, `Daemon composition`

### Import: custody-wallet-and-identity-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: custody-wallet-and-identity-families](./host-custody-and-submission-adapters.md#export-custody-wallet-and-identity-families)
- **Consumed by:** `Identity workflow`, `Installation coordinator workflow`, `First Finder ingest`, `Credential delivery`, `Explicit publisher`

### Import: payment-and-submission-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: payment-and-submission-families](./host-custody-and-submission-adapters.md#export-payment-and-submission-families)
- **Consumed by:** `Identity workflow`, `First Finder ingest`, `Credential delivery` (`workflows/request`, `workflows/acquire`)

### Import: publisher-and-claim-families
- **Upstream source:** [host-custody-and-submission-adapters.md — Export: publisher-and-claim-families](./host-custody-and-submission-adapters.md#export-publisher-and-claim-families)
- **Consumed by:** `Explicit publisher workflow`, `Escrow claim workflow`, `Daemon composition`

---

## Components

| Source unit / Cluster | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `workflows/sidecar/derivation_context` (source unit) | `DerivationContext` composed of 64-byte `hashing` root, `bytes64` deployment/suite/parameter-set ids, group index, and geometry with fallible `try_new` constructor; creates `crates/workflows` | [hashing/factory](#import-hashingfactory), [domain/deployment_identity](#import-domaindeployment_identity), [domain/suite_identifier](#import-domainsuite_identifier), [domain/parameter_set_identifier](#import-domainparameter_set_identifier), [domain/group_index](#import-domaingroup_index), [domain/piece_geometry](#import-domainpiece_geometry), [encoding/factory](#import-encodingfactory) | Domain-separated context for every wrapping key and lineage derivation |
| `workflows/sidecar/wrap` (source unit) | Wrapping key derived via `kdf/factory` (Option H1 `KMAC256` canonical default; `blake3_keyed` legacy) from `kem` encapsulated value + `DerivationContext`, and XOR wrap of piece-group key | `workflows/sidecar/derivation_context`, [kdf/factory](#import-kdffactory), [kem/factory](#import-kemfactory), [encoding/factory](#import-encodingfactory) | CR-11 Option H1 `KMAC256` piece-group key wrap |
| `workflows/sidecar/unwrap` (source unit) | Unwrap of a piece-group key from its wrapped value under the derived wrapping key | `workflows/sidecar/wrap` | CR-08, CR-11 cross-set decapsulation and unwrap agreement |
| `Sidecar build, validation, and sample deployment` (module cluster) | `workflows/sidecar/build` (per-live-set capsule + wrapped key per group committed by `bytes64` Option C1 `sidecar.root`), `workflows/sidecar/validate` (compatibility statement, bounds, and sidecar validation ordering `CR-06`), and `sample_deployment` (`CT-MERKLE-512-4K-V1` + `16 KiB`/`4 MiB` piece-group defaults) | `workflows/sidecar/unwrap`, [domain-model](#import-domain-model), [hashing/factory](#import-hashingfactory), [kem/factory](#import-kemfactory), [cipher/factory](#import-cipherfactory) | CR-06, EC-01 per-set sidecar objects, validation ordering, and WASM sample deployment |
| `Durable jobs and configuration workflows` (subsystem cluster) | `workflows/jobs` (checkpointed, idempotent-restart job engine over `storage/factory`) and `workflows/config` (secret-free versioned configuration registry over `storage` and `encoding`) | [domain-model](#import-domain-model), [storage/factory](#import-storagefactory), [encoding/factory](#import-encodingfactory), [host-and-ipc-families](#import-host-and-ipc-families) | XA-03, IC-04, IC-07 durable restartable jobs and versioned config |
| `Identity workflow` (subsystem cluster) | `workflows/identity`: `(scheme_id: uint16, key_commitment: bytes64)` binding, Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation (`Base`), `W3C CID` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026` JCS DID anchor, `0x09`/Schnorr PoP key registration, `Q17g` reader pairing, signer admission/revocation, and custody recovery UX | `Durable jobs and configuration workflows`, [signature/factory](#import-signaturefactory), [chain-forms/factory](#import-chain-formsfactory), [chain/factory](#import-chainfactory), [envelope/factory](#import-envelopefactory), [kdf/factory](#import-kdffactory), [custody-wallet-and-identity-families](#import-custody-wallet-and-identity-families), [payment-and-submission-families](#import-payment-and-submission-families) | IW-01 to IW-07, `S42`, `X33` identity lifecycle, Day-1 PQ anchors, and `Q17g` pairing |
| `First Finder ingest workflow` (subsystem cluster) | See [First Finder ingest workflow ownership](#first-finder-ingest-workflow-ownership) below | `Identity workflow`, `Sidecar build, validation, and sample deployment`, [cas-package-and-ingest-families](#import-cas-package-and-ingest-families), [transport/factory](#import-transportfactory), [discovery/factory](#import-discoveryfactory), [seed-host/factory](#import-seed-hostfactory), [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration), [chain/factory](#import-chainfactory), [payment-and-submission-families](#import-payment-and-submission-families), [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory) | FF-01 to FF-09 non-blocking First Finder bootstrap |
| `Credential delivery and per-attempt authorization` (subsystem cluster) | See [Credential delivery and per-attempt authorization ownership](#credential-delivery-and-per-attempt-authorization-ownership) below | `Identity workflow`, `First Finder ingest workflow`, `Sidecar build, validation, and sample deployment`, [chain/factory](#import-chainfactory), [chain/quorum_view](#import-chainquorum_view), [contracts/evm/adapter-registry](#import-contractsevmadapter-registry), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration), [payment-and-submission-families](#import-payment-and-submission-families), [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [cipher/factory](#import-cipherfactory) | CD-01 to CD-08, EC-01 to EC-08, XA-06, XA-10 local quorum authorization and decryption |
| `Resolution orchestrator and health` (subsystem cluster) | `workflows/resolve` (`SI-20` cache-only mode or hedged 64-byte `CT-MERKLE-512-4K-V1` CAS → held-credential ciphertext → seed-host/swarm → upstream ingest → bounded grant wait, `DEPLOYMENT_DEAD` handling) and `workflows/health` (active probes & per-asset independence) | `First Finder ingest workflow`, `Credential delivery and per-attempt authorization`, [cas-package-and-ingest-families](#import-cas-package-and-ingest-families), [transport/factory](#import-transportfactory), [seed-host/factory](#import-seed-hostfactory) | PR-03, PR-06 to PR-12, SI-13, SI-20 hedged package serving and independence health |
| `Installation coordinator workflow` (subsystem cluster) | `workflows/install`: durable install plan across Windows, macOS, and Linux, `SI-20` cache-only mode & first-run disclosures, repair, signed atomic update, reversible redirect, and state-preserving uninstall over `lifecycle`, `artifact-verifier`, and `redirect` | `Durable jobs and configuration workflows`, `Identity workflow`, [host-and-ipc-families](#import-host-and-ipc-families), [custody-wallet-and-identity-families](#import-custody-wallet-and-identity-families) | SI-01 to SI-20, IC-01 to IC-08 identical clean-machine onboarding postcondition |
| `Explicit publisher workflow` (subsystem cluster) | `workflows/publish`: Option H1 `KMAC256` publisher hierarchy, Day-1 `pq_key_commitment` + `$0.00` public-plaintext-only enforcement on `Base` (`LC-03`), swarm-native dependency-closure ingestion (`FF-09`), and issuance policy over `publisher-proof/factory` | `First Finder ingest workflow`, `Identity workflow`, [kdf/factory](#import-kdffactory), [publisher-and-claim-families](#import-publisher-and-claim-families) | PC-01 to PC-03, LC-03, FF-09 explicit swarm-native publishing |
| `Escrow claim workflow` (subsystem cluster) | `workflows/claim`: First-Finder-independent claim-set verification via `claim-verifier/factory` (`CT-CLAIM-VOUCHER-V1`, `ML-DSA-87`, explicit `voucher_nonce` `X33`, dual-signed on `Base`), claimant parameter set, sidecar addition, optional `issuance secret` handover, and voluntary migration | `Explicit publisher workflow`, `Credential delivery and per-attempt authorization`, [contracts/evm/registry-and-entitlements](#import-contractsevmregistry-and-entitlements), [contracts/pq/suite-and-migration](#import-contractspqsuite-and-migration), [publisher-and-claim-families](#import-publisher-and-claim-families) | PC-03 to PC-07, CD-06, `X33` escrow handover and claim verification |
| `Daemon and installer composition` (subsystem cluster) | `workflows/compose` (fail-closed pre-effect compatibility-statement & `<Family>CollaboratorSet` admission `IC-05`/`IC-09`), `workflows/settings` (`ST-01`–`ST-08` catalogue, `ST-08`/`X33`/`XA-11` forbidden settings), `apps/daemon` (`XA-02` IPC routing), and `apps/installer` | `Resolution orchestrator and health`, `Identity workflow`, `Installation coordinator workflow`, `Explicit publisher workflow`, `Escrow claim workflow` | IC-05, IC-09, SI-10, ST-01 to ST-08 fail-closed composition roots |
| `Demonstrable dogfood checkpoint` (subsystem cluster) | Second identity on a second machine profile installing a First-Finder-ingested closure at registry speed, then offline over the swarm on an async-fulfilled grant; records north-star `CT-MERKLE-512-4K-V1` CAS reuse, independence, and wall-clock metrics | `Daemon and installer composition`, [transport/factory](#import-transportfactory), [seed-host/factory](#import-seed-hostfactory) | End-to-end registry-down swarm independence proof (`AS-29`) |

#### First Finder ingest workflow ownership

- `workflows/first_finder`: immediate foreground 64-byte `CT-MERKLE-512-4K-V1` CAS commit and serve (`FF-02`), durable background KEM setup, random **`issuance secret`** (`[MP12]` `T_0` with `R_Z` erased, or `α`), per-group `AES-256-CTR` encryption, Option C1 universal `CT-MERKLE-512-4K-V1` `asset_root` + per-deployment `commitment_scheme_id` roots, state-locked registration race (loser destroys all secret/ciphertext state), escrow custody, persistent seeding, and self-grant of the first entitlement.

#### Credential delivery and per-attempt authorization ownership

- `workflows/gate` (`IC-05`/`IC-09` compatibility-statement & bounds authentication), `workflows/request` (batched sponsored grant requests + archive calldata/event pickup `CD-04`), `workflows/prefetch`, `workflows/acquire` (`1`-step unchained `lnp22_ve` `E_n` on `Chain_PQ`; `E_o`-chained `schnorr_fs` on `Base` via `payment/factory`), `workflows/grant` (`CD-08` asset-scope `c12_mp`/escrow holder-assisted grants vs. entitlement-scope `C11a`/`Alternative D` refusal), `workflows/attempt` (`τ_soft`, `τ_wallet`, `quorum_view`, revoked-device local purge), `workflows/decrypt` (`checkCapsule`, Option H1 `KMAC256` unwrap, `AES-256-CTR`, `CT-MERKLE-512-4K-V1` root check), and `workflows/interval_end` (`HARD` memory-secret zeroization).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md"]
        u_crypto["cryptographic-delivery-families.md"]
        u_chain["chain-client-family.md"]
        u_contracts["contract-suites.md"]
        u_swarm["swarm-and-storage-adapters.md"]
        u_host["host-custody-and-submission-adapters.md"]
    end

    subgraph sidecar_grp["Sidecar Layer (crates/workflows/src/sidecar)"]
        direction TB
        sc_ctx["workflows/sidecar/derivation_context"]
        sc_wrap["workflows/sidecar/wrap"]
        sc_unwrap["workflows/sidecar/unwrap"]
        sc_build["Cluster: Sidecar build, validation & sample_deployment"]
        sc_ctx --> sc_wrap --> sc_unwrap --> sc_build
    end

    subgraph wf_core["Core Daemon, Onboarding & Publishing Workflows"]
        direction TB
        w_jobs["Cluster: Durable jobs & configuration workflows"]
        w_id["Cluster: Identity workflow"]
        w_inst["Cluster: Installation coordinator workflow"]
        w_ff["Cluster: First Finder ingest workflow"]
        w_del["Cluster: Credential delivery & authorization"]
        w_res["Cluster: Resolution orchestrator & health"]
        w_pub["Cluster: Explicit publisher workflow"]
        w_clm["Cluster: Escrow claim workflow"]
        w_comp["Cluster: Daemon & installer composition"]
        w_demo["Checkpoint: Demonstrable dogfood checkpoint"]

        w_jobs --> w_id
        w_id --> w_inst
        w_id --> w_ff
        sc_build --> w_ff
        w_ff --> w_del
        sc_build --> w_del
        w_del --> w_res
        w_ff --> w_res
        w_ff --> w_pub
        w_pub --> w_clm
        w_del --> w_clm
        w_res --> w_comp
        w_inst --> w_comp
        w_pub --> w_comp
        w_clm --> w_comp
        w_comp --> w_demo
    end

    u_found --> sc_ctx
    u_crypto --> sc_wrap
    u_crypto --> sc_build
    u_swarm --> w_jobs
    u_host --> w_jobs
    u_chain --> w_id
    u_host --> w_id
    u_contracts --> w_ff
    u_swarm --> w_ff
    u_chain --> w_del
    u_host --> w_pub
    u_host --> w_clm
    u_swarm --> w_demo

    subgraph downstream["Downstream Peer Consumers"]
        d_shells["shells-services-and-release.md"]
    end

    sc_build --> d_shells
    w_inst --> d_shells
    w_pub --> d_shells
    w_del --> d_shells
    w_comp --> d_shells
```

---

## Outbound Peer Connections

### Export: workflows/sidecar-and-sample-deployment
- **Producer:** `Sidecar build, validation, and sample deployment` (`sample_deployment`)
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: workflows/sidecar-and-sample-deployment](./shells-services-and-release.md#import-workflowssidecar-and-sample-deployment)

### Export: workflows/install
- **Producer:** `Installation coordinator workflow` (`workflows/install`)
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: workflows/install](./shells-services-and-release.md#import-workflowsinstall)

### Export: workflows/publish-and-deliver
- **Producers:** `Explicit publisher workflow` (`workflows/publish`) and `Credential delivery and per-attempt authorization`
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: workflows/publish-and-deliver](./shells-services-and-release.md#import-workflowspublish-and-deliver)

### Export: daemon-composition
- **Producer:** `Daemon and installer composition` (`workflows/compose`, `workflows/settings`, `apps/daemon`, `apps/installer`) and `Demonstrable dogfood checkpoint`
- **Downstream consumers:**
  - [shells-services-and-release.md — Import: daemon-composition](./shells-services-and-release.md#import-daemon-composition)

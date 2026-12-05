# Dependency Subgroup: Validation Harness — Configuration, Consumer Chain & Binary Runner

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** The configuration admission, `declaration.collaborators`-routed factory-consumer composition root, output renderer, and CLI entrypoint of `apps/harness-crypto`, mapped at **source-unit** resolution (19 source units). Consumes every cryptographic, chain, generate, and verifier family solely through their admission and factory surfaces (`Gate A`); `harness-crypto/main` orders zero downstream source units because its emitted vector directories and `Base` Sepolia / `Chain_PQ` devnet verification runs are runtime sequence steps.

---

## Inbound Peer Connections

### Import: workspace/cargo
- **Upstream source:** [foundation-and-core-primitives.md — Export: workspace/cargo](./foundation-and-core-primitives.md#export-workspacecargo)
- **Consumed by:** `harness-crypto/config/layers`

### Import: domain/suite_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/suite_identifier](./foundation-and-core-primitives.md#export-domainsuite_identifier)
- **Consumed by:** `harness-crypto/config/admit_statements`

### Import: domain/parameter_set_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/parameter_set_identifier](./foundation-and-core-primitives.md#export-domainparameter_set_identifier)
- **Consumed by:** `harness-crypto/config/admit_statements`

### Import: random/admit_random_selection
- **Upstream source:** [foundation-and-core-primitives.md — Export: random/admit_random_selection](./foundation-and-core-primitives.md#export-randomadmit_random_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: random/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: random/factory](./foundation-and-core-primitives.md#export-randomfactory)
- **Consumed by:** `harness-crypto/run`

### Import: hashing/lookup_hashing_declaration
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/lookup_hashing_declaration](./foundation-and-core-primitives.md#export-hashinglookup_hashing_declaration)
- **Consumed by:** `harness-crypto/config/admit_statements`

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `harness-crypto/run/collaborator_consumer`, `harness-crypto/run` (`LatticeXof` / `Lattice` sponge collaborator bundles & benchmark)

### Import: encoding/lookup_encoding_declaration
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/lookup_encoding_declaration](./foundation-and-core-primitives.md#export-encodinglookup_encoding_declaration)
- **Consumed by:** `harness-crypto/config/admit_statements`, `harness-crypto/run/admit_contexts`

### Import: encoding/admit_encoding_selection
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/admit_encoding_selection](./foundation-and-core-primitives.md#export-encodingadmit_encoding_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `harness-crypto/run/encoding_consumer`, `harness-crypto/run/collaborator_consumer`

### Import: kdf/admit_kdf_selection
- **Upstream source:** [foundation-and-core-primitives.md — Export: kdf/admit_kdf_selection](./foundation-and-core-primitives.md#export-kdfadmit_kdf_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: kdf/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: kdf/factory](./foundation-and-core-primitives.md#export-kdffactory)
- **Consumed by:** `harness-crypto/run/collaborator_consumer`, `harness-crypto/run` (Option H1 `KMAC256` & `Alternative D` collaborator bundles)

### Import: pairing/lookup_pairing_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: pairing/lookup_pairing_declaration](./cryptographic-delivery-families.md#export-pairinglookup_pairing_declaration)
- **Consumed by:** `harness-crypto/config/admit_generate`

### Import: pairing/admit_pairing_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: pairing/admit_pairing_selection](./cryptographic-delivery-families.md#export-pairingadmit_pairing_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: pairing/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: pairing/factory](./cryptographic-delivery-families.md#export-pairingfactory)
- **Consumed by:** `harness-crypto/run/collaborator_consumer`, `harness-crypto/run` (invoked strictly when `declaration.collaborators` names pairing)

### Import: hash-to-scalar/admit_hash_to_scalar_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: hash-to-scalar/admit_hash_to_scalar_selection](./cryptographic-delivery-families.md#export-hash-to-scalaradmit_hash_to_scalar_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: hash-to-scalar/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: hash-to-scalar/factory](./cryptographic-delivery-families.md#export-hash-to-scalarfactory)
- **Consumed by:** `harness-crypto/run/collaborator_consumer` (invoked strictly when `declaration.collaborators` names `PairingAndHashToScalar`)

### Import: kem/lookup_kem_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/lookup_kem_declaration](./cryptographic-delivery-families.md#export-kemlookup_kem_declaration)
- **Consumed by:** `harness-crypto/config/admit_statements`, `harness-crypto/run/collaborator_consumer`

### Import: kem/admit_kem_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/admit_kem_selection](./cryptographic-delivery-families.md#export-kemadmit_kem_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: kem/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/factory](./cryptographic-delivery-families.md#export-kemfactory)
- **Consumed by:** `harness-crypto/run/kem_consumer`, `harness-crypto/run/chain_consumer`

### Import: envelope/lookup_envelope_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/lookup_envelope_declaration](./cryptographic-delivery-families.md#export-envelopelookup_envelope_declaration)
- **Consumed by:** `harness-crypto/run/collaborator_consumer`

### Import: envelope/admit_envelope_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/admit_envelope_selection](./cryptographic-delivery-families.md#export-envelopeadmit_envelope_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: envelope/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/factory](./cryptographic-delivery-families.md#export-envelopefactory)
- **Consumed by:** `harness-crypto/run/key_agreement_consumer`, `harness-crypto/run/kem_consumer`

### Import: chain-forms/admit_chain_forms_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/admit_chain_forms_selection](./cryptographic-delivery-families.md#export-chain-formsadmit_chain_forms_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: chain-forms/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/factory](./cryptographic-delivery-families.md#export-chain-formsfactory)
- **Consumed by:** `harness-crypto/run/admit_contexts`, `harness-crypto/run/chain_forms_consumer`, `harness-crypto/run/encoding_consumer`

### Import: proof/lookup_proof_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/lookup_proof_declaration](./cryptographic-delivery-families.md#export-prooflookup_proof_declaration)
- **Consumed by:** `harness-crypto/config/admit_statements`, `harness-crypto/run/admit_contexts`

### Import: proof/admit_proof_selection
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/admit_proof_selection](./cryptographic-delivery-families.md#export-proofadmit_proof_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: proof/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/factory](./cryptographic-delivery-families.md#export-prooffactory)
- **Consumed by:** `harness-crypto/run/delivery_proof_consumer`, `harness-crypto/run/key_agreement_consumer`

### Import: chain/lookup_chain_declaration
- **Upstream source:** [chain-client-family.md — Export: chain/lookup_chain_declaration](./chain-client-family.md#export-chainlookup_chain_declaration)
- **Consumed by:** `harness-crypto/config/admit_selections`, `harness-crypto/run`

### Import: chain/admit_chain_selection
- **Upstream source:** [chain-client-family.md — Export: chain/admit_chain_selection](./chain-client-family.md#export-chainadmit_chain_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`

### Import: chain/factory
- **Upstream source:** [chain-client-family.md — Export: chain/factory](./chain-client-family.md#export-chainfactory)
- **Consumed by:** `harness-crypto/run/delivery_proof_consumer`, `harness-crypto/run/chain_consumer`, `harness-crypto/run/chain_forms_consumer`

### Import: harness-crypto/benchmark
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/benchmark](./harness-generators-and-verifiers.md#export-harness-cryptobenchmark)
- **Consumed by:** `harness-crypto/config`, `harness-crypto/run`

### Import: harness-crypto/delivery/mint
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/delivery/mint](./harness-generators-and-verifiers.md#export-harness-cryptodeliverymint)
- **Consumed by:** `harness-crypto/run/{generate_consumer,verifier_consumer,delivery_proof_consumer,key_agreement_consumer,kem_consumer}`

### Import: harness-crypto/generate/solidity/group_vectors
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/solidity/group_vectors](./harness-generators-and-verifiers.md#export-harness-cryptogeneratesoliditygroup_vectors)
- **Consumed by:** `harness-crypto/config/admit_generate`

### Import: harness-crypto/generate/solidity/challenge_vectors
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/solidity/challenge_vectors](./harness-generators-and-verifiers.md#export-harness-cryptogeneratesoliditychallenge_vectors)
- **Consumed by:** `harness-crypto/config/admit_statements`, `harness-crypto/run/admit_contexts`

### Import: harness-crypto/generate/lookup_generate_declaration
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/lookup_generate_declaration](./harness-generators-and-verifiers.md#export-harness-cryptogeneratelookup_generate_declaration)
- **Consumed by:** `harness-crypto/config/admit_statements`, `harness-crypto/config/admit_generate`, `harness-crypto/run/delivery_proof_consumer`

### Import: harness-crypto/generate/admit_generate_selection
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/admit_generate_selection](./harness-generators-and-verifiers.md#export-harness-cryptogenerateadmit_generate_selection)
- **Consumed by:** `harness-crypto/config/admit_generate`

### Import: harness-crypto/generate/admit_generate_composition
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/admit_generate_composition](./harness-generators-and-verifiers.md#export-harness-cryptogenerateadmit_generate_composition)
- **Consumed by:** `harness-crypto/config/admit_generate`, `harness-crypto/run/delivery_proof_consumer`

### Import: harness-crypto/generate/factory
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/generate/factory](./harness-generators-and-verifiers.md#export-harness-cryptogeneratefactory)
- **Consumed by:** `harness-crypto/run/generate_consumer`, `harness-crypto/run/delivery_proof_consumer`

### Import: harness-crypto/verifier/lookup_verifier_declaration
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/verifier/lookup_verifier_declaration](./harness-generators-and-verifiers.md#export-harness-cryptoverifierlookup_verifier_declaration)
- **Consumed by:** `harness-crypto/config/admit_selections`, `harness-crypto/run/delivery_proof_consumer`, `harness-crypto/run/collaborator_consumer`

### Import: harness-crypto/verifier/admit_verifier_selection
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/verifier/admit_verifier_selection](./harness-generators-and-verifiers.md#export-harness-cryptoverifieradmit_verifier_selection)
- **Consumed by:** `harness-crypto/config/admit_selections`, `harness-crypto/config`

### Import: harness-crypto/verifier/admit_verifier_composition
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/verifier/admit_verifier_composition](./harness-generators-and-verifiers.md#export-harness-cryptoverifieradmit_verifier_composition)
- **Consumed by:** `harness-crypto/run/delivery_proof_consumer`

### Import: harness-crypto/verifier/factory
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/verifier/factory](./harness-generators-and-verifiers.md#export-harness-cryptoverifierfactory)
- **Consumed by:** `harness-crypto/run/verifier_consumer`, `harness-crypto/run/delivery_proof_consumer`

### Import: harness-crypto/measure
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/measure](./harness-generators-and-verifiers.md#export-harness-cryptomeasure)
- **Consumed by:** `harness-crypto/config`, `harness-crypto/run/verifier_consumer`

### Import: harness-crypto/report
- **Upstream source:** [harness-generators-and-verifiers.md — Export: harness-crypto/report](./harness-generators-and-verifiers.md#export-harness-cryptoreport)
- **Consumed by:** `harness-crypto/config/admit_output`, `harness-crypto/config`, `harness-crypto/run`

---

## Components

| Source unit | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `harness-crypto/config/layers` | TOML layering over shipped defaults, repeatable `--config <PATH>`, and `--set <KEY=VALUE>` via `clap`, `toml`, and `serde` (sole harness file naming them), refusing undeclared document keys; creates `config` module | [workspace/cargo](#import-workspacecargo) | Every configured value overridable via file or CLI flag in command-line order |
| `harness-crypto/config/admit_selections` | See [harness-crypto/config/admit_selections ownership](#harness-cryptoconfigadmit_selections-ownership) below | `harness-crypto/config/layers` + upstream selection admissions & chain/verifier declaration lookups (enumerated below) | Family selections and classical/PQ matrix lists admitted or defaulted to declared sets |
| `harness-crypto/config/admit_statements` | See [harness-crypto/config/admit_statements ownership](#harness-cryptoconfigadmit_statements-ownership) below | `harness-crypto/config/layers`, [harness-crypto/generate/solidity/challenge_vectors](#import-harness-cryptogeneratesoliditychallenge_vectors), [domain/suite_identifier](#import-domainsuite_identifier), [hashing/lookup_hashing_declaration](#import-hashinglookup_hashing_declaration), [domain/parameter_set_identifier](#import-domainparameter_set_identifier), [encoding/lookup_encoding_declaration](#import-encodinglookup_encoding_declaration), [kem/lookup_kem_declaration](#import-kemlookup_kem_declaration), [proof/lookup_proof_declaration](#import-prooflookup_proof_declaration), [harness-crypto/generate/lookup_generate_declaration](#import-harness-cryptogeneratelookup_generate_declaration) | Compatibility statements, `bytes64` digests, purposes, identities, and deployment records admitted once |
| `harness-crypto/config/admit_generate` | Admits the selected generate member's own settings table (`solidity` or `qrvm`) via `generate/admit_generate_selection` and per-kind `VectorKind` counts/message lengths | `harness-crypto/config/layers`, [harness-crypto/generate/solidity/group_vectors](#import-harness-cryptogeneratesoliditygroup_vectors), [harness-crypto/generate/admit_generate_selection](#import-harness-cryptogenerateadmit_generate_selection), [harness-crypto/generate/lookup_generate_declaration](#import-harness-cryptogeneratelookup_generate_declaration), [harness-crypto/generate/admit_generate_composition](#import-harness-cryptogenerateadmit_generate_composition), [pairing/lookup_pairing_declaration](#import-pairinglookup_pairing_declaration) | Per-kind quantities and generate member settings admitted with document paths |
| `harness-crypto/config/admit_output` | Admits output and report destinations (`stdout`, file path, or both), refusing unknown or empty destination lists with document path | `harness-crypto/config/layers`, [harness-crypto/report](#import-harness-cryptoreport) | Outcome and report destinations configured, never literal |
| `harness-crypto/config` | See [harness-crypto/config ownership](#harness-cryptoconfig-ownership) below | `harness-crypto/config/{admit_selections,admit_statements,admit_generate,admit_output}`, [harness-crypto/benchmark](#import-harness-cryptobenchmark), [harness-crypto/verifier/admit_verifier_selection](#import-harness-cryptoverifieradmit_verifier_selection), [harness-crypto/measure](#import-harness-cryptomeasure), [harness-crypto/report](#import-harness-cryptoreport) | Complete typed harness configuration and shipped `apps/harness-crypto/harness.toml` |
| `harness-crypto/run/admit_contexts` | Rebuilds `CanonicalDeliveryContext` plus chain-reported chain id and entitlement contract into `DeliveryContext<F, Purpose>` once via `from_field`; moves `DeliveryContextField` into its own module | `harness-crypto/config/admit_statements`, [harness-crypto/generate/solidity/challenge_vectors](#import-harness-cryptogeneratesoliditychallenge_vectors), [proof/lookup_proof_declaration](#import-prooflookup_proof_declaration), [encoding/lookup_encoding_declaration](#import-encodinglookup_encoding_declaration), [chain-forms/factory](#import-chain-formsfactory) | Every statement context admitted into resolved `evm` or `pq` forms once |
| `harness-crypto/run/generate_consumer` | `IGenerateConsumer` calling `emit` with typed mint/transfer contexts and `AdmittedKemIdentity` values, naming no concrete and calling no factory | [harness-crypto/generate/factory](#import-harness-cryptogeneratefactory), [harness-crypto/delivery/mint](#import-harness-cryptodeliverymint), `harness-crypto/config` | Generated directory emitted through an unnamed `solidity` or `qrvm` concrete |
| `harness-crypto/run/verifier_consumer` | `IVerifierConsumer` calling `measure` over the constructed `evm` or `qrvm` verifier, adapters, typed contexts, proof identity, and iteration count | [harness-crypto/verifier/factory](#import-harness-cryptoverifierfactory), [harness-crypto/measure](#import-harness-cryptomeasure), [harness-crypto/delivery/mint](#import-harness-cryptodeliverymint), `harness-crypto/config` | Deployed verifier acceptance and cost reached through an unnamed concrete |
| `harness-crypto/run/delivery_proof_consumer` | See [harness-crypto/run/delivery_proof_consumer ownership](#harness-cryptorundelivery_proof_consumer-ownership) below | `harness-crypto/run/{generate_consumer,verifier_consumer}`, `harness-crypto/config`, and upstream delivery/proof/chain/generate/verifier surfaces (enumerated below) | Composition admissions precede side effects; generation precedes verification |
| `harness-crypto/run/key_agreement_consumer` | `IKeyAgreementConsumer` calling `create_delivery_proof` with the cell's `IDeliveryProofCollaborators` visitor bundle (`Lattice` or `Pairing`) | `harness-crypto/run/delivery_proof_consumer`, [harness-crypto/delivery/mint](#import-harness-cryptodeliverymint), [proof/factory](#import-prooffactory), [envelope/factory](#import-envelopefactory) | Proof factory collaborator-bundle and algebra admission exercised on every cell |
| `harness-crypto/run/kem_consumer` | `IKemConsumer` pairing pre-admitted proof/mapping identities with admitted setup scope as `AdmittedKemIdentity` and calling `create_key_agreement` with `IEnvelopeCollaborators` | `harness-crypto/run/key_agreement_consumer`, [harness-crypto/delivery/mint](#import-harness-cryptodeliverymint), [envelope/factory](#import-envelopefactory), [kem/factory](#import-kemfactory) | Admitted scope, identities, and envelope collaborator bundle carried inward |
| `harness-crypto/run/chain_consumer` | Chain consumer reading chain id and entitlement contract from constructed `chain/{base,pq}`, admitting typed contexts via `run/admit_contexts`, and calling `create_kem` with `IKemCollaborators` | `harness-crypto/run/{kem_consumer,admit_contexts}`, [kem/factory](#import-kemfactory), [chain/factory](#import-chainfactory) | Chain id and entitlement contract read from constructed chain, never config |
| `harness-crypto/run/chain_forms_consumer` | `IChainFormsConsumer` calling `create_chain` over the received `evm` or `pq` forms | `harness-crypto/run/chain_consumer`, [chain/factory](#import-chainfactory), [chain-forms/factory](#import-chain-formsfactory) | Forms resolved once for all inner stages |
| `harness-crypto/run/encoding_consumer` | `IEncodingConsumer` calling `create_chain_forms` over the borrowed encoder | `harness-crypto/run/chain_forms_consumer`, [chain-forms/factory](#import-chain-formsfactory), [encoding/factory](#import-encodingfactory) | Admitted encoder borrowed by all inner stages |
| `harness-crypto/run/collaborator_consumer` | See [harness-crypto/run/collaborator_consumer ownership](#harness-cryptoruncollaborator_consumer-ownership) below | `harness-crypto/run/encoding_consumer`, [encoding/factory](#import-encodingfactory), [hashing/factory](#import-hashingfactory), [kdf/factory](#import-kdffactory), [hash-to-scalar/factory](#import-hash-to-scalarfactory), [pairing/factory](#import-pairingfactory), and `kem`/`envelope`/`proof`/`verifier` declaration lookups | Subset-only collaborators routed per cell by `declaration.collaborators` with zero unconditional `pairing` calls (`IC-05`) |
| `harness-crypto/run` | See [harness-crypto/run ownership](#harness-cryptorun-ownership) below | `harness-crypto/run/collaborator_consumer`, [harness-crypto/report](#import-harness-cryptoreport), [harness-crypto/benchmark](#import-harness-cryptobenchmark), `harness-crypto/config`, [random/factory](#import-randomfactory), [hashing/factory](#import-hashingfactory), [kdf/factory](#import-kdffactory), [pairing/factory](#import-pairingfactory), [chain/lookup_chain_declaration](#import-chainlookup_chain_declaration) | Harness composition root iterating classical & PQ cells without aborting on cell refusals |
| `harness-crypto/output` | Renders run success or refusal text (canonical spellings & wire codes only) to configured destinations (`stdout`, file, or both) in order | `harness-crypto/run`, `harness-crypto/config/admit_output` | Run outcome written to all configured destinations |
| `harness-crypto/main` | Binary entrypoint (`apps/harness-crypto/src/main.rs`) calling `config`, `run`, and `output` (writing pre-destination config refusals to `stderr`, holding zero literals) | `harness-crypto/config`, `harness-crypto/run`, `harness-crypto/output` | Harness executable emitting generated vectors on default run and verifying `Base` Sepolia / `Chain_PQ` devnet via `--config` |

#### harness-crypto/config/admit_selections ownership

- Selection-admission imports: [random/admit_random_selection](#import-randomadmit_random_selection), [kdf/admit_kdf_selection](#import-kdfadmit_kdf_selection), [pairing/admit_pairing_selection](#import-pairingadmit_pairing_selection), [encoding/admit_encoding_selection](#import-encodingadmit_encoding_selection), [hash-to-scalar/admit_hash_to_scalar_selection](#import-hash-to-scalaradmit_hash_to_scalar_selection), [chain-forms/admit_chain_forms_selection](#import-chain-formsadmit_chain_forms_selection), [chain/admit_chain_selection](#import-chainadmit_chain_selection), [kem/admit_kem_selection](#import-kemadmit_kem_selection), [envelope/admit_envelope_selection](#import-envelopeadmit_envelope_selection), [proof/admit_proof_selection](#import-proofadmit_proof_selection), and [harness-crypto/verifier/admit_verifier_selection](#import-harness-cryptoverifieradmit_verifier_selection).
- Declaration-lookup imports: [chain/lookup_chain_declaration](#import-chainlookup_chain_declaration) and [harness-crypto/verifier/lookup_verifier_declaration](#import-harness-cryptoverifierlookup_verifier_declaration).
- Admits selections (`random`, `kdf`, `chain-forms`, `chain` with `base` and `pq` settings tables, `kem`, `envelope`, `proof`, `verifier`, identity scope, envelope algebra, statement version) and cell matrix lists (compatibility statements, `pairing`/`hash-to-scalar` collaborators where declared, encodings — defaulting absent lists to declared sets).

#### harness-crypto/config/admit_statements ownership

- Admits `deployment_records` (`suite_identity -> target -> address` across `20 B` `Base` and `64 B` `Chain_PQ`), mint/transfer `CanonicalDeliveryContext`s, declared purpose codes, and `0x`-hex proof/mapping identities (`64`-byte `bytes64` non-zero root under asset scope; canonical bytes under entitlement scope); moves `CanonicalDeliveryContext` into its own module.

#### harness-crypto/config ownership

- Composes `layers`, `admit_selections`, `admit_statements`, `admit_generate`, `admit_output`, benchmark iteration count, and measurement settings (`16 KiB` classical and `4 MiB` PQ piece-group defaults); embeds `apps/harness-crypto/harness.toml` shipped defaults (`base` and `pq` chain tables, `solidity` and `qrvm` generate tables, verifier, measurement, report, and output defaults; zero deployment records shipped).

#### harness-crypto/run/delivery_proof_consumer ownership

- Direct upstream imports: [harness-crypto/delivery/mint](#import-harness-cryptodeliverymint), [harness-crypto/generate/factory](#import-harness-cryptogeneratefactory), [proof/factory](#import-prooffactory), [harness-crypto/verifier/factory](#import-harness-cryptoverifierfactory), [chain/factory](#import-chainfactory), [harness-crypto/verifier/lookup_verifier_declaration](#import-harness-cryptoverifierlookup_verifier_declaration), [harness-crypto/verifier/admit_verifier_composition](#import-harness-cryptoverifieradmit_verifier_composition), [harness-crypto/generate/lookup_generate_declaration](#import-harness-cryptogeneratelookup_generate_declaration), and [harness-crypto/generate/admit_generate_composition](#import-harness-cryptogenerateadmit_generate_composition).
- `IDeliveryProofConsumer` completing `admit_verifier_composition` and `admit_generate_composition` over looked-up declarations before any file write, invoking `create_generate` with `run/generate_consumer`, and invoking `create_verifier` with `run/verifier_consumer` over borrowed `chain` and deployment record (returning a typed missing-record refusal after file emission when unconfigured).

#### harness-crypto/run/collaborator_consumer ownership

- Direct declaration-lookup imports: [kem/lookup_kem_declaration](#import-kemlookup_kem_declaration), [envelope/lookup_envelope_declaration](#import-envelopelookup_envelope_declaration), [proof/lookup_proof_declaration](#import-prooflookup_proof_declaration), and [harness-crypto/verifier/lookup_verifier_declaration](#import-harness-cryptoverifierlookup_verifier_declaration).
- Per-cell collaborator router (`Gate A`): inspects `declaration.collaborators` across `kem`, `envelope`, and `proof` to construct `PairingAndHashToScalar`/`Pairing` visitor bundles (`pairing/factory` + `hash-to-scalar/factory`) strictly on classical pairing cells and `LatticeXof`/`Lattice` visitor bundles (`hashing/factory` + `kdf/factory`) on post-quantum cells before calling `create_encoding`.

#### harness-crypto/run ownership

- Harness composition root: runs `benchmark` over selected primitives/curves and `collaborator_consumer` per compatibility-statement cell (routing `pairing`/`hash-to-scalar` vs. `hashing`/`kdf` strictly by `declaration.collaborators`), continuing across incompatible/refused cells; E2E runs pass `--config` over `base-sepolia.toml` and `chain-pq-devnet.toml`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ws["workspace/cargo & domain identifiers"]
        u_adm["Upstream selection admissions & declaration lookups"]
        u_fac["Upstream factories (random, hashing, encoding, kdf, pairing, h2s, kem, envelope, chain-forms, proof, chain)"]
        u_hgen["harness-generators-and-verifiers.md (benchmark, delivery/mint, generate/*, verifier/*, measure, report)"]
    end

    subgraph cfg_grp["harness-crypto/config"]
        direction TB
        cfg_lay["config/layers"]
        cfg_sel["config/admit_selections"]
        cfg_stmt["config/admit_statements"]
        cfg_gen["config/admit_generate"]
        cfg_out["config/admit_output"]
        h_cfg["harness-crypto/config"]

        cfg_lay --> cfg_sel --> h_cfg
        cfg_lay --> cfg_stmt --> h_cfg
        cfg_lay --> cfg_gen --> h_cfg
        cfg_lay --> cfg_out --> h_cfg
    end

    subgraph run_grp["harness-crypto/run Consumer Chain & Binary"]
        direction TB
        run_adm["run/admit_contexts"]
        run_gen["run/generate_consumer"]
        run_ver["run/verifier_consumer"]
        run_prf["run/delivery_proof_consumer"]
        run_ka["run/key_agreement_consumer"]
        run_kem["run/kem_consumer"]
        run_chn["run/chain_consumer"]
        run_cf["run/chain_forms_consumer"]
        run_enc["run/encoding_consumer"]
        run_col["run/collaborator_consumer"]
        h_run["harness-crypto/run"]
        h_out["harness-crypto/output"]
        h_main["harness-crypto/main"]

        cfg_stmt --> run_adm --> run_chn
        h_cfg --> run_gen --> run_prf
        h_cfg --> run_ver --> run_prf
        run_prf --> run_ka --> run_kem --> run_chn --> run_cf --> run_enc --> run_col --> h_run
        h_run --> h_out --> h_main
        cfg_out --> h_out
        h_cfg --> h_main
    end

    u_ws --> cfg_lay
    u_adm --> cfg_sel
    u_adm --> cfg_stmt
    u_hgen --> cfg_gen
    u_hgen --> h_cfg
    u_fac --> run_prf
    u_fac --> run_col
    u_hgen --> run_ver
    u_hgen --> h_run
```

---

## Outbound Peer Connections

None (terminal harness executable subgroup; `harness-crypto/main`'s emitted vector directories and `Base` Sepolia / `Chain_PQ` devnet verification runs are runtime sequence steps rather than compile-time dependencies).

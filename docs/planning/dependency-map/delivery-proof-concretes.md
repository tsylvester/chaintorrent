# Dependency Subgroup: Verifiable-Delivery Proof Thin Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** All seven `L1-CT` `torrent-core` (`Rank 1`) thin per-identifier `IDeliveryProofPort` concrete packages from [cryptographic-delivery-families.md](./cryptographic-delivery-families.md).
Covers `1`-step unchained `LNP22` QROM verifiable encryption (`concrete-proof-lnp22-ve-{cat5,cat3}` wrapping `L0` `ct-lattice-verify` `0x0A` `lnp22_ve_verifier` + `L1-CT` `ct-lattice-prover` `lnp22_ve_prover` with exact `c_bar = 1` `X29`, zero outer `FS[Π^t]` parallel repetition `X31`, and zero `pairing-capability` dependency), `Alternative D` conjunctive shared-`T3`-digest proofs (`concrete-proof-dual-lnp22-schnorr-bls12-381` `S32`), and classical `E_o`-chained Schnorr proofs (`concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` with zero `ct-lattice-verify` / `ct-lattice-prover` dependency, where `*-halo2curves` consume `L1-CT` `pairing-capability` backed in Phase 3a by `crates.io` `chaintorrent-halo2curves` via `package = "..."`, retiring `[patch.crates-io]` `Retired 2027-01-01`).
All seven packages (`28` flat `<package>/<folder>` source-unit rows) are mapped at **source-unit** resolution (`settings` → `declaration` → `error` → `concrete` declaring `criterion` `bench.rs`), carrying zero leaked algebraic types, zero production edges to sibling concretes or adapters, and zero production consumers outside composition roots.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers`, evolved from `boundary-wrappers`)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` & `L1-CT` `chaintorrent-products` with outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` per Owner Ruling A1 and replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place; split from `protocol-products`)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

### Import: lattice-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: lattice-capability](./foundation-and-core-primitives.md#export-lattice-capability) (`L0` `ct-lattice-verify` `0x0A` `lnp22_ve_verifier` + `L1-CT` `ct-lattice-prover` `lnp22_ve_prover` importing `L0` `ct-lattice-verify` directly; split from `lattice-capability`)
- **Consumed by:** `concrete-proof-lnp22-ve-{cat5,cat3}/concrete`, `concrete-proof-dual-lnp22-schnorr-bls12-381/concrete` (`concrete-proof-schnorr-*` packages carry zero `ct-lattice-verify` / `ct-lattice-prover` dependency)

### Import: pairing-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-capability](./foundation-and-core-primitives.md#export-pairing-capability) (`L1-CT` `pairing-capability` on `arkworks` and Phase 3a `crates.io` OSI-licensed `chaintorrent-halo2curves` via `package = "..."`, retiring root `[patch.crates-io]` `halo2curves` `gt-accessor` `Retired 2027-01-01`)
- **Consumed by:** `concrete-proof-dual-lnp22-schnorr-bls12-381/concrete`, `concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (pure-PQ `concrete-proof-lnp22-ve-{cat5,cat3}` carries zero `pairing-capability` dependency)

### Import: hash-to-scalar-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: hash-to-scalar-capability](./foundation-and-core-primitives.md#export-hash-to-scalar-capability)
- **Consumed by:** `concrete-proof-dual-lnp22-schnorr-bls12-381/concrete` (`cshake256_scalar` `S32`), `concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (`keccak256_scalar`; zero `hash-to-scalar-capability` dependency on `concrete-proof-lnp22-ve-{cat5,cat3}`)

### Import: pairing-protocol-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-protocol-capability](./foundation-and-core-primitives.md#export-pairing-protocol-capability)
- **Consumed by:** `concrete-proof-dual-lnp22-schnorr-bls12-381/concrete`, `concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (zero `pairing-protocol-capability` dependency on `concrete-proof-lnp22-ve-{cat5,cat3}`)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

### Import: proof-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof-port](./cryptographic-delivery-families.md#export-proof-port)
- **Consumed by:** All seven `concrete-proof-*` packages in this subgroup

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `concrete-proof-lnp22-ve-cat5/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [proof-port](#import-proof-port) | CR-09 strict zero-setting configuration refusal |
| `concrete-proof-lnp22-ve-cat5/declaration` | Concrete (`L1-CT`): static declaration for Category 5 `DeliveryProofIdentifier::Lnp22VeCat5` (`OneStepUnchainedEn`, exact `c_bar = 1` `X29`, `0` outer `FS[Π^t]` `X31`, inner `entropy`/`hashing`/`chain-forms`/`kem`/`envelope`, 0 `pairing` dep) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-proof-lnp22-ve-cat5/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08, X29, X31 Category 5 `LNP22` declaration |
| `concrete-proof-lnp22-ve-cat5/error` | Concrete (`L1-CT`): `Lnp22VeCat5Error` preserving inner collaborator errors and unconsumed `ReissueWitnessProduct`/`WrapCoinsProduct` | `concrete-proof-lnp22-ve-cat5/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01, CD-02, X29, X31 inner error fidelity and single-use recovery |
| `concrete-proof-lnp22-ve-cat5/concrete` | Concrete (`L1-CT`): `IDeliveryProofPort` wrapping `L0` `ct-lattice-verify` (`0x0A` `lnp22_ve_verifier`) + `L1-CT` `ct-lattice-prover` (`lnp22_ve_prover`: `E77` `c_bar = 1` + `E84` 4-round 512-bit QROM FS `E_n`, 0 `pairing` dep); declares `bench.rs` | `concrete-proof-lnp22-ve-cat5/settings`, `concrete-proof-lnp22-ve-cat5/declaration`, `concrete-proof-lnp22-ve-cat5/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08, X29, X31, E93 Category 5 `LNP22` proof conformance and microbenchmark |
| `concrete-proof-lnp22-ve-cat3/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [proof-port](#import-proof-port) | CR-09 strict zero-setting configuration refusal |
| `concrete-proof-lnp22-ve-cat3/declaration` | Concrete (`L1-CT`): static declaration for Category 3 `DeliveryProofIdentifier::Lnp22VeCat3` (`OneStepUnchainedEn`, exact `c_bar = 1` `X29`, `0` outer `FS[Π^t]` `X31`, inner `entropy`/`hashing`/`chain-forms`/`kem`/`envelope`, 0 `pairing` dep) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-proof-lnp22-ve-cat3/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08, X29, X31 Category 3 `LNP22` declaration |
| `concrete-proof-lnp22-ve-cat3/error` | Concrete (`L1-CT`): `Lnp22VeCat3Error` preserving inner collaborator errors and unconsumed `ReissueWitnessProduct`/`WrapCoinsProduct` | `concrete-proof-lnp22-ve-cat3/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01, CD-02, X29, X31 inner error fidelity and single-use recovery |
| `concrete-proof-lnp22-ve-cat3/concrete` | Concrete (`L1-CT`): `IDeliveryProofPort` wrapping `L0` `ct-lattice-verify` (`0x0A` `lnp22_ve_verifier`) + `L1-CT` `ct-lattice-prover` (`lnp22_ve_prover`: `E77` `c_bar = 1` + `E84` 4-round 512-bit QROM FS `E_n`, 0 `pairing` dep); declares `bench.rs` | `concrete-proof-lnp22-ve-cat3/settings`, `concrete-proof-lnp22-ve-cat3/declaration`, `concrete-proof-lnp22-ve-cat3/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08, X29, X31, E93 Category 3 `LNP22` proof conformance and microbenchmark |
| `concrete-proof-dual-lnp22-schnorr-bls12-381/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [proof-port](#import-proof-port) | CR-09, S32 strict zero-setting configuration refusal |
| `concrete-proof-dual-lnp22-schnorr-bls12-381/declaration` | Concrete (`L1-CT`): static declaration for `Alternative D` `DeliveryProofIdentifier::DualLnp22SchnorrBls12_381` (`ConjunctiveHybridSharedT3Context`, `CD-08` entitlement grant refusal, inner `entropy`/`hashing`/`chain-forms`/`kem`/`envelope`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-proof-dual-lnp22-schnorr-bls12-381/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08, S32, X29, X31 `Alternative D` conjunctive proof declaration |
| `concrete-proof-dual-lnp22-schnorr-bls12-381/error` | Concrete (`L1-CT`): `DualLnp22SchnorrError` preserving inner collaborator errors and unconsumed `ReissueWitnessProduct`/`WrapCoinsProduct` | `concrete-proof-dual-lnp22-schnorr-bls12-381/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01, CD-02, S32, X29, X31 conjunctive proof error and single-use recovery |
| `concrete-proof-dual-lnp22-schnorr-bls12-381/concrete` | See [concrete-proof-dual-lnp22-schnorr-bls12-381/concrete ownership](#concrete-proof-dual-lnp22-schnorr-bls12-381concrete-ownership) below | See [concrete-proof-dual-lnp22-schnorr-bls12-381/concrete ownership](#concrete-proof-dual-lnp22-schnorr-bls12-381concrete-ownership) below | CR-09, CD-01 to CD-03, CD-08, S32, X29, X31, E93 conjunctive `Alternative D` proof conformance |
| `concrete-proof-schnorr-bls12-381-arkworks/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [proof-port](#import-proof-port) | CR-09 strict zero-setting configuration refusal |
| `concrete-proof-schnorr-bls12-381-arkworks/declaration` | Concrete (`L1-CT`): static declaration for `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` (`PreviousEnvelopeEoChainedTransfer`, `Keccak256`/`Bls12_381CfrgEip2537`, inner `entropy`/`hashing`/`chain-forms`/`kem`/`envelope`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-proof-schnorr-bls12-381-arkworks/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08 `BLS12-381` `arkworks` Schnorr declaration |
| `concrete-proof-schnorr-bls12-381-arkworks/error` | Concrete (`L1-CT`): `SchnorrBls12_381ArkworksError` preserving inner collaborator errors and unconsumed `ReissueWitnessProduct`/`WrapCoinsProduct` | `concrete-proof-schnorr-bls12-381-arkworks/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01, CD-02 inner error fidelity and single-use recovery |
| `concrete-proof-schnorr-bls12-381-arkworks/concrete` | Concrete (`L1-CT`): `IDeliveryProofPort` over `schnorr_{prover,verifier}`, `bls12_381_arkworks`, and `keccak256_scalar` (`G2DirectMsm`, 0 `ct-lattice-verify`/`ct-lattice-prover` dep); declares `bench.rs` | `concrete-proof-schnorr-bls12-381-arkworks/{settings,declaration,error}` + shared classical Schnorr imports in [classical Schnorr concrete imports](#classical-schnorr-concrete-imports) | CR-09, CD-01 to CD-03, CD-08, E93 `BLS12-381` `arkworks` Schnorr conformance |
| `concrete-proof-schnorr-bls12-381-halo2curves/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [proof-port](#import-proof-port) | CR-09 strict zero-setting configuration refusal |
| `concrete-proof-schnorr-bls12-381-halo2curves/declaration` | Concrete (`L1-CT`): static declaration for `DeliveryProofIdentifier::SchnorrBls12_381Halo2curves` (`PreviousEnvelopeEoChainedTransfer`, `Keccak256`/`Bls12_381CfrgEip2537`, inner `entropy`/`hashing`/`chain-forms`/`kem`/`envelope`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-proof-schnorr-bls12-381-halo2curves/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08 `BLS12-381` `halo2curves` Schnorr declaration |
| `concrete-proof-schnorr-bls12-381-halo2curves/error` | Concrete (`L1-CT`): `SchnorrBls12_381Halo2curvesError` preserving inner collaborator errors and unconsumed `ReissueWitnessProduct`/`WrapCoinsProduct` | `concrete-proof-schnorr-bls12-381-halo2curves/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01, CD-02 inner error fidelity and single-use recovery |
| `concrete-proof-schnorr-bls12-381-halo2curves/concrete` | Concrete (`L1-CT`): `IDeliveryProofPort` over `schnorr_{prover,verifier}`, `bls12_381_halo2curves` (Phase 3a `crates.io` `chaintorrent-halo2curves` via `package = "..."`), and `keccak256_scalar` (`G2DirectMsm`, 0 `ct-lattice-verify`/`ct-lattice-prover` dep); declares `bench.rs` | `concrete-proof-schnorr-bls12-381-halo2curves/{settings,declaration,error}` + shared classical Schnorr imports in [classical Schnorr concrete imports](#classical-schnorr-concrete-imports) | CR-09, CD-01 to CD-03, CD-08, E93 `BLS12-381` `halo2curves` Schnorr conformance |
| `concrete-proof-schnorr-bn254-arkworks/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [proof-port](#import-proof-port) | CR-09 strict zero-setting configuration refusal |
| `concrete-proof-schnorr-bn254-arkworks/declaration` | Concrete (`L1-CT`): static declaration for `DeliveryProofIdentifier::SchnorrBn254Arkworks` (`PreviousEnvelopeEoChainedTransfer`, `Keccak256`/`Bn254Eip197`, inner `entropy`/`hashing`/`chain-forms`/`kem`/`envelope`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-proof-schnorr-bn254-arkworks/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08 `BN254` `arkworks` Schnorr declaration |
| `concrete-proof-schnorr-bn254-arkworks/error` | Concrete (`L1-CT`): `SchnorrBn254ArkworksError` preserving inner collaborator errors and unconsumed `ReissueWitnessProduct`/`WrapCoinsProduct` | `concrete-proof-schnorr-bn254-arkworks/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01, CD-02 inner error fidelity and single-use recovery |
| `concrete-proof-schnorr-bn254-arkworks/concrete` | Concrete (`L1-CT`): `IDeliveryProofPort` over `schnorr_{prover,verifier}`, `bn254_arkworks`, and `keccak256_scalar` (`Bn254HashWeightedPairing`, 0 `ct-lattice-verify`/`ct-lattice-prover` dep); declares `bench.rs` | `concrete-proof-schnorr-bn254-arkworks/{settings,declaration,error}` + shared classical Schnorr imports in [classical Schnorr concrete imports](#classical-schnorr-concrete-imports) | CR-09, CD-01 to CD-03, CD-08, E93 `BN254` `arkworks` Schnorr conformance |
| `concrete-proof-schnorr-bn254-halo2curves/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [proof-port](#import-proof-port) | CR-09 strict zero-setting configuration refusal |
| `concrete-proof-schnorr-bn254-halo2curves/declaration` | Concrete (`L1-CT`): static declaration for `DeliveryProofIdentifier::SchnorrBn254Halo2curves` (`PreviousEnvelopeEoChainedTransfer`, `Keccak256`/`Bn254Eip197`, inner `entropy`/`hashing`/`chain-forms`/`kem`/`envelope`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-proof-schnorr-bn254-halo2curves/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01 to CD-03, CD-08 `BN254` `halo2curves` Schnorr declaration |
| `concrete-proof-schnorr-bn254-halo2curves/error` | Concrete (`L1-CT`): `SchnorrBn254Halo2curvesError` preserving inner collaborator errors and unconsumed `ReissueWitnessProduct`/`WrapCoinsProduct` | `concrete-proof-schnorr-bn254-halo2curves/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), [proof-port](#import-proof-port) | CR-09, CD-01, CD-02 inner error fidelity and single-use recovery |
| `concrete-proof-schnorr-bn254-halo2curves/concrete` | Concrete (`L1-CT`): `IDeliveryProofPort` over `schnorr_{prover,verifier}`, `bn254_halo2curves` (Phase 3a `crates.io` `chaintorrent-halo2curves` via `package = "..."`), and `keccak256_scalar` (`Bn254HashWeightedPairing`, 0 `ct-lattice-verify`/`ct-lattice-prover` dep); declares `bench.rs` | `concrete-proof-schnorr-bn254-halo2curves/{settings,declaration,error}` + shared classical Schnorr imports in [classical Schnorr concrete imports](#classical-schnorr-concrete-imports) | CR-09, CD-01 to CD-03, CD-08, E93 `BN254` `halo2curves` Schnorr conformance |

#### classical Schnorr concrete imports

- Shared upstream imports across `concrete-proof-schnorr-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete`: [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [pairing-capability](#import-pairing-capability) (`L1-CT` `arkworks` & `chaintorrent-halo2curves`), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).

#### concrete-proof-dual-lnp22-schnorr-bls12-381/concrete ownership

- Local & upstream imports: `concrete-proof-dual-lnp22-schnorr-bls12-381/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [lattice-capability](#import-lattice-capability) (`L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover`), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [chain-forms-port](#import-chain-forms-port), [kem-port](#import-kem-port), [envelope-port](#import-envelope-port), and [proof-port](#import-proof-port).
- Thin `L1-CT` `Alternative D` (`DualModuleLweBls12_381`, `S32`) conjunctive `IDeliveryProofPort` concrete over `L0` `ct-lattice-verify` (`0x0A` `lnp22_ve_verifier`) + `L1-CT` `ct-lattice-prover` (`lnp22_ve_prover`), `pairing-protocol-capability/{schnorr_prover,schnorr_verifier}`, `pairing-capability/bls12_381_arkworks`, and `hash-to-scalar-capability/cshake256_scalar` binding `(E_C11a, π_C11a, E_C12, π_C12)` under one shared non-zero `bytes64` `T3` settlement context digest; declares `criterion` `bench.rs`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers (L0 ct-boundary-wrappers)"]
        u_pp["protocol-products (L0 ct-core-types + L1-CT chaintorrent-products)"]
        u_lat["lattice-capability (L0 ct-lattice-verify + L1-CT ct-lattice-prover)"]
        u_pair["pairing-capability (L1-CT arkworks & chaintorrent-halo2curves)"]
        u_h2s["hash-to-scalar-capability"]
        u_ppc["pairing-protocol-capability"]
        u_ent["entropy-port"]
        u_hash["hashing-port"]
        u_cf["chain-forms-port"]
        u_kem["kem-port"]
        u_env["envelope-port"]
        u_prf["proof-port"]
    end

    subgraph prf_lnp22["Pure-PQ Unchained LNP22 Delivery-Proof Concretes (0 pairing-capability)"]
        direction TB
        pl5_s["concrete-proof-lnp22-ve-cat5/settings"] --> pl5_d["concrete-proof-lnp22-ve-cat5/declaration"] --> pl5_e["concrete-proof-lnp22-ve-cat5/error"] --> pl5_c["concrete-proof-lnp22-ve-cat5/concrete"]
        pl3_s["concrete-proof-lnp22-ve-cat3/settings"] --> pl3_d["concrete-proof-lnp22-ve-cat3/declaration"] --> pl3_e["concrete-proof-lnp22-ve-cat3/error"] --> pl3_c["concrete-proof-lnp22-ve-cat3/concrete"]
    end

    subgraph prf_dual_sch["Alternative D Conjunctive & Classical Schnorr Delivery-Proof Concretes"]
        direction TB
        pdu_s["concrete-proof-dual-lnp22-schnorr-bls12-381/settings"] --> pdu_d["concrete-proof-dual-lnp22-schnorr-bls12-381/declaration"] --> pdu_e["concrete-proof-dual-lnp22-schnorr-bls12-381/error"] --> pdu_c["concrete-proof-dual-lnp22-schnorr-bls12-381/concrete"]
        pba_s["concrete-proof-schnorr-bls12-381-arkworks/settings"] --> pba_d["concrete-proof-schnorr-bls12-381-arkworks/declaration"] --> pba_e["concrete-proof-schnorr-bls12-381-arkworks/error"] --> pba_c["concrete-proof-schnorr-bls12-381-arkworks/concrete"]
        pbh_s["concrete-proof-schnorr-bls12-381-halo2curves/settings"] --> pbh_d["concrete-proof-schnorr-bls12-381-halo2curves/declaration"] --> pbh_e["concrete-proof-schnorr-bls12-381-halo2curves/error"] --> pbh_c["concrete-proof-schnorr-bls12-381-halo2curves/concrete"]
        pna_s["concrete-proof-schnorr-bn254-arkworks/settings"] --> pna_d["concrete-proof-schnorr-bn254-arkworks/declaration"] --> pna_e["concrete-proof-schnorr-bn254-arkworks/error"] --> pna_c["concrete-proof-schnorr-bn254-arkworks/concrete"]
        pnh_s["concrete-proof-schnorr-bn254-halo2curves/settings"] --> pnh_d["concrete-proof-schnorr-bn254-halo2curves/declaration"] --> pnh_e["concrete-proof-schnorr-bn254-halo2curves/error"] --> pnh_c["concrete-proof-schnorr-bn254-halo2curves/concrete"]
    end

    u_bw --> prf_lnp22
    u_pp --> prf_lnp22
    u_lat --> prf_lnp22
    u_ent --> prf_lnp22
    u_hash --> prf_lnp22
    u_cf --> prf_lnp22
    u_kem --> prf_lnp22
    u_env --> prf_lnp22
    u_prf --> prf_lnp22

    u_bw --> prf_dual_sch
    u_pp --> prf_dual_sch
    u_pair --> prf_dual_sch
    u_h2s --> prf_dual_sch
    u_ppc --> prf_dual_sch
    u_ent --> prf_dual_sch
    u_hash --> prf_dual_sch
    u_cf --> prf_dual_sch
    u_kem --> prf_dual_sch
    u_env --> prf_dual_sch
    u_prf --> prf_dual_sch
    u_lat --> pdu_c

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    prf_lnp22 --> d_wf
    prf_dual_sch --> d_wf
    prf_lnp22 --> d_shells
    prf_dual_sch --> d_shells
```

---

## Outbound Peer Connections

### Export: delivery-proof-concretes
- **Producers:** `concrete-proof-lnp22-ve-cat5/{settings,declaration,error,concrete}`, `concrete-proof-lnp22-ve-cat3/{settings,declaration,error,concrete}`, `concrete-proof-dual-lnp22-schnorr-bls12-381/{settings,declaration,error,concrete}`, `concrete-proof-schnorr-bls12-381-arkworks/{settings,declaration,error,concrete}`, `concrete-proof-schnorr-bls12-381-halo2curves/{settings,declaration,error,concrete}`, `concrete-proof-schnorr-bn254-arkworks/{settings,declaration,error,concrete}`, `concrete-proof-schnorr-bn254-halo2curves/{settings,declaration,error,concrete}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: delivery-proof-concretes](./workflows-and-composition.md#import-delivery-proof-concretes)
  - [shells-services-and-release.md — Import: delivery-proof-concretes](./shells-services-and-release.md#import-delivery-proof-concretes)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`28` internal nodes across `7` concrete packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel concrete seam into `lattice-and-dual-proof-concretes.md` (`concrete-proof-lnp22-ve-{cat5,cat3}`, `concrete-proof-dual-lnp22-schnorr-bls12-381`) and `classical-schnorr-proof-concretes.md` (`concrete-proof-schnorr-*`).

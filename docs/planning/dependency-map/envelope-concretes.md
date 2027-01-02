# Dependency Subgroup: Recipient, Alternative D & Q17g Pairwise Envelope Thin Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** All nine `L1-CT` `torrent-core` (`Rank 1`) thin per-identifier `IEnvelopePort` concrete packages implementing recipient bearer-credential delivery (`concrete-envelope-mlwe-{cat5,cat3}` wrapping `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, and `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` — where `*-halo2curves` consume `L1-CT` `pairing-capability` backed in Phase 3a by `crates.io` `chaintorrent-halo2curves` via `package = "..."`, retiring `[patch.crates-io]` `Retired 2027-01-01`) and `Q17g` pairwise reader-device pairing (`concrete-envelope-ml-kem-{1024,1024-p384}`, wired behind `envelope-port` at composition roots) from [cryptographic-delivery-families.md](./cryptographic-delivery-families.md).
All nine packages (`36` flat `<package>/<folder>` source-unit rows) are mapped at **source-unit** resolution (`settings` → `declaration` → `error` → `concrete` declaring `criterion` `bench.rs`), enforcing strict capability isolation (zero `pairing-capability` on pure-PQ and `P-384`-hybrid `ml-kem-1024-p384`; zero `ct-lattice-verify` / `ct-lattice-prover` and zero `hashing-port` on `ml-kem-{1024,1024-p384}`; zero `ct-lattice-verify` / `ct-lattice-prover` and zero `kdf-port` on classical `elgamal-*`) and zero production consumers outside composition roots.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers`, evolved from `boundary-wrappers`)
- **Consumed by:** All nine `concrete-envelope-*` packages in this subgroup

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` & `L1-CT` `chaintorrent-products` with outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` per Owner Ruling A1 and replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place; split from `protocol-products`)
- **Consumed by:** All nine `concrete-envelope-*` packages in this subgroup

### Import: lattice-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: lattice-capability](./foundation-and-core-primitives.md#export-lattice-capability) (`L0` `ct-lattice-verify` `0x09` `T1` short-key PoP verify + `L1-CT` `ct-lattice-prover` `mlwe_envelope_pop` keygen/prove/mask importing `L0` `ct-lattice-verify` directly; split from `lattice-capability`)
- **Consumed by:** `concrete-envelope-mlwe-{cat5,cat3}/concrete`, `concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete` (`concrete-envelope-ml-kem-{1024,1024-p384}` and `concrete-envelope-elgamal-*` carry zero `ct-lattice-verify` / `ct-lattice-prover` dependency)

### Import: pairing-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-capability](./foundation-and-core-primitives.md#export-pairing-capability) (`L1-CT` `pairing-capability` on `arkworks` and Phase 3a `crates.io` OSI-licensed `chaintorrent-halo2curves` via `package = "..."`, retiring root `[patch.crates-io]` `halo2curves` `gt-accessor` `Retired 2027-01-01`)
- **Consumed by:** `concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete`, `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (pure-PQ `mlwe-{cat5,cat3}`, `ml-kem-1024`, and `P-384`-hybrid `ml-kem-1024-p384` carry zero `pairing-capability` dependency)

### Import: hash-to-scalar-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: hash-to-scalar-capability](./foundation-and-core-primitives.md#export-hash-to-scalar-capability)
- **Consumed by:** `concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete` (`cshake256_scalar` `S32`), `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (`keccak256_scalar`)

### Import: pairing-protocol-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-protocol-capability](./foundation-and-core-primitives.md#export-pairing-protocol-capability)
- **Consumed by:** `concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete`, `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** All nine `concrete-envelope-*` packages in this subgroup

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `concrete-envelope-{mlwe-cat5,mlwe-cat3,dual-mlwe-elgamal-bls12-381}`, `concrete-envelope-elgamal-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` (`concrete-envelope-ml-kem-{1024,1024-p384}` carries zero `hashing-port` dependency)

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** `concrete-envelope-{mlwe-cat5,mlwe-cat3,ml-kem-1024,ml-kem-1024-p384,dual-mlwe-elgamal-bls12-381}` (classical `concrete-envelope-elgamal-*` carries zero `kdf-port` dependency)

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** All nine `concrete-envelope-*` packages in this subgroup

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `concrete-envelope-mlwe-cat5/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04 strict zero-setting configuration refusal |
| `concrete-envelope-mlwe-cat5/declaration` | Concrete (`L1-CT`): static declaration for Category 5 `Module-LWE` `EnvelopeIdentifier::MlweCat5` (`RecipientDelivery`, inner `entropy`/`hashing`/`kdf`, zero `pairing` dep) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-mlwe-cat5/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, LC-08 Category 5 `Module-LWE` recipient declaration |
| `concrete-envelope-mlwe-cat5/error` | Concrete (`L1-CT`): `MlweCat5EnvelopeError` preserving inner `EntropyError`/`HashingError`/`KdfError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-mlwe-cat5/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07 inner error fidelity and single-use recovery |
| `concrete-envelope-mlwe-cat5/concrete` | Concrete (`L1-CT`): `IEnvelopePort` wrapping `L0` `ct-lattice-verify` (`0x09` `T1` short-key PoP verify) + `L1-CT` `ct-lattice-prover` (`mlwe_envelope_pop`: `(seed_B, t_B)` keygen, `0x09` `T1` prove, stream mask/unmask, 0 `pairing` dep); declares `bench.rs` | `concrete-envelope-mlwe-cat5/settings`, `concrete-envelope-mlwe-cat5/declaration`, `concrete-envelope-mlwe-cat5/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, LC-08, E93 Category 5 `Module-LWE` envelope and `T1` PoP conformance |
| `concrete-envelope-mlwe-cat3/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04 strict zero-setting configuration refusal |
| `concrete-envelope-mlwe-cat3/declaration` | Concrete (`L1-CT`): static declaration for Category 3 `Module-LWE` `EnvelopeIdentifier::MlweCat3` (`RecipientDelivery`, inner `entropy`/`hashing`/`kdf`, zero `pairing` dep) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-mlwe-cat3/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, LC-08 Category 3 `Module-LWE` recipient declaration |
| `concrete-envelope-mlwe-cat3/error` | Concrete (`L1-CT`): `MlweCat3EnvelopeError` preserving inner `EntropyError`/`HashingError`/`KdfError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-mlwe-cat3/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07 inner error fidelity and single-use recovery |
| `concrete-envelope-mlwe-cat3/concrete` | Concrete (`L1-CT`): `IEnvelopePort` wrapping `L0` `ct-lattice-verify` (`0x09` `T1` short-key PoP verify) + `L1-CT` `ct-lattice-prover` (`mlwe_envelope_pop`: `(seed_B, t_B)` keygen, `0x09` `T1` prove, stream mask/unmask, 0 `pairing` dep); declares `bench.rs` | `concrete-envelope-mlwe-cat3/settings`, `concrete-envelope-mlwe-cat3/declaration`, `concrete-envelope-mlwe-cat3/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, LC-08, E93 Category 3 `Module-LWE` envelope and `T1` PoP conformance |
| `concrete-envelope-ml-kem-1024/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04, IW-05 strict zero-setting configuration refusal |
| `concrete-envelope-ml-kem-1024/declaration` | Concrete (`L1-CT`): static declaration for `Q17g` `0x0042` `EnvelopeIdentifier::MlKem1024` (`PairwiseDevicePairing`, `holder_seed` forbidden, `MemoryOnly` `dk_pair`, inner `entropy`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-ml-kem-1024/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, IW-05, X33 `Q17g` `0x0042` pairwise `ML-KEM-1024` declaration |
| `concrete-envelope-ml-kem-1024/error` | Concrete (`L1-CT`): `MlKem1024EnvelopeError` preserving inner `EntropyError`/`KdfError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-ml-kem-1024/declaration`, [entropy-port](#import-entropy-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, IW-05 pairwise error and single-use recovery |
| `concrete-envelope-ml-kem-1024/concrete` | Concrete (`L1-CT`): `IEnvelopePort` over private RustCrypto `ml-kem` (`FIPS 203` §7.2 `ek` check, hedged coin `m` `X33`, immediate `dk_pair`/`m` zeroization `IW-05`, 0 `ct-lattice-verify`/`ct-lattice-prover`/`pairing`/`hashing` dep); declares `bench.rs` | `concrete-envelope-ml-kem-1024/settings`, `concrete-envelope-ml-kem-1024/declaration`, `concrete-envelope-ml-kem-1024/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, IW-05, X33, E93 `Q17g` `0x0042` pairwise conformance and microbenchmark |
| `concrete-envelope-ml-kem-1024-p384/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04, IW-05 strict zero-setting configuration refusal |
| `concrete-envelope-ml-kem-1024-p384/declaration` | Concrete (`L1-CT`): static declaration for `Q17g` `0x0051` `EnvelopeIdentifier::MlKem1024P384` (`PairwiseDevicePairing`, `holder_seed` forbidden, `MemoryOnly` `dk_pair`, inner `entropy`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-ml-kem-1024-p384/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, IW-05, X33 `Q17g` `0x0051` hybrid pairwise declaration |
| `concrete-envelope-ml-kem-1024-p384/error` | Concrete (`L1-CT`): `MlKem1024P384EnvelopeError` preserving inner `EntropyError`/`KdfError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-ml-kem-1024-p384/declaration`, [entropy-port](#import-entropy-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, IW-05 hybrid pairwise error and single-use recovery |
| `concrete-envelope-ml-kem-1024-p384/concrete` | Concrete (`L1-CT`): `IEnvelopePort` over private `ml-kem` + `p384` (`FIPS 203` §7.2 `ek`, `KMAC256` `Q17gHybridKem` combiner, immediate `dk_pair`/`m` zeroization `IW-05`, 0 `ct-lattice-verify`/`ct-lattice-prover`/`pairing`/`hashing` dep); declares `bench.rs` | `concrete-envelope-ml-kem-1024-p384/settings`, `concrete-envelope-ml-kem-1024-p384/declaration`, `concrete-envelope-ml-kem-1024-p384/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, IW-05, X33, E93 `Q17g` `0x0051` hybrid pairwise conformance and microbenchmark |
| `concrete-envelope-dual-mlwe-elgamal-bls12-381/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04, S32 strict zero-setting configuration refusal |
| `concrete-envelope-dual-mlwe-elgamal-bls12-381/declaration` | Concrete (`L1-CT`): static declaration for `Alternative D` `EnvelopeIdentifier::DualMlweElgamalBls12_381` (`RecipientDelivery`, `AlternativeDDualEntitlement`, inner `entropy`/`hashing`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-dual-mlwe-elgamal-bls12-381/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, LC-08, S32 `Alternative D` dual-envelope declaration |
| `concrete-envelope-dual-mlwe-elgamal-bls12-381/error` | Concrete (`L1-CT`): `DualMlweElgamalError` preserving inner `EntropyError`/`HashingError`/`KdfError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-dual-mlwe-elgamal-bls12-381/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, S32 dual-envelope error and single-use recovery |
| `concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete` | See [concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete ownership](#concrete-envelope-dual-mlwe-elgamal-bls12-381concrete-ownership) below | See [concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete ownership](#concrete-envelope-dual-mlwe-elgamal-bls12-381concrete-ownership) below | CR-04, CR-07, LC-08, S32, E93 dual-envelope and dual-PoP conformance |
| `concrete-envelope-elgamal-bls12-381-arkworks/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04 strict zero-setting configuration refusal |
| `concrete-envelope-elgamal-bls12-381-arkworks/declaration` | Concrete (`L1-CT`): static declaration for `EnvelopeIdentifier::ElgamalBls12_381Arkworks` (`RecipientDelivery`, `Keccak256`/`Bls12_381CfrgEip2537`, inner `entropy`/`hashing`, 0 `kdf-port`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-elgamal-bls12-381-arkworks/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, LC-08 `BLS12-381` `arkworks` ElGamal declaration |
| `concrete-envelope-elgamal-bls12-381-arkworks/error` | Concrete (`L1-CT`): `ElgamalBls12_381ArkworksError` preserving inner `EntropyError`/`HashingError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-elgamal-bls12-381-arkworks/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, CR-07 inner error fidelity and single-use recovery |
| `concrete-envelope-elgamal-bls12-381-arkworks/concrete` | Concrete (`L1-CT`): `IEnvelopePort` over `elgamal_envelope`, `bls12_381_arkworks`, and `keccak256_scalar` (0 `ct-lattice-verify`/`ct-lattice-prover` & 0 `kdf-port` dep); declares `bench.rs` | `concrete-envelope-elgamal-bls12-381-arkworks/settings`, `concrete-envelope-elgamal-bls12-381-arkworks/declaration`, `concrete-envelope-elgamal-bls12-381-arkworks/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04@v2, CR-07@v2, LC-08@v2, E93@v2 `BLS12-381` `arkworks` ElGamal/PoP conformance |
| `concrete-envelope-elgamal-bls12-381-halo2curves/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04 strict zero-setting configuration refusal |
| `concrete-envelope-elgamal-bls12-381-halo2curves/declaration` | Concrete (`L1-CT`): static declaration for `EnvelopeIdentifier::ElgamalBls12_381Halo2curves` (`RecipientDelivery`, `Keccak256`/`Bls12_381CfrgEip2537`, inner `entropy`/`hashing`, 0 `kdf-port`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-elgamal-bls12-381-halo2curves/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, LC-08 `BLS12-381` `halo2curves` ElGamal declaration |
| `concrete-envelope-elgamal-bls12-381-halo2curves/error` | Concrete (`L1-CT`): `ElgamalBls12_381Halo2curvesError` preserving inner `EntropyError`/`HashingError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-elgamal-bls12-381-halo2curves/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, CR-07 inner error fidelity and single-use recovery |
| `concrete-envelope-elgamal-bls12-381-halo2curves/concrete` | Concrete (`L1-CT`): `IEnvelopePort` over `elgamal_envelope`, `bls12_381_halo2curves` (Phase 3a `crates.io` `chaintorrent-halo2curves` via `package = "..."`), and `keccak256_scalar` (0 `ct-lattice-verify`/`ct-lattice-prover` & 0 `kdf-port` dep); declares `bench.rs` | `concrete-envelope-elgamal-bls12-381-halo2curves/settings`, `concrete-envelope-elgamal-bls12-381-halo2curves/declaration`, `concrete-envelope-elgamal-bls12-381-halo2curves/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, LC-08, E93 `BLS12-381` `halo2curves` ElGamal/PoP conformance |
| `concrete-envelope-elgamal-bn254-arkworks/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04 strict zero-setting configuration refusal |
| `concrete-envelope-elgamal-bn254-arkworks/declaration` | Concrete (`L1-CT`): static declaration for `EnvelopeIdentifier::ElgamalBn254Arkworks` (`RecipientDelivery`, `Keccak256`/`Bn254Eip197`, inner `entropy`/`hashing`, 0 `kdf-port`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-elgamal-bn254-arkworks/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, LC-08 `BN254` `arkworks` ElGamal declaration |
| `concrete-envelope-elgamal-bn254-arkworks/error` | Concrete (`L1-CT`): `ElgamalBn254ArkworksError` preserving inner `EntropyError`/`HashingError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-elgamal-bn254-arkworks/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, CR-07 inner error fidelity and single-use recovery |
| `concrete-envelope-elgamal-bn254-arkworks/concrete` | Concrete (`L1-CT`): `IEnvelopePort` over `elgamal_envelope`, `bn254_arkworks`, and `keccak256_scalar` (0 `ct-lattice-verify`/`ct-lattice-prover` & 0 `kdf-port` dep); declares `bench.rs` | `concrete-envelope-elgamal-bn254-arkworks/settings`, `concrete-envelope-elgamal-bn254-arkworks/declaration`, `concrete-envelope-elgamal-bn254-arkworks/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, LC-08, E93 `BN254` `arkworks` ElGamal/PoP conformance |
| `concrete-envelope-elgamal-bn254-halo2curves/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [envelope-port](#import-envelope-port) | CR-04 strict zero-setting configuration refusal |
| `concrete-envelope-elgamal-bn254-halo2curves/declaration` | Concrete (`L1-CT`): static declaration for `EnvelopeIdentifier::ElgamalBn254Halo2curves` (`RecipientDelivery`, `Keccak256`/`Bn254Eip197`, inner `entropy`/`hashing`, 0 `kdf-port`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-envelope-elgamal-bn254-halo2curves/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, LC-08 `BN254` `halo2curves` ElGamal declaration |
| `concrete-envelope-elgamal-bn254-halo2curves/error` | Concrete (`L1-CT`): `ElgamalBn254Halo2curvesError` preserving inner `EntropyError`/`HashingError` and unconsumed `WrapCoinsProduct` | `concrete-envelope-elgamal-bn254-halo2curves/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, CR-07 inner error fidelity and single-use recovery |
| `concrete-envelope-elgamal-bn254-halo2curves/concrete` | Concrete (`L1-CT`): `IEnvelopePort` over `elgamal_envelope`, `bn254_halo2curves` (Phase 3a `crates.io` `chaintorrent-halo2curves` via `package = "..."`), and `keccak256_scalar` (0 `ct-lattice-verify`/`ct-lattice-prover` & 0 `kdf-port` dep); declares `bench.rs` | `concrete-envelope-elgamal-bn254-halo2curves/settings`, `concrete-envelope-elgamal-bn254-halo2curves/declaration`, `concrete-envelope-elgamal-bn254-halo2curves/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [envelope-port](#import-envelope-port) | CR-04, CR-07, LC-08, E93 `BN254` `halo2curves` ElGamal/PoP conformance |

#### concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete ownership

- Local & upstream imports: `concrete-envelope-dual-mlwe-elgamal-bls12-381/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers) (`L0` `ct-boundary-wrappers`), [protocol-products](#import-protocol-products) (`L0` `ct-core-types` + `L1-CT` `chaintorrent-products`), [lattice-capability](#import-lattice-capability) (`L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover`), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), and [envelope-port](#import-envelope-port).
- Concrete (`L1-CT`): `Alternative D` dual `IEnvelopePort` over `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover` (`mlwe_envelope_pop`), `elgamal_envelope`, `bls12_381_arkworks`, `cshake256_scalar`, and `kdf-port/call`; declares `bench.rs`.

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
        u_kdf["kdf-port"]
        u_env["envelope-port"]
    end

    subgraph env_mlwe["Pure-PQ Module-LWE Recipient Envelope Concretes (0 pairing-capability)"]
        direction TB
        em5_s["concrete-envelope-mlwe-cat5/settings"] --> em5_d["concrete-envelope-mlwe-cat5/declaration"] --> em5_e["concrete-envelope-mlwe-cat5/error"] --> em5_c["concrete-envelope-mlwe-cat5/concrete"]
        em3_s["concrete-envelope-mlwe-cat3/settings"] --> em3_d["concrete-envelope-mlwe-cat3/declaration"] --> em3_e["concrete-envelope-mlwe-cat3/error"] --> em3_c["concrete-envelope-mlwe-cat3/concrete"]
    end

    subgraph env_q17g["Q17g Pairwise ML-KEM Envelope Concretes (0 ct-lattice-verify / ct-lattice-prover / pairing / hashing dep)"]
        direction TB
        ekp_s["concrete-envelope-ml-kem-1024/settings"] --> ekp_d["concrete-envelope-ml-kem-1024/declaration"] --> ekp_e["concrete-envelope-ml-kem-1024/error"] --> ekp_c["concrete-envelope-ml-kem-1024/concrete"]
        ekh_s["concrete-envelope-ml-kem-1024-p384/settings"] --> ekh_d["concrete-envelope-ml-kem-1024-p384/declaration"] --> ekh_e["concrete-envelope-ml-kem-1024-p384/error"] --> ekh_c["concrete-envelope-ml-kem-1024-p384/concrete"]
    end

    subgraph env_dual_elg["Alternative D Dual (kdf-port) & Classical ElGamal Concretes (0 kdf-port)"]
        direction TB
        edu_s["concrete-envelope-dual-mlwe-elgamal-bls12-381/settings"] --> edu_d["concrete-envelope-dual-mlwe-elgamal-bls12-381/declaration"] --> edu_e["concrete-envelope-dual-mlwe-elgamal-bls12-381/error"] --> edu_c["concrete-envelope-dual-mlwe-elgamal-bls12-381/concrete"]
        eba_s["concrete-envelope-elgamal-bls12-381-arkworks/settings"] --> eba_d["concrete-envelope-elgamal-bls12-381-arkworks/declaration"] --> eba_e["concrete-envelope-elgamal-bls12-381-arkworks/error"] --> eba_c["concrete-envelope-elgamal-bls12-381-arkworks/concrete"]
        ebh_s["concrete-envelope-elgamal-bls12-381-halo2curves/settings"] --> ebh_d["concrete-envelope-elgamal-bls12-381-halo2curves/declaration"] --> ebh_e["concrete-envelope-elgamal-bls12-381-halo2curves/error"] --> ebh_c["concrete-envelope-elgamal-bls12-381-halo2curves/concrete"]
        ena_s["concrete-envelope-elgamal-bn254-arkworks/settings"] --> ena_d["concrete-envelope-elgamal-bn254-arkworks/declaration"] --> ena_e["concrete-envelope-elgamal-bn254-arkworks/error"] --> ena_c["concrete-envelope-elgamal-bn254-arkworks/concrete"]
        enh_s["concrete-envelope-elgamal-bn254-halo2curves/settings"] --> enh_d["concrete-envelope-elgamal-bn254-halo2curves/declaration"] --> enh_e["concrete-envelope-elgamal-bn254-halo2curves/error"] --> enh_c["concrete-envelope-elgamal-bn254-halo2curves/concrete"]
    end

    u_bw --> env_mlwe
    u_pp --> env_mlwe
    u_lat --> env_mlwe
    u_ent --> env_mlwe
    u_hash --> env_mlwe
    u_kdf --> env_mlwe
    u_env --> env_mlwe

    u_bw --> env_q17g
    u_pp --> env_q17g
    u_ent --> env_q17g
    u_kdf --> env_q17g
    u_env --> env_q17g

    u_bw --> env_dual_elg
    u_pp --> env_dual_elg
    u_pair --> env_dual_elg
    u_h2s --> env_dual_elg
    u_ppc --> env_dual_elg
    u_ent --> env_dual_elg
    u_hash --> env_dual_elg
    u_env --> env_dual_elg
    u_lat --> edu_c
    u_kdf --> edu_d

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    env_mlwe --> d_wf
    env_q17g --> d_wf
    env_dual_elg --> d_wf
    env_mlwe --> d_shells
    env_q17g --> d_shells
    env_dual_elg --> d_shells
```

---

## Outbound Peer Connections

### Export: envelope-concretes
- **Producers:** `concrete-envelope-mlwe-cat5/{settings,declaration,error,concrete}`, `concrete-envelope-mlwe-cat3/{settings,declaration,error,concrete}`, `concrete-envelope-ml-kem-1024/{settings,declaration,error,concrete}`, `concrete-envelope-ml-kem-1024-p384/{settings,declaration,error,concrete}`, `concrete-envelope-dual-mlwe-elgamal-bls12-381/{settings,declaration,error,concrete}`, `concrete-envelope-elgamal-bls12-381-arkworks/{settings,declaration,error,concrete}`, `concrete-envelope-elgamal-bls12-381-halo2curves/{settings,declaration,error,concrete}`, `concrete-envelope-elgamal-bn254-arkworks/{settings,declaration,error,concrete}`, `concrete-envelope-elgamal-bn254-halo2curves/{settings,declaration,error,concrete}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: envelope-concretes](./workflows-and-composition.md#import-envelope-concretes)
  - [shells-services-and-release.md — Import: envelope-concretes](./shells-services-and-release.md#import-envelope-concretes)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`36` internal nodes across `9` concrete packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel concrete seam into `pq-and-pairwise-envelope-concretes.md` (`concrete-envelope-mlwe-{cat5,cat3}`, `concrete-envelope-ml-kem-{1024,1024-p384}`) and `dual-and-elgamal-envelope-concretes.md` (`concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-envelope-elgamal-*`).

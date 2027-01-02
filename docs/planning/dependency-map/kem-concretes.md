# Dependency Subgroup: Category 3 PQ, Alternative D & Classical Credential-KEM Thin Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** `L1-CT` `torrent-core` (`Rank 1`) thin per-identifier concrete packages implementing the remaining six of seven selectable `IKemPort` members from [cryptographic-delivery-families.md](./cryptographic-delivery-families.md), alongside primary Category 5 `concrete-kem-c12-mp-cat5` in [cryptographic-and-process-concretes.md](./cryptographic-and-process-concretes.md).
Covers Category 3 pure-PQ `concrete-kem-c12-mp-cat3` wrapping `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover` with zero `pairing-capability` dependency, `Alternative D` dual-KEM combiner `concrete-kem-dual-c12-bls12-381`, and four per-curve/backend classical Boneh–Boyen concretes `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` with zero `ct-lattice-verify` / `ct-lattice-prover` dependency (where the `*-halo2curves` concretes consume `L1-CT` `pairing-capability` backed in Phase 3a by `crates.io` `chaintorrent-halo2curves` via `package = "..."`, retiring root `[patch.crates-io]` `halo2curves` `gt-accessor` `Retired 2027-01-01`).
All six packages (`24` flat `<package>/<folder>` source-unit rows) are mapped at **source-unit** resolution (`settings` → `declaration` → `error` → `concrete` declaring `criterion` `bench.rs`), carrying zero leaked algebraic types, zero production edges to sibling concretes or adapters, and zero production consumers outside composition roots.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers`, evolved from `boundary-wrappers`)
- **Consumed by:** All six `concrete-kem-*` packages in this subgroup

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` & `L1-CT` `chaintorrent-products` with outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` per Owner Ruling A1 and replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place; split from `protocol-products`)
- **Consumed by:** All six `concrete-kem-*` packages in this subgroup

### Import: lattice-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: lattice-capability](./foundation-and-core-primitives.md#export-lattice-capability) (`L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover` importing `L0` `ct-lattice-verify` directly; split from `lattice-capability`)
- **Consumed by:** `concrete-kem-c12-mp-cat3/concrete`, `concrete-kem-dual-c12-bls12-381/concrete` (classical `concrete-kem-bb1-*` packages carry zero `ct-lattice-verify` / `ct-lattice-prover` dependency)

### Import: pairing-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-capability](./foundation-and-core-primitives.md#export-pairing-capability) (`L1-CT` `pairing-capability` on `arkworks` and Phase 3a `crates.io` OSI-licensed `chaintorrent-halo2curves` via `package = "..."`, retiring root `[patch.crates-io]` `halo2curves` `gt-accessor` `Retired 2027-01-01`)
- **Consumed by:** `concrete-kem-dual-c12-bls12-381/concrete`, `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (pure-PQ `concrete-kem-c12-mp-cat3` carries zero `pairing-capability` dependency)

### Import: hash-to-scalar-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: hash-to-scalar-capability](./foundation-and-core-primitives.md#export-hash-to-scalar-capability)
- **Consumed by:** `concrete-kem-dual-c12-bls12-381/concrete` (`cshake256_scalar` wide reduction `S32`), `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (`keccak256_scalar`; zero `hash-to-scalar-capability` dependency on `concrete-kem-c12-mp-cat3`)

### Import: pairing-protocol-capability
- **Upstream source:** [foundation-and-core-primitives.md — Export: pairing-protocol-capability](./foundation-and-core-primitives.md#export-pairing-protocol-capability)
- **Consumed by:** `concrete-kem-dual-c12-bls12-381/concrete`, `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}/concrete` (zero `pairing-protocol-capability` dependency on `concrete-kem-c12-mp-cat3`)

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** All six `concrete-kem-*` packages in this subgroup

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** All six `concrete-kem-*` packages in this subgroup

### Import: kdf-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kdf-port](./cryptographic-delivery-families.md#export-kdf-port)
- **Consumed by:** All six `concrete-kem-*` packages in this subgroup

### Import: kem-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem-port](./cryptographic-delivery-families.md#export-kem-port)
- **Consumed by:** All six `concrete-kem-*` packages in this subgroup

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `concrete-kem-c12-mp-cat3/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kem-port](#import-kem-port) | CR-08 strict zero-setting configuration refusal |
| `concrete-kem-c12-mp-cat3/declaration` | Concrete (`L1-CT`): static declaration for Category 3 `[MP12]` `Module-LWE` `KemIdentifier::C12MpCat3` (`IdentityScope::Asset`, `O(1)` capsule `R01`, `∞`-hop `reissue` `R09`, inner `entropy`/`hashing`/`kdf`, zero `pairing` dep) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kem-c12-mp-cat3/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, R01, R09 Category 3 `C12-MP` asset-scope declaration |
| `concrete-kem-c12-mp-cat3/error` | Concrete (`L1-CT`): `C12MpCat3Error` preserving inner `EntropyError`, `HashingError`, and `KdfError` and single-use move recovery | `concrete-kem-c12-mp-cat3/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08 inner error fidelity and single-use recovery |
| `concrete-kem-c12-mp-cat3/concrete` | Concrete (`L1-CT`): pure-Rust Category 3 `C12-MP` `IKemPort` wrapping `L0` `ct-lattice-verify` (`ntt_ring`) + `L1-CT` `ct-lattice-prover` (`c12_mp_kem`: `T_0` `R_Z`-erased setup, `e_{rest}` `a_head`, 1D coset `reissue`, 0 B `FO` check, 0 `pairing` dep); declares `bench.rs` | `concrete-kem-c12-mp-cat3/settings`, `concrete-kem-c12-mp-cat3/declaration`, `concrete-kem-c12-mp-cat3/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09, E93 Category 3 `C12-MP` conformance and microbenchmark |
| `concrete-kem-dual-c12-bls12-381/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kem-port](#import-kem-port) | CR-08, S32 strict zero-setting configuration refusal |
| `concrete-kem-dual-c12-bls12-381/declaration` | Concrete (`L1-CT`): static declaration for `Alternative D` `KemIdentifier::DualC12Bls12_381` (`EntitlementOnly` refusing `CD-08` grants, `DualCombiner` `CShake256Wide`, inner `entropy`/`hashing`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kem-dual-c12-bls12-381/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, R01, R09, S32 `Alternative D` dual-KEM declaration |
| `concrete-kem-dual-c12-bls12-381/error` | Concrete (`L1-CT`): `DualC12Bls12_381Error` preserving inner `EntropyError`, `HashingError`, and `KdfError` and single-use move recovery | `concrete-kem-dual-c12-bls12-381/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, S32 dual-KEM error and single-use recovery |
| `concrete-kem-dual-c12-bls12-381/concrete` | Concrete (`L1-CT`): `Alternative D` `C11a` + `C12-MP` `KMAC256` dual-PRF `IKemPort` over `L0` `ct-lattice-verify` + `L1-CT` `ct-lattice-prover` (`c12_mp_kem`), `bb1_kem`, `bls12_381_arkworks`, `cshake256_scalar`, and `kdf-port/call`; declares `bench.rs` | `concrete-kem-dual-c12-bls12-381/settings`, `concrete-kem-dual-c12-bls12-381/declaration`, `concrete-kem-dual-c12-bls12-381/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [lattice-capability](#import-lattice-capability), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09, S32, E93 dual-KEM combiner conformance and microbenchmark |
| `concrete-kem-bb1-bls12-381-arkworks/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kem-port](#import-kem-port) | CR-08 strict zero-setting configuration refusal |
| `concrete-kem-bb1-bls12-381-arkworks/declaration` | Concrete (`L1-CT`): static declaration for `KemIdentifier::Bb1Bls12_381Arkworks` (`AssetAndEntitlement`, `Keccak256`/`Bls12_381CfrgEip2537`, inner `entropy`/`hashing`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kem-bb1-bls12-381-arkworks/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09 `BLS12-381` `arkworks` Boneh–Boyen declaration |
| `concrete-kem-bb1-bls12-381-arkworks/error` | Concrete (`L1-CT`): `Bb1Bls12_381ArkworksError` preserving inner `EntropyError`, `HashingError`, and `KdfError` and single-use move recovery | `concrete-kem-bb1-bls12-381-arkworks/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08 inner error fidelity and single-use recovery |
| `concrete-kem-bb1-bls12-381-arkworks/concrete` | Concrete (`L1-CT`): `IKemPort` over `pairing-protocol-capability/bb1_kem`, `pairing-capability/bls12_381_arkworks`, and `hash-to-scalar-capability/keccak256_scalar` (0 `ct-lattice-verify`/`ct-lattice-prover` dep); declares `bench.rs` | `concrete-kem-bb1-bls12-381-arkworks/settings`, `concrete-kem-bb1-bls12-381-arkworks/declaration`, `concrete-kem-bb1-bls12-381-arkworks/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09, E93 `BLS12-381` `arkworks` KEM conformance and microbenchmark |
| `concrete-kem-bb1-bls12-381-halo2curves/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kem-port](#import-kem-port) | CR-08 strict zero-setting configuration refusal |
| `concrete-kem-bb1-bls12-381-halo2curves/declaration` | Concrete (`L1-CT`): static declaration for `KemIdentifier::Bb1Bls12_381Halo2curves` (`AssetAndEntitlement`, `Keccak256`/`Bls12_381CfrgEip2537`, inner `entropy`/`hashing`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kem-bb1-bls12-381-halo2curves/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09 `BLS12-381` `halo2curves` Boneh–Boyen declaration |
| `concrete-kem-bb1-bls12-381-halo2curves/error` | Concrete (`L1-CT`): `Bb1Bls12_381Halo2curvesError` preserving inner `EntropyError`, `HashingError`, and `KdfError` and single-use move recovery | `concrete-kem-bb1-bls12-381-halo2curves/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08 inner error fidelity and single-use recovery |
| `concrete-kem-bb1-bls12-381-halo2curves/concrete` | Concrete (`L1-CT`): `IKemPort` over `bb1_kem`, `bls12_381_halo2curves` (`chaintorrent-halo2curves`, `package = "..."`), & `keccak256_scalar` (no lattice dep); `bench.rs` | `concrete-kem-bb1-bls12-381-halo2curves/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09, E93 `BLS12-381` `halo2curves` KEM conformance and microbenchmark |
| `concrete-kem-bb1-bn254-arkworks/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kem-port](#import-kem-port) | CR-08 strict zero-setting configuration refusal |
| `concrete-kem-bb1-bn254-arkworks/declaration` | Concrete (`L1-CT`): static declaration for `KemIdentifier::Bb1Bn254Arkworks` (`AssetAndEntitlement`, `Keccak256`/`Bn254Eip197`, inner `entropy`/`hashing`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kem-bb1-bn254-arkworks/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09 `BN254` `arkworks` Boneh–Boyen declaration |
| `concrete-kem-bb1-bn254-arkworks/error` | Concrete (`L1-CT`): `Bb1Bn254ArkworksError` preserving inner `EntropyError`, `HashingError`, and `KdfError` and single-use move recovery | `concrete-kem-bb1-bn254-arkworks/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08 inner error fidelity and single-use recovery |
| `concrete-kem-bb1-bn254-arkworks/concrete` | Concrete (`L1-CT`): `IKemPort` over `pairing-protocol-capability/bb1_kem`, `pairing-capability/bn254_arkworks`, and `hash-to-scalar-capability/keccak256_scalar` (0 `ct-lattice-verify`/`ct-lattice-prover` dep); declares `bench.rs` | `concrete-kem-bb1-bn254-arkworks/settings`, `concrete-kem-bb1-bn254-arkworks/declaration`, `concrete-kem-bb1-bn254-arkworks/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09, E93 `BN254` `arkworks` KEM conformance and microbenchmark |
| `concrete-kem-bb1-bn254-halo2curves/settings` | Concrete (`L1-CT`): zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [kem-port](#import-kem-port) | CR-08 strict zero-setting configuration refusal |
| `concrete-kem-bb1-bn254-halo2curves/declaration` | Concrete (`L1-CT`): static declaration for `KemIdentifier::Bb1Bn254Halo2curves` (`AssetAndEntitlement`, `Keccak256`/`Bn254Eip197`, inner `entropy`/`hashing`/`kdf`) over `L0` `ct-boundary-wrappers` and `L1-CT` `chaintorrent-products` | `concrete-kem-bb1-bn254-halo2curves/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09 `BN254` `halo2curves` Boneh–Boyen declaration |
| `concrete-kem-bb1-bn254-halo2curves/error` | Concrete (`L1-CT`): `Bb1Bn254Halo2curvesError` preserving inner `EntropyError`, `HashingError`, and `KdfError` and single-use move recovery | `concrete-kem-bb1-bn254-halo2curves/declaration`, [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08 inner error fidelity and single-use recovery |
| `concrete-kem-bb1-bn254-halo2curves/concrete` | Concrete (`L1-CT`): `IKemPort` over `bb1_kem`, `bn254_halo2curves` (`chaintorrent-halo2curves`, `package = "..."`), & `keccak256_scalar` (no lattice dep); `bench.rs` | `concrete-kem-bb1-bn254-halo2curves/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [pairing-capability](#import-pairing-capability), [hash-to-scalar-capability](#import-hash-to-scalar-capability), [pairing-protocol-capability](#import-pairing-protocol-capability), [entropy-port](#import-entropy-port), [hashing-port](#import-hashing-port), [kdf-port](#import-kdf-port), [kem-port](#import-kem-port) | CR-08, CD-08, EC-06, R01, R09, E93 `BN254` `halo2curves` KEM conformance and microbenchmark |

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
        u_kem["kem-port"]
    end

    subgraph kem_pq_dual["Category 3 Pure-PQ & Alternative D Dual KEM Concretes"]
        direction TB
        kc3_s["concrete-kem-c12-mp-cat3/settings"] --> kc3_d["concrete-kem-c12-mp-cat3/declaration"] --> kc3_e["concrete-kem-c12-mp-cat3/error"] --> kc3_c["concrete-kem-c12-mp-cat3/concrete"]
        kdu_s["concrete-kem-dual-c12-bls12-381/settings"] --> kdu_d["concrete-kem-dual-c12-bls12-381/declaration"] --> kdu_e["concrete-kem-dual-c12-bls12-381/error"] --> kdu_c["concrete-kem-dual-c12-bls12-381/concrete"]
    end

    subgraph kem_bb1["Classical Per-Curve/Backend Boneh-Boyen KEM Concretes (0 ct-lattice-verify / ct-lattice-prover)"]
        direction TB
        kba_s["concrete-kem-bb1-bls12-381-arkworks/settings"] --> kba_d["concrete-kem-bb1-bls12-381-arkworks/declaration"] --> kba_e["concrete-kem-bb1-bls12-381-arkworks/error"] --> kba_c["concrete-kem-bb1-bls12-381-arkworks/concrete"]
        kbh_s["concrete-kem-bb1-bls12-381-halo2curves/settings"] --> kbh_d["concrete-kem-bb1-bls12-381-halo2curves/declaration"] --> kbh_e["concrete-kem-bb1-bls12-381-halo2curves/error"] --> kbh_c["concrete-kem-bb1-bls12-381-halo2curves/concrete"]
        kna_s["concrete-kem-bb1-bn254-arkworks/settings"] --> kna_d["concrete-kem-bb1-bn254-arkworks/declaration"] --> kna_e["concrete-kem-bb1-bn254-arkworks/error"] --> kna_c["concrete-kem-bb1-bn254-arkworks/concrete"]
        knh_s["concrete-kem-bb1-bn254-halo2curves/settings"] --> knh_d["concrete-kem-bb1-bn254-halo2curves/declaration"] --> knh_e["concrete-kem-bb1-bn254-halo2curves/error"] --> knh_c["concrete-kem-bb1-bn254-halo2curves/concrete"]
    end

    u_bw --> kem_pq_dual
    u_pp --> kem_pq_dual
    u_ent --> kem_pq_dual
    u_hash --> kem_pq_dual
    u_kdf --> kem_pq_dual
    u_kem --> kem_pq_dual
    u_lat --> kc3_c
    u_lat --> kdu_c
    u_pair --> kdu_c
    u_h2s --> kdu_c
    u_ppc --> kdu_c

    u_bw --> kem_bb1
    u_pp --> kem_bb1
    u_pair --> kem_bb1
    u_h2s --> kem_bb1
    u_ppc --> kem_bb1
    u_ent --> kem_bb1
    u_hash --> kem_bb1
    u_kdf --> kem_bb1
    u_kem --> kem_bb1

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    kem_pq_dual --> d_wf
    kem_bb1 --> d_wf
    kem_pq_dual --> d_shells
    kem_bb1 --> d_shells
```

---

## Outbound Peer Connections

### Export: kem-concretes
- **Producers:** `concrete-kem-c12-mp-cat3/{settings,declaration,error,concrete}`, `concrete-kem-dual-c12-bls12-381/{settings,declaration,error,concrete}`, `concrete-kem-bb1-bls12-381-arkworks/{settings,declaration,error,concrete}`, `concrete-kem-bb1-bls12-381-halo2curves/{settings,declaration,error,concrete}`, `concrete-kem-bb1-bn254-arkworks/{settings,declaration,error,concrete}`, `concrete-kem-bb1-bn254-halo2curves/{settings,declaration,error,concrete}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: kem-concretes](./workflows-and-composition.md#import-kem-concretes)
  - [shells-services-and-release.md — Import: kem-concretes](./shells-services-and-release.md#import-kem-concretes)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`24` internal nodes across `6` concrete packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel concrete seam into `lattice-and-dual-kem-concretes.md` (`concrete-kem-c12-mp-cat3`, `concrete-kem-dual-c12-bls12-381`) and `pairing-bb1-kem-concretes.md` (`concrete-kem-bb1-*`).

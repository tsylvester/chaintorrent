# Dependency Subgroup: Foundation Wrappers, Protocol Products & Algebraic Capabilities

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Root shared-product wrappers (`boundary-wrappers`), canonical field and ABI codecs (`canonical-codec`), multi-family protocol boundary products (`protocol-products` defining closed bounded form descriptors, private canonical encodings, form encoders, receipt-decoder conformance checks, and `test-support` multi-sample seeded form builders plus shrinking malformed-encoding generators), and shared algebraic-capability packages (`pairing-capability`, `hash-to-scalar-capability`, and `pairing-protocol-capability`, declaring deterministic in-process `bench.rs` microbenchmarks on curve and scalar-hash folders). Mapped at flat `<package>/<folder>` **source-unit** resolution with zero process-boundary dependencies and zero upstream subgroup imports.

---

## Inbound Peer Connections

None (root subgroup).

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `boundary-wrappers/secret_wrapper` | Shared-product: zeroize-on-drop secret wrapper, keyed digest operation for idempotency fingerprinting without raw-byte exposure, form-descriptor-only `Debug`/`Display`, test-only constant-time equality | nothing | CR-07 secret-wrapper lifecycle, rendering safety, and digest fingerprinting |
| `boundary-wrappers/single_use_wrapper` | Shared-product: move-only `!Clone` single-use wrapper, borrow-only receipt decode, single `commit` consumption on durable store custody or non-irreversible output emission, test-only constant-time equality | `boundary-wrappers/secret_wrapper` | Single-use move-only boundary custody and pre-effect recovery |
| `boundary-wrappers/idempotency_primitives` | Shared-product: `StageIdempotencyKey` carrying issue time, monotonic `FencingToken`, `InputFingerprint`, and data-only settlement outcome-record envelope primitives | `boundary-wrappers/secret_wrapper` | XA-03 idempotency key, lease token, and data-only outcome primitives |
| `canonical-codec/field_frame` | Algebraic-capability: deterministic canonical field-count and per-index field-kind reader/writer over typed field descriptions with indexed form refusals | nothing | Canonical field-frame bounds and lowest-index kind refusal |
| `canonical-codec/evm_abi` | Algebraic-capability: 32-byte word EVM canonical ABI codec via `alloy` `sol` types (`FixedBytes20` encoded strictly as `bytes20`, `bytes64` as two-word slice) | `canonical-codec/field_frame` | EVM 32-byte word canonical ABI round trips and malformed-byte rejection |
| `canonical-codec/qrvm_abi` | Algebraic-capability: 64-byte word `Chain_PQ` `QRVM` canonical ABI codec for native `bytes64` words | `canonical-codec/field_frame` | `Chain_PQ` 64-byte word canonical ABI round trips and malformed-byte rejection |
| `protocol-products/deployment_identity` | Shared-product: `bytes64` deployment identity, compatibility-suite identifier, and `bytes64` parameter-set digest product wrappers, closed form descriptors, encoders, receipt decoders, and `test-support` form generators | `boundary-wrappers/secret_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `canonical-codec/qrvm_abi` | IC-05, IC-09 typed deployment, suite, and parameter-set product forms |
| `protocol-products/piece_geometry` | Shared-product: `GroupIndex`, piece size, piece-group size, and addressable extent alignment product wrappers, encoders, receipt decoders, and `test-support` form generators | `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `canonical-codec/qrvm_abi` | CR-01, CR-06 deterministic piece and piece-group geometry alignment |
| `protocol-products/merkle_commitment` | See [protocol-products/merkle_commitment ownership](#protocol-productsmerkle_commitment-ownership) below | `boundary-wrappers/secret_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `canonical-codec/qrvm_abi` | CR-02, EC-02, SW-04 64-byte Merkle root, outboard, slice, and challenge product forms |
| `protocol-products/key_commitment` | Shared-product: `uint16` `SignatureSchemeId` and `bytes64` handshake/`ML-DSA-87` `pq_key_commitment` product wrappers, closed form descriptors, encoders, receipt decoders, and `test-support` form generators | `protocol-products/deployment_identity`, `canonical-codec/evm_abi`, `canonical-codec/qrvm_abi` | S42, X33 scheme-tagged `bytes64` key-commitment product forms |
| `protocol-products/credential_products` | See [protocol-products/credential_products ownership](#protocol-productscredential_products-ownership) below | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `protocol-products/deployment_identity`, `protocol-products/piece_geometry` | CR-07, CR-08, CD-08 secret and single-use credential, capsule, and piece-group key forms |
| `protocol-products/delivery_statements` | See [protocol-products/delivery_statements ownership](#protocol-productsdelivery_statements-ownership) below | `protocol-products/credential_products`, `protocol-products/key_commitment`, `protocol-products/merkle_commitment` | CR-04, CR-09, LC-08, LC-13, PC-03, X33 possession, delivery, intent, and voucher product forms |
| `protocol-products/compatibility_suite` | Shared-product: immutable compatibility-statement and deployment hash-card product wrappers, closed form descriptors, encoders, receipt decoders, and `test-support` form generators | `protocol-products/deployment_identity`, `protocol-products/piece_geometry`, `protocol-products/merkle_commitment`, `protocol-products/key_commitment` | IC-05, IC-09, CR-06 compatibility-statement and hash-card form conformance |
| `pairing-capability/pairing_trait` | Algebraic-capability: `IPairingCapability` generic trait (`&self, params, payload` method signatures), curve/verifier-form/target-encoding identifiers, and subgroup-checked element bounds | `boundary-wrappers/secret_wrapper`, `canonical-codec/evm_abi` | CR-10 algebraic pairing capability surface below pairing concretes |
| `pairing-capability/bn254_arkworks` | Algebraic-capability: BN254 `IPairingCapability` implementation on `ark-bn254` with `EIP-196`/`197` encodings and exact `(p^12 - 1)/r` Miller-loop proof; declares `bench.rs` | `pairing-capability/pairing_trait` | CR-10, E93 BN254 `arkworks` exact pairing proof and curve microbenchmarks |
| `pairing-capability/bn254_halo2curves` | Algebraic-capability: BN254 `IPairingCapability` implementation on `halo2curves` with exact `(p^12 - 1)/r` target-group parity; declares `bench.rs` | `pairing-capability/pairing_trait` | CR-10, E93 BN254 `halo2curves` exact pairing parity and curve microbenchmarks |
| `pairing-capability/bls12_381_arkworks` | Algebraic-capability: BLS12-381 `IPairingCapability` implementation on `ark-bls12-381` with `EIP-2537` encodings, exact `(p^12 - 1)/r` exponentiation, and CFRG vectors; declares `bench.rs` | `pairing-capability/pairing_trait` | CR-10, E93 BLS12-381 `arkworks` CFRG proof and curve microbenchmarks |
| `pairing-capability/bls12_381_halo2curves` | Algebraic-capability: BLS12-381 `IPairingCapability` implementation on `halo2curves` with `EIP-2537` and CFRG vector parity; declares `bench.rs` | `pairing-capability/pairing_trait` | CR-10, E93 BLS12-381 `halo2curves` CFRG parity and curve microbenchmarks |
| `hash-to-scalar-capability/scalar_hash_trait` | Algebraic-capability: `IHashToScalarCapability` generic trait mapping domain-tagged bytes into a `params`-named scalar field modulus with zero `pairing` dependency | `canonical-codec/field_frame` | CR-08, CR-10 `params`-scoped scalar-field mapping trait |
| `hash-to-scalar-capability/keccak256_scalar` | Algebraic-capability: `keccak256` domain-tagged scalar-field mapping implementation over `IHashToScalarCapability`; declares `bench.rs` | `hash-to-scalar-capability/scalar_hash_trait` | CR-08, CR-10, CR-11 `keccak256` scalar-field mapping and microbenchmark |
| `pairing-protocol-capability/bb1_kem` | Algebraic-capability: generic depth-one Boneh–Boyen credential KEM arithmetic generic over `IPairingCapability` and `IHashToScalarCapability` | `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait`, `protocol-products/credential_products` | CR-08, CD-08 generic classical Boneh–Boyen KEM operations |
| `pairing-protocol-capability/elgamal_envelope` | Algebraic-capability: generic dual-secret pairing ElGamal recipient envelope and Schnorr proof-of-possession arithmetic generic over `IPairingCapability` and `IHashToScalarCapability` | `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait`, `protocol-products/delivery_statements` | CR-04, LC-08 generic classical pairing ElGamal and Schnorr PoP operations |
| `pairing-protocol-capability/schnorr_delivery` | Algebraic-capability: generic `E_o`-chained Schnorr Fiat–Shamir mint/transfer prover and dual-form reference verifier generic over `IPairingCapability` and `IHashToScalarCapability` | `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait`, `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope`, `protocol-products/delivery_statements` | CR-09, CD-01, CD-02 generic classical Schnorr delivery-proof operations |

#### protocol-products/merkle_commitment ownership

- Defines closed bounded form descriptors (`CT-MERKLE-512-4K-V1` `4 KiB`-leaf sponge tree with `Public`/`Keyed`/`Absent` disclosure modes and `BLAKE3`/`Bao` `1 KiB`-leaf classical ciphertext/sidecar tree), private canonical encodings, form encoders, and receipt-decoder conformance checks refusing all-zero roots.
- Exports multi-sample seeded form builders and shrinking malformed-encoding generators with persisted regression replay behind `test-support`.

#### protocol-products/credential_products ownership

- Defines closed bounded form descriptors (`C12-MP` asset-scope `Module-LWE`, `BonehBoyen` classical curve-parameterized entitlement/escrow-asset scope, and `Alternative D` dual-KEM combiner), private canonical encodings wrapped in `boundary-wrappers/{secret_wrapper,single_use_wrapper}`, form encoders, and borrow-decoding receipt decoders.
- Exports multi-sample seeded form builders and shrinking malformed-encoding generators with persisted regression replay behind `test-support`.

#### protocol-products/delivery_statements ownership

- Defines closed bounded form descriptors across `evm` (`bytes20` identity, EIP-712 typed intents) and `pq` (`bytes64` native identity, `ML-DSA-87` intents, `0x09` `T1` short-key PoP, `0x0A` 1-step unchained `E_n` `LNP22` delivery proofs) plus `CT-CLAIM-VOUCHER-V1` (`ML-DSA-87` and `Base` dual-signed vouchers spending explicit `VoucherNonce` `X33`).
- Owns private canonical encodings, form encoders, receipt-decoder conformance checks, and `test-support` multi-sample seeded form builders plus shrinking malformed-encoding generators so raw field lists never cross family boundaries.

---

## Dependencies

```mermaid
flowchart TB
    subgraph bw_pkg["boundary-wrappers (shared-product)"]
        direction TB
        bw_sec["boundary-wrappers/secret_wrapper"]
        bw_su["boundary-wrappers/single_use_wrapper"]
        bw_idem["boundary-wrappers/idempotency_primitives"]
        bw_sec --> bw_su
        bw_sec --> bw_idem
    end

    subgraph codec_pkg["canonical-codec (algebraic-capability)"]
        direction TB
        cc_frame["canonical-codec/field_frame"]
        cc_evm["canonical-codec/evm_abi"]
        cc_qrvm["canonical-codec/qrvm_abi"]
        cc_frame --> cc_evm
        cc_frame --> cc_qrvm
    end

    subgraph prod_pkg["protocol-products (shared-product)"]
        direction TB
        pp_dep["protocol-products/deployment_identity"]
        pp_geom["protocol-products/piece_geometry"]
        pp_merk["protocol-products/merkle_commitment"]
        pp_keyc["protocol-products/key_commitment"]
        pp_cred["protocol-products/credential_products"]
        pp_deliv["protocol-products/delivery_statements"]
        pp_suite["protocol-products/compatibility_suite"]
        pp_dep --> pp_keyc
        pp_dep --> pp_cred
        pp_geom --> pp_cred
        pp_cred --> pp_deliv
        pp_keyc --> pp_deliv
        pp_merk --> pp_deliv
        pp_dep --> pp_suite
        pp_geom --> pp_suite
        pp_merk --> pp_suite
        pp_keyc --> pp_suite
    end

    subgraph alg_pkg["pairing & scalar algebraic-capability packages"]
        direction TB
        pc_trait["pairing-capability/pairing_trait"]
        pc_bn_ark["pairing-capability/bn254_arkworks"]
        pc_bn_h2c["pairing-capability/bn254_halo2curves"]
        pc_bls_ark["pairing-capability/bls12_381_arkworks"]
        pc_bls_h2c["pairing-capability/bls12_381_halo2curves"]
        h2s_trait["hash-to-scalar-capability/scalar_hash_trait"]
        h2s_kec["hash-to-scalar-capability/keccak256_scalar"]
        ppc_bb1["pairing-protocol-capability/bb1_kem"]
        ppc_elg["pairing-protocol-capability/elgamal_envelope"]
        ppc_sch["pairing-protocol-capability/schnorr_delivery"]
        pc_trait --> pc_bn_ark
        pc_trait --> pc_bn_h2c
        pc_trait --> pc_bls_ark
        pc_trait --> pc_bls_h2c
        h2s_trait --> h2s_kec
        pc_trait --> ppc_bb1
        h2s_trait --> ppc_bb1
        pc_trait --> ppc_elg
        h2s_trait --> ppc_elg
        ppc_bb1 --> ppc_sch
        ppc_elg --> ppc_sch
    end

    bw_sec --> pp_dep
    bw_su --> pp_cred
    cc_evm --> pp_dep
    cc_qrvm --> pp_dep
    cc_evm --> pp_geom
    cc_qrvm --> pp_geom
    cc_evm --> pp_merk
    cc_qrvm --> pp_merk
    bw_sec --> pc_trait
    cc_evm --> pc_trait
    cc_frame --> h2s_trait
    pp_cred --> ppc_bb1
    pp_deliv --> ppc_elg

    subgraph downstream["Downstream Peer Consumers"]
        d_proc["process-and-custody-ports.md"]
        d_crypto["cryptographic-delivery-families.md"]
        d_ledg["ledger-and-swarm-ports.md"]
        d_hostp["host-and-stage-ports.md"]
        d_cconc["cryptographic-and-process-concretes.md"]
        d_swad["swarm-and-storage-adapters.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    bw_idem --> d_proc
    pp_suite --> d_proc
    bw_su --> d_crypto
    pp_suite --> d_crypto
    bw_idem --> d_ledg
    pp_suite --> d_ledg
    bw_idem --> d_hostp
    pp_suite --> d_hostp
    bw_idem --> d_cconc
    cc_qrvm --> d_cconc
    pp_suite --> d_cconc
    pc_bls_ark --> d_cconc
    h2s_kec --> d_cconc
    ppc_sch --> d_cconc
    bw_idem --> d_swad
    cc_qrvm --> d_swad
    pp_suite --> d_swad
    bw_idem --> d_hcad
    cc_qrvm --> d_hcad
    pp_suite --> d_hcad
    pc_bls_ark --> d_hcad
    bw_idem --> d_wf
    pp_suite --> d_wf
    bw_idem --> d_shells
    pp_suite --> d_shells
```

---

## Outbound Peer Connections

### Export: boundary-wrappers
- **Producers:** `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `boundary-wrappers/idempotency_primitives`
- **Downstream consumers:**
  - [process-and-custody-ports.md — Import: boundary-wrappers](./process-and-custody-ports.md#import-boundary-wrappers)
  - [cryptographic-delivery-families.md — Import: boundary-wrappers](./cryptographic-delivery-families.md#import-boundary-wrappers)
  - [ledger-and-swarm-ports.md — Import: boundary-wrappers](./ledger-and-swarm-ports.md#import-boundary-wrappers)
  - [host-and-stage-ports.md — Import: boundary-wrappers](./host-and-stage-ports.md#import-boundary-wrappers)
  - [cryptographic-and-process-concretes.md — Import: boundary-wrappers](./cryptographic-and-process-concretes.md#import-boundary-wrappers)
  - [swarm-and-storage-adapters.md — Import: boundary-wrappers](./swarm-and-storage-adapters.md#import-boundary-wrappers)
  - [host-custody-and-submission-adapters.md — Import: boundary-wrappers](./host-custody-and-submission-adapters.md#import-boundary-wrappers)
  - [workflows-and-composition.md — Import: boundary-wrappers](./workflows-and-composition.md#import-boundary-wrappers)
  - [shells-services-and-release.md — Import: boundary-wrappers](./shells-services-and-release.md#import-boundary-wrappers)

### Export: canonical-codec
- **Producers:** `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `canonical-codec/qrvm_abi`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: canonical-codec](./cryptographic-and-process-concretes.md#import-canonical-codec)
  - [swarm-and-storage-adapters.md — Import: canonical-codec](./swarm-and-storage-adapters.md#import-canonical-codec)
  - [host-custody-and-submission-adapters.md — Import: canonical-codec](./host-custody-and-submission-adapters.md#import-canonical-codec)

### Export: protocol-products
- **Producers:** `protocol-products/deployment_identity`, `protocol-products/piece_geometry`, `protocol-products/merkle_commitment`, `protocol-products/key_commitment`, `protocol-products/credential_products`, `protocol-products/delivery_statements`, `protocol-products/compatibility_suite`
- **Downstream consumers:**
  - [process-and-custody-ports.md — Import: protocol-products](./process-and-custody-ports.md#import-protocol-products)
  - [cryptographic-delivery-families.md — Import: protocol-products](./cryptographic-delivery-families.md#import-protocol-products)
  - [ledger-and-swarm-ports.md — Import: protocol-products](./ledger-and-swarm-ports.md#import-protocol-products)
  - [host-and-stage-ports.md — Import: protocol-products](./host-and-stage-ports.md#import-protocol-products)
  - [cryptographic-and-process-concretes.md — Import: protocol-products](./cryptographic-and-process-concretes.md#import-protocol-products)
  - [swarm-and-storage-adapters.md — Import: protocol-products](./swarm-and-storage-adapters.md#import-protocol-products)
  - [host-custody-and-submission-adapters.md — Import: protocol-products](./host-custody-and-submission-adapters.md#import-protocol-products)
  - [workflows-and-composition.md — Import: protocol-products](./workflows-and-composition.md#import-protocol-products)
  - [shells-services-and-release.md — Import: protocol-products](./shells-services-and-release.md#import-protocol-products)

### Export: pairing-capability
- **Producers:** `pairing-capability/pairing_trait`, `pairing-capability/bn254_arkworks`, `pairing-capability/bn254_halo2curves`, `pairing-capability/bls12_381_arkworks`, `pairing-capability/bls12_381_halo2curves`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: pairing-capability](./cryptographic-and-process-concretes.md#import-pairing-capability)
  - [host-custody-and-submission-adapters.md — Import: pairing-capability](./host-custody-and-submission-adapters.md#import-pairing-capability)

### Export: hash-to-scalar-capability
- **Producers:** `hash-to-scalar-capability/scalar_hash_trait`, `hash-to-scalar-capability/keccak256_scalar`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: hash-to-scalar-capability](./cryptographic-and-process-concretes.md#import-hash-to-scalar-capability)

### Export: pairing-protocol-capability
- **Producers:** `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope`, `pairing-protocol-capability/schnorr_delivery`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: pairing-protocol-capability](./cryptographic-and-process-concretes.md#import-pairing-protocol-capability)

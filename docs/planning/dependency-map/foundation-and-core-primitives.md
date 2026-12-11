# Dependency Subgroup: Foundation & Core Primitives

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Workspace root configuration and CI, secret and core 64-byte identifier domain types, and the foundational non-algebraic adapter families every downstream ring builds on: randomness (`adapters/random`), streaming Merkle commitments, raw `bytes64` digests, and `SHAKE256` XOF (`adapters/hashing`), canonical field and ABI encoding (`adapters/encoding`), keyed derivation (`adapters/kdf`), and digital signatures (`adapters/signature`). Mapped at **source-unit** resolution (one source file per row, 38 units).

---

## Inbound Peer Connections

None (root subgroup).

---

## Components

| Source unit | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `workspace/cargo` | See [workspace/cargo ownership](#workspacecargo-ownership) below | nothing | Root workspace configuration every downstream source unit builds within; build proof arrives with the first crate |
| `domain/secret` | Non-formattable, non-serializable secret wrapper with explicit cryptographic/custody accessor and `zeroize`-on-drop; creates `crates/domain` | `workspace/cargo` | CR-07 compile-time exclusion of secrets from logs; workspace lint rejection of `unsafe_code`, `unwrap_used`, `expect_used`, `panic`, and `as_conversions` |
| `random/os` | OS CSPRNG concrete; authors randomness byte-filling interface, member identifier, declaration, and family mock; creates `adapters/random`; pins `rand_core` and `getrandom` | `workspace/cargo` | CR-05 contract; pairwise distinct fixed-width draws and multi-byte entropy checks |
| `random/lookup_random_declaration` | Family declaration lookup returning a member's declaration without constructing the member | `random/os` | Declaration read with no concrete constructed |
| `random/admit_random_selection` | Family selection admission refusing any supplied settings document with the family's member-named error (no member has settable values) and returning the selection | `random/os`, `random/lookup_random_declaration` | Each declared member's selection returned; supplied settings refused naming the member |
| `random/factory` | Randomness factory constructing the admitted member, public crate surface, `RANDOM_SOURCE_KINDS` declared set (one spelling per member, no config text), and family integration test | `random/os`, `random/admit_random_selection` | CR-05: the single surface every production draw passes through |
| `workspace/ci` | `.github/workflows/rust.yml` (`cargo fmt --check`, `cargo check`, `cargo clippy`, unit/integration tests, `cargo-deny`, `cargo-audit` on Windows, macOS, Linux); other workflows authored by their first needing unit | `workspace/cargo` | XA-07 CI facilities; NF-M07; `deny.toml` enforced on all supported platforms |
| `domain/deployment_identity` | Registry-assigned `bytes64` deployment identity with fallible `try_new` invariant constructor | `domain/secret` | Deployment identity every derivation and object binds to |
| `domain/suite_identifier` | Compatibility-statement / suite identifier (`bytes64` / versioned code) with fallible `try_new` invariant constructor (`IC-05`, `IC-09`) | `domain/secret` | Suite identifier every derivation and hash-card binds to |
| `domain/parameter_set_identifier` | `bytes64` parameter-set digest identifier with fallible `try_new` invariant constructor | `domain/secret` | Parameter-set identifier every capsule and wrapping key binds to |
| `domain/group_index` | Piece-group index with fallible `try_new` bounds constructor | `domain/secret` | Group index every piece-group key binds to |
| `domain/piece_geometry` | Piece size, piece-group size, and addressable extent with fallible `try_new` alignment constructor | `domain/secret` | Geometry every derivation and cipher binds to |
| `hashing/ct_merkle_512_4k` | See [hashing/ct_merkle_512_4k ownership](#hashingct_merkle_512_4k-ownership) below | `workspace/cargo`, `domain/secret` | CR-02, CR-11 `CT-MERKLE-512-4K-V1`, Option C1 universal `asset_root`, raw `bytes64` digests, `SHAKE256`; EC-02; SW-04 |
| `hashing/blake3_bao` | Legacy classical `BLAKE3`/`Bao` (`1 KiB` leaf) concrete retained strictly for classical `Base` compatibility statements (`ciphertextRoot` & `sidecar.root` under Option C1); pins `blake3` 1.8.7 and `bao` 0.13.1 | `hashing/ct_merkle_512_4k`, `domain/secret` | CR-02, CR-11 legacy classical commitment parity |
| `hashing/lookup_hashing_declaration` | Hashing declaration lookup returning a member's declaration without construction | `hashing/ct_merkle_512_4k`, `hashing/blake3_bao` | Declaration read with no concrete constructed |
| `hashing/admit_hashing_selection` | Hashing selection admission refusing supplied settings (no settable values) and returning the member selection | `hashing/ct_merkle_512_4k`, `hashing/blake3_bao`, `hashing/lookup_hashing_declaration` | Each declared member's selection returned; supplied settings refused |
| `hashing/admit_hashing_composition` | Hashing composition admission comparing the member's declared commitment-scheme identifier against required `params` (Option C1) and returning `Incompatible` on mismatch | `hashing/lookup_hashing_declaration`, `hashing/admit_hashing_selection` | Hash-card commitment scheme compared before construction; mismatch refused as `Incompatible` |
| `hashing/factory` | Hashing factory calling composition admission before constructing the selected member, public crate surface, and family integration test | `hashing/ct_merkle_512_4k`, `hashing/blake3_bao`, `hashing/admit_hashing_composition` | Surface every 64-byte content root, raw `bytes64` digest, and `SHAKE256` XOF passes through |
| `encoding/canonical_field_reader` | See [encoding/canonical_field_reader ownership](#encodingcanonical_field_reader-ownership) below | `workspace/cargo` | Wrong field count refused before kind checks; wrong kind refused at lowest index; past-end read and form refusal carried with index |
| `encoding/abi` | See [encoding/abi ownership](#encodingabi-ownership) below | `encoding/canonical_field_reader`, `hashing/factory` | 64-byte root ABI vectors, EVM (`alloy`) & `64 B`-word `QRVM` ABI round trips, malformed-input rejection, and `FixedBytes20` as `bytes20` |
| `encoding/lookup_encoding_declaration` | Encoding declaration lookup returning a member's declaration without construction | `encoding/abi` | Declaration read with no concrete constructed |
| `encoding/admit_encoding_selection` | Encoding selection admission refusing supplied settings (no settable values) and returning the selection named by config or hash-card | `encoding/abi`, `encoding/lookup_encoding_declaration` | Each declared member's selection returned; supplied settings refused |
| `encoding/factory` | Encoding factory constructing the admitted member, public crate surface, and family integration test across factory, concrete, and canonical-field descriptions | `encoding/abi`, `encoding/admit_encoding_selection` | Generic surface every hashed, signed, stored, or cross-family field sequence passes through |
| `kdf/kmac256` | See [kdf/kmac256 ownership](#kdfkmac256-ownership) below | `encoding/factory` | CR-05, CR-11 Option H1 `NIST SP 800-185` `KMAC256` contract and CAVP/known-answer vectors |
| `kdf/blake3_keyed` | Legacy classical `BLAKE3` keyed-derivation concrete over caller-encoded contexts (`encoding/factory`), retained strictly for classical `Base` compatibility statements; pins `blake3` | `kdf/kmac256`, `encoding/factory` | CR-05, CR-11 legacy classical KDF parity |
| `kdf/lookup_kdf_declaration` | KDF declaration lookup returning a member's declaration without construction | `kdf/kmac256`, `kdf/blake3_keyed` | Declaration read with no concrete constructed |
| `kdf/admit_kdf_selection` | KDF selection admission refusing supplied settings (no settable values) and returning the member selection | `kdf/kmac256`, `kdf/blake3_keyed`, `kdf/lookup_kdf_declaration` | Each declared member's selection returned; supplied settings refused |
| `kdf/factory` | KDF factory constructing the admitted member, public crate surface, and family integration test | `kdf/kmac256`, `kdf/blake3_keyed`, `kdf/admit_kdf_selection` | Surface every off-chain key derivation (`KMAC256` Option H1 & `Alternative D` combiner) passes through |
| `signature/ml_dsa_87` | See [signature/ml_dsa_87 ownership](#signatureml_dsa_87-ownership) below | `encoding/factory`, `random/factory` | CR-03 NIST Category 5 primary target (`FIPS 204`) against ACVP & Wycheproof vectors |
| `signature/ml_dsa_65` | NIST Category 3 floor `FIPS 204` `ML-DSA-65` concrete under `SignatureCollaboratorSet::RandomSource`: seed keygen, hedged signing, `ctx ≤ 255 B` domain separation, and length-checked constructors over `fips204` | `signature/ml_dsa_87`, `random/factory` | CR-03 Category 3 floor lattice verification |
| `signature/composite_mldsa_p384` | `RFC 10073` `P-384`-paired composite floor concrete (`id-MLDSA87-ECDSA-P384-SHA512` `.49` & `.46`, `S40`) under `SignatureCollaboratorSet::RandomSource` with zero component-key reuse; pins `p384` and `sha2` | `signature/ml_dsa_87`, `random/factory` | CR-03, `S40` Category 5 `P-384` hybrid signature floor |
| `signature/ed25519` | Deterministic `Ed25519` concrete under `SignatureCollaboratorSet::None` with domain separation and complete-message binding for classical `Base` public-plaintext layers; pins `ed25519-dalek` | `signature/ml_dsa_87`, `encoding/factory` | CR-03 classical Ed25519 verification |
| `signature/secp256k1` | Deterministic `secp256k1` concrete via `alloy`/`k256` under `SignatureCollaboratorSet::None`, declaring recovery support for the classical `Base` chain layer only (`0` migration/rotation authority `X33`) | `signature/ml_dsa_87`, `encoding/factory` | CR-03, IW-07, LC-13 classical `Base` signature verification |
| `signature/lookup_signature_declaration` | Signature declaration lookup returning a member's declaration (`scheme_id: uint16`, `SignatureCollaboratorSet`, key/sig byte lengths, recovery) without construction | `signature/{ml_dsa_87,ml_dsa_65,composite_mldsa_p384,ed25519,secp256k1}` | Declaration read with no concrete constructed |
| `signature/admit_signature_selection` | Signature selection admission refusing supplied settings (no settable values) and returning the member selection | `signature/{ml_dsa_87,ml_dsa_65,composite_mldsa_p384,ed25519,secp256k1}`, `signature/lookup_signature_declaration` | Each declared member's selection returned; supplied settings refused |
| `signature/admit_signature_composition` | Signature composition admission comparing `scheme_id: uint16`, `declaration.collaborators == B::SET` (`SignatureCollaboratorSet`), layers served, lengths, and recovery against `params` (zero `chain-forms` dependency) | `signature/lookup_signature_declaration`, `signature/admit_signature_selection` | Scheme and collaborator bundle admitted before construction; mismatch refused as `Incompatible` |
| `signature/factory` | Signature factory dispatching `ISignatureCollaborators` (`None` / `RandomSource`) after composition admission, public crate surface, and cross-scheme/collaborator-mismatch integration test | `signature/{ml_dsa_87,ml_dsa_65,composite_mldsa_p384,ed25519,secp256k1}`, `signature/admit_signature_composition` | Surface every protocol, voucher, and account layer signs through |
| `domain/handshake_key_commitment` | `bytes64` commitment (`H_512("CT-KEY-COMMIT-V1" ‖ u16be(scheme_id) ‖ u32be(\|pk\|) ‖ pk)`) paired with `signature`'s `uint16` scheme id (covering handshake and Day-1 `ML-DSA-87` `pq_key_commitment`); fallible `try_new` refusing all-zero bytes | `signature/factory`, `hashing/factory` | `bytes64` scheme-tagged key commitments carried by attempt contexts, bindings, and `B_freeze` anchors (`S42`, `X33`) |

#### workspace/cargo ownership

- Virtual workspace `Cargo.toml` declaring glob members `crates/*`, `adapters/*`, and `apps/*`, workspace lint table, and `[patch.crates-io]` overlay pointing `librqbit` at branch `chaintorrent-overlay` in `https://github.com/tsylvester/rqbit` (tagged upstream release existing prior to bootstrap).
- `rust-toolchain.toml`, `deny.toml` (license allowlist and `allow-git` entry for the overlay repo), and `.gitignore`, each authored once and complete.

#### hashing/ct_merkle_512_4k ownership

- Pure-Rust `CT-MERKLE-512-4K-V1` concrete over `Keccak-f[1600]` (`sha3`/`tiny-keccak` `cSHAKE256-512` + `SHAKE256` XOF, `E93` `419.5 MiB/s` 1-core leaf hash): `4 KiB` leaves, `3.125%` outboard, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root verification, `Public`/`Keyed`/`Absent` disclosure modes, streaming/slice verification, random chunk challenges, and raw `bytes64` (`512`-bit) non-scalar digests.
- Authors the commitment/sponge interface, 64-byte root/outboard/path/chunk types (refusing all-zero roots; universal `CT-MERKLE-512-4K-V1` `Public` `asset_root` & local CAS key under Option C1), member and commitment-scheme identifiers with wire codes, declaration, and family mock; operates strictly over bytes with zero name-hashing operations (`PR-02`) and zero `encoding` dependency; creates `adapters/hashing`.

#### encoding/canonical_field_reader ownership

- Family-owned canonical field reader checking field-list count and per-index field kind against a description's `FIELDS`: `try_new`, `read_value`, per-kind readers, and `read_form` carrying form refusals with index in one shared error enum.
- Authors in `encoding/factory`: member identifier, versioned encoding identifier, canonical field-kind and `EncodingTypeName` identifiers with wire codes (including `bytes64`, `bytes32`, `bytes20`, `uint16`, `uint32`, `uint64`, `uint256`, `string`, and `bytes`), field list, canonical-field contract (carrying credential, envelope, and key field sequences across decoupled families), and mock builders; creates `adapters/encoding`.

#### encoding/abi ownership

- Canonical ABI concrete supporting both 32-byte EVM ABI via `alloy` `sol` types (`FixedBytes20` always `bytes20` and never `address`; `bytes64` as `bytes32[2]` / `64 B` slice) and 64-byte-word `QRVM` ABI (`Chain_PQ` native `bytes64` words), validating field lists through `encoding/canonical_field_reader`.
- Authors `IEncoderAdapter`, `IDecoderAdapter`, encoding types, declaration, and family mock; pins `alloy`; proves known-answer vectors and malformed-input rejections over 64-byte roots, lattice/pairing field sequences, and transcript widths.

#### kdf/kmac256 ownership

- `NIST SP 800-185` `KMAC256` canonical Option H1 KDF/PRF concrete (`sha3`/`tiny-keccak`, `E93` `2.96 µs`) over caller-encoded contexts (`encoding/factory`), freezing customization strings, serialization, and 512-bit/256-bit output lengths against NIST CAVP vectors for sidecar wrapping, `holder_seed` / publisher hierarchies, and `Alternative D` dual-PRF combining.
- Authors the KDF interface, member identifier, KDF value identifier with total spellings and wire codes, declaration, and family mock; creates `adapters/kdf`.

#### signature/ml_dsa_87 ownership

- NIST Category 5 primary target `FIPS 204` `ML-DSA-87` concrete (`2,592 B` pk, `4,627 B` sig) over pure-Rust `fips204` 0.5.0 (zero `unsafe`) under `SignatureCollaboratorSet::RandomSource`: seed keygen, hedged signing via `random/factory`, `ctx ≤ 255 B` domain separation (`ctx = ""` inside `RFC 9964` JOSE; `ctx = "chaintorrent.claim-voucher.v1"` for vouchers), and length-checked constructors.
- Authors `ISignatureAdapter` (`sign`, `isValidSignature` with zero address derivation), `SignatureCollaboratorSet` & `ISignatureCollaborators` (`None`, `RandomSource`), member identifier, `uint16`-mapped `scheme_id` exported via `provides`, declaration type, and family mock; creates `adapters/signature`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph workspace_and_domain["Workspace & Core Domain Identifiers"]
        direction TB
        f_ws["workspace/cargo"]
        f_ci["workspace/ci"]
        f_sec["domain/secret"]
        dom_dep["domain/deployment_identity"]
        dom_suite["domain/suite_identifier"]
        dom_pset["domain/parameter_set_identifier"]
        dom_group["domain/group_index"]
        dom_geom["domain/piece_geometry"]
        f_ws --> f_ci
        f_ws --> f_sec
        f_sec --> dom_dep
        f_sec --> dom_suite
        f_sec --> dom_pset
        f_sec --> dom_group
        f_sec --> dom_geom
    end

    subgraph random_family["adapters/random"]
        direction TB
        f_rand_os["random/os"]
        f_rand_look["random/lookup_random_declaration"]
        f_rand_sel["random/admit_random_selection"]
        f_rand["random/factory"]
        f_rand_os --> f_rand_look
        f_rand_look --> f_rand_sel
        f_rand_sel --> f_rand
    end

    subgraph hashing_family["adapters/hashing"]
        direction TB
        hashing_ct["hashing/ct_merkle_512_4k"]
        hashing_b3["hashing/blake3_bao"]
        hash_look["hashing/lookup_hashing_declaration"]
        hash_sel["hashing/admit_hashing_selection"]
        hash_comp["hashing/admit_hashing_composition"]
        hashing["hashing/factory"]
        hashing_ct --> hashing_b3 --> hash_look --> hash_sel --> hash_comp --> hashing
    end

    subgraph encoding_family["adapters/encoding"]
        direction TB
        f_reader["encoding/canonical_field_reader"]
        f_abi["encoding/abi"]
        enc_look["encoding/lookup_encoding_declaration"]
        enc_sel["encoding/admit_encoding_selection"]
        f_enc["encoding/factory"]
        f_reader --> f_abi --> enc_look --> enc_sel --> f_enc
    end

    subgraph kdf_family["adapters/kdf"]
        direction TB
        kdf_kmac["kdf/kmac256"]
        kdf_b3["kdf/blake3_keyed"]
        kdf_look["kdf/lookup_kdf_declaration"]
        kdf_sel["kdf/admit_kdf_selection"]
        kdf["kdf/factory"]
        kdf_kmac --> kdf_b3 --> kdf_look --> kdf_sel --> kdf
    end

    subgraph signature_family["adapters/signature & Key Commitments"]
        direction TB
        sig_mldsa87["signature/ml_dsa_87"]
        sig_others["signature/{ml_dsa_65,composite_mldsa_p384,ed25519,secp256k1}"]
        sig_look["signature/lookup_signature_declaration"]
        sig_sel["signature/admit_signature_selection"]
        sig_comp["signature/admit_signature_composition"]
        sig["signature/factory"]
        dom_hkc["domain/handshake_key_commitment"]
        sig_mldsa87 --> sig_others --> sig_look --> sig_sel --> sig_comp --> sig --> dom_hkc
    end

    f_ws --> f_rand_os
    f_ws --> hashing_ct
    f_sec --> hashing_ct
    f_ws --> f_reader
    hashing --> f_abi
    hashing --> dom_hkc
    f_enc --> kdf_kmac
    f_enc --> sig_mldsa87
    f_rand --> sig_mldsa87
    f_rand --> sig_others

    subgraph downstream["Downstream Peer Consumers"]
        d_crypto["cryptographic-delivery-families.md"]
        d_chain["chain-client-family.md"]
        d_hgen["harness-generators-and-verifiers.md"]
        d_hcfg["harness-config-and-runner.md"]
        d_contracts["contract-suites.md"]
        d_swarm["swarm-and-storage-adapters.md"]
        d_host["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    f_rand --> d_crypto
    hashing --> d_crypto
    f_enc --> d_crypto
    kdf --> d_crypto
    sig --> d_crypto
    dom_hkc --> d_chain
    hashing --> d_chain
    f_enc --> d_chain
    f_rand --> d_hgen
    hashing --> d_hgen
    f_enc --> d_hgen
    kdf --> d_hgen
    f_rand_sel --> d_hcfg
    hashing --> d_hcfg
    enc_sel --> d_hcfg
    kdf_sel --> d_hcfg
    f_ci --> d_contracts
    hashing --> d_swarm
    f_enc --> d_swarm
    f_rand --> d_host
    hashing --> d_host
    f_enc --> d_host
    kdf --> d_host
    sig --> d_host
    kdf --> d_wf
    sig --> d_wf
    hashing --> d_shells
    sig --> d_shells
```

---

## Outbound Peer Connections

### Export: workspace/cargo
- **Producer:** `workspace/cargo`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: workspace/cargo](./cryptographic-delivery-families.md#import-workspacecargo)
  - [harness-config-and-runner.md — Import: workspace/cargo](./harness-config-and-runner.md#import-workspacecargo)
  - [swarm-and-storage-adapters.md — Import: workspace/cargo](./swarm-and-storage-adapters.md#import-workspacecargo)

### Export: workspace/ci
- **Producer:** `workspace/ci`
- **Downstream consumers:**
  - [contract-suites.md — Import: workspace/ci](./contract-suites.md#import-workspaceci)

### Export: domain/secret
- **Producer:** `domain/secret`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: domain/secret](./cryptographic-delivery-families.md#import-domainsecret)
  - [harness-generators-and-verifiers.md — Import: domain/secret](./harness-generators-and-verifiers.md#import-domainsecret)

### Export: domain/deployment_identity
- **Producer:** `domain/deployment_identity`
- **Downstream consumers:**
  - [chain-client-family.md — Import: domain/deployment_identity](./chain-client-family.md#import-domaindeployment_identity)
  - [workflows-and-composition.md — Import: domain/deployment_identity](./workflows-and-composition.md#import-domaindeployment_identity)

### Export: domain/suite_identifier
- **Producer:** `domain/suite_identifier`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: domain/suite_identifier](./cryptographic-delivery-families.md#import-domainsuite_identifier)
  - [harness-generators-and-verifiers.md — Import: domain/suite_identifier](./harness-generators-and-verifiers.md#import-domainsuite_identifier)
  - [harness-config-and-runner.md — Import: domain/suite_identifier](./harness-config-and-runner.md#import-domainsuite_identifier)
  - [workflows-and-composition.md — Import: domain/suite_identifier](./workflows-and-composition.md#import-domainsuite_identifier)

### Export: domain/parameter_set_identifier
- **Producer:** `domain/parameter_set_identifier`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: domain/parameter_set_identifier](./cryptographic-delivery-families.md#import-domainparameter_set_identifier)
  - [harness-config-and-runner.md — Import: domain/parameter_set_identifier](./harness-config-and-runner.md#import-domainparameter_set_identifier)
  - [workflows-and-composition.md — Import: domain/parameter_set_identifier](./workflows-and-composition.md#import-domainparameter_set_identifier)

### Export: domain/group_index
- **Producer:** `domain/group_index`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: domain/group_index](./workflows-and-composition.md#import-domaingroup_index)

### Export: domain/piece_geometry
- **Producer:** `domain/piece_geometry`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: domain/piece_geometry](./workflows-and-composition.md#import-domainpiece_geometry)

### Export: domain/handshake_key_commitment
- **Producer:** `domain/handshake_key_commitment`
- **Downstream consumers:**
  - [chain-client-family.md — Import: domain/handshake_key_commitment](./chain-client-family.md#import-domainhandshake_key_commitment)

### Export: random/admit_random_selection
- **Producer:** `random/admit_random_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: random/admit_random_selection](./harness-config-and-runner.md#import-randomadmit_random_selection)

### Export: random/factory
- **Producer:** `random/factory`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: random/factory](./cryptographic-delivery-families.md#import-randomfactory)
  - [harness-generators-and-verifiers.md — Import: random/factory](./harness-generators-and-verifiers.md#import-randomfactory)
  - [harness-config-and-runner.md — Import: random/factory](./harness-config-and-runner.md#import-randomfactory)
  - [host-custody-and-submission-adapters.md — Import: random/factory](./host-custody-and-submission-adapters.md#import-randomfactory)
  - [workflows-and-composition.md — Import: random/factory](./workflows-and-composition.md#import-randomfactory)

### Export: hashing/lookup_hashing_declaration
- **Producer:** `hashing/lookup_hashing_declaration`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: hashing/lookup_hashing_declaration](./harness-config-and-runner.md#import-hashinglookup_hashing_declaration)
  - [workflows-and-composition.md — Import: hashing/lookup_hashing_declaration](./workflows-and-composition.md#import-hashinglookup_hashing_declaration)

### Export: hashing/factory
- **Producer:** `hashing/factory`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: hashing/factory](./cryptographic-delivery-families.md#import-hashingfactory)
  - [chain-client-family.md — Import: hashing/factory](./chain-client-family.md#import-hashingfactory)
  - [harness-generators-and-verifiers.md — Import: hashing/factory](./harness-generators-and-verifiers.md#import-hashingfactory)
  - [harness-config-and-runner.md — Import: hashing/factory](./harness-config-and-runner.md#import-hashingfactory)
  - [swarm-and-storage-adapters.md — Import: hashing/factory](./swarm-and-storage-adapters.md#import-hashingfactory)
  - [host-custody-and-submission-adapters.md — Import: hashing/factory](./host-custody-and-submission-adapters.md#import-hashingfactory)
  - [workflows-and-composition.md — Import: hashing/factory](./workflows-and-composition.md#import-hashingfactory)
  - [shells-services-and-release.md — Import: hashing/factory](./shells-services-and-release.md#import-hashingfactory)

### Export: encoding/lookup_encoding_declaration
- **Producer:** `encoding/lookup_encoding_declaration`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: encoding/lookup_encoding_declaration](./cryptographic-delivery-families.md#import-encodinglookup_encoding_declaration)
  - [harness-generators-and-verifiers.md — Import: encoding/lookup_encoding_declaration](./harness-generators-and-verifiers.md#import-encodinglookup_encoding_declaration)
  - [harness-config-and-runner.md — Import: encoding/lookup_encoding_declaration](./harness-config-and-runner.md#import-encodinglookup_encoding_declaration)
  - [workflows-and-composition.md — Import: encoding/lookup_encoding_declaration](./workflows-and-composition.md#import-encodinglookup_encoding_declaration)

### Export: encoding/admit_encoding_selection
- **Producer:** `encoding/admit_encoding_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: encoding/admit_encoding_selection](./harness-config-and-runner.md#import-encodingadmit_encoding_selection)
  - [workflows-and-composition.md — Import: encoding/admit_encoding_selection](./workflows-and-composition.md#import-encodingadmit_encoding_selection)

### Export: encoding/factory
- **Producer:** `encoding/factory`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: encoding/factory](./cryptographic-delivery-families.md#import-encodingfactory)
  - [chain-client-family.md — Import: encoding/factory](./chain-client-family.md#import-encodingfactory)
  - [harness-generators-and-verifiers.md — Import: encoding/factory](./harness-generators-and-verifiers.md#import-encodingfactory)
  - [harness-config-and-runner.md — Import: encoding/factory](./harness-config-and-runner.md#import-encodingfactory)
  - [swarm-and-storage-adapters.md — Import: encoding/factory](./swarm-and-storage-adapters.md#import-encodingfactory)
  - [host-custody-and-submission-adapters.md — Import: encoding/factory](./host-custody-and-submission-adapters.md#import-encodingfactory)
  - [workflows-and-composition.md — Import: encoding/factory](./workflows-and-composition.md#import-encodingfactory)

### Export: kdf/admit_kdf_selection
- **Producer:** `kdf/admit_kdf_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: kdf/admit_kdf_selection](./harness-config-and-runner.md#import-kdfadmit_kdf_selection)
  - [workflows-and-composition.md — Import: kdf/admit_kdf_selection](./workflows-and-composition.md#import-kdfadmit_kdf_selection)

### Export: kdf/factory
- **Producer:** `kdf/factory`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: kdf/factory](./cryptographic-delivery-families.md#import-kdffactory)
  - [harness-generators-and-verifiers.md — Import: kdf/factory](./harness-generators-and-verifiers.md#import-kdffactory)
  - [harness-config-and-runner.md — Import: kdf/factory](./harness-config-and-runner.md#import-kdffactory)
  - [host-custody-and-submission-adapters.md — Import: kdf/factory](./host-custody-and-submission-adapters.md#import-kdffactory)
  - [workflows-and-composition.md — Import: kdf/factory](./workflows-and-composition.md#import-kdffactory)

### Export: signature/factory
- **Producer:** `signature/factory`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: signature/factory](./cryptographic-delivery-families.md#import-signaturefactory)
  - [host-custody-and-submission-adapters.md — Import: signature/factory](./host-custody-and-submission-adapters.md#import-signaturefactory)
  - [workflows-and-composition.md — Import: signature/factory](./workflows-and-composition.md#import-signaturefactory)
  - [shells-services-and-release.md — Import: signature/factory](./shells-services-and-release.md#import-signaturefactory)

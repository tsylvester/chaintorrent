# Dependency Subgroup: Foundation & Core Primitives

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Workspace root configuration and CI, secret and core identifier domain types, and the foundational non-algebraic adapter families every downstream ring builds on: randomness (`adapters/random`), streaming Merkle commitments (`adapters/hashing`), canonical field and ABI encoding (`adapters/encoding`), keyed derivation (`adapters/kdf`), and digital signatures (`adapters/signature`). Mapped at **ticket** resolution (one source file per row).

---

## Inbound Peer Connections

None (root subgroup).

---

## Components

| Ticket | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `workspace/cargo` | See [workspace/cargo ownership](#workspacecargo-ownership) below | nothing | Root workspace configuration every later ticket builds within; build proof arrives with the first member |
| `domain/secret` | Non-formattable, non-serializable secret wrapper with explicit cryptographic/custody accessor and `zeroize`-on-drop; creates `crates/domain` | `workspace/cargo` | CR-07 compile-time exclusion of secrets from logs; workspace lint rejection of `unsafe_code`, `unwrap_used`, `expect_used`, `panic`, and `as_conversions` |
| `random/os` | OS CSPRNG concrete; authors randomness byte-filling interface, member identifier, declaration, and family mock; creates `adapters/random`; pins `rand_core` and `getrandom` | `workspace/cargo` | CR-05 contract; pairwise distinct fixed-width draws and multi-byte entropy checks (per-bootstrap independence proven at First Finder; publisher reproducibility at publish) |
| `random/lookup_random_declaration` | Family declaration lookup returning a member's declaration without constructing the member | `random/os` | Declaration read with no concrete constructed |
| `random/admit_random_selection` | Family selection admission refusing any supplied settings document with the family's member-named error (no member has settable values) and returning the selection | `random/os`, `random/lookup_random_declaration` | Each declared member's selection returned; supplied settings refused naming the member |
| `random/factory` | Randomness factory constructing the admitted member, public crate surface, `RANDOM_SOURCE_KINDS` declared set (one spelling per member, no config text), integration test, and foundation commit | `random/os`, `random/admit_random_selection` | CR-05: the single surface every production draw passes through |
| `workspace/ci` | `.github/workflows/rust.yml` (`cargo fmt --check`, `cargo check`, `cargo clippy`, unit/integration tests, `cargo-deny`, `cargo-audit` on Windows, macOS, Linux); other workflows authored by their first needing ticket | `workspace/cargo` | XA-07 CI facilities; NF-M07; `deny.toml` enforced on all supported platforms |
| `domain/deployment_identity` | Registry-assigned deployment identity with fallible `try_new` invariant constructor | `domain/secret` | Deployment identity every derivation and object binds to |
| `domain/suite_identifier` | Cryptographic suite identifier and version with fallible `try_new` invariant constructor | `domain/secret` | Suite identifier every derivation binds to |
| `domain/parameter_set_identifier` | Parameter-set identifier with fallible `try_new` invariant constructor | `domain/secret` | Parameter-set identifier every capsule and wrapping key binds to |
| `domain/group_index` | Piece-group index with fallible `try_new` bounds constructor | `domain/secret` | Group index every piece-group key binds to |
| `domain/piece_geometry` | Piece size, piece-group size, and addressable extent with fallible `try_new` alignment constructor | `domain/secret` | Geometry every derivation and cipher binds to |
| `hashing/blake3_bao` | See [hashing/blake3_bao ownership](#hashingblake3_bao-ownership) below | `workspace/cargo`, `domain/secret` | CR-02 contract, construction, verification, and challenges; EC-02; SW-04 |
| `hashing/lookup_hashing_declaration` | Hashing declaration lookup returning a member's declaration without construction | `hashing/blake3_bao` | Declaration read with no concrete constructed |
| `hashing/admit_hashing_selection` | Hashing selection admission refusing supplied settings (no settable values) and returning the member selection | `hashing/blake3_bao`, `hashing/lookup_hashing_declaration` | Each declared member's selection returned; supplied settings refused |
| `hashing/admit_hashing_composition` | Hashing composition admission comparing the member's declared commitment-scheme identifier against required `params` and returning `Incompatible` on mismatch | `hashing/lookup_hashing_declaration`, `hashing/admit_hashing_selection` | Hash-card commitment scheme compared before construction; mismatch refused as `Incompatible` |
| `hashing/factory` | Hashing factory calling composition admission before constructing the selected member, public crate surface, and family integration test | `hashing/blake3_bao`, `hashing/admit_hashing_composition` | The surface every content root passes through |
| `encoding/canonical_field_reader` | See [encoding/canonical_field_reader ownership](#encodingcanonical_field_reader-ownership) below | `workspace/cargo` | Wrong field count refused before kind checks; wrong kind refused at lowest index; past-end read and form refusal carried with index |
| `encoding/abi` | See [encoding/abi ownership](#encodingabi-ownership) below | `encoding/canonical_field_reader`, `hashing/factory` | Root ABI vectors, round trip, malformed-input rejection, hash-card encoding identifier, and canonical field-kind ABI type mapping (`FixedBytes20` as `bytes20`) |
| `encoding/lookup_encoding_declaration` | Encoding declaration lookup returning a member's declaration without construction | `encoding/abi` | Declaration read with no concrete constructed |
| `encoding/admit_encoding_selection` | Encoding selection admission refusing supplied settings (no settable values) and returning the selection named by config or hash-card | `encoding/abi`, `encoding/lookup_encoding_declaration` | Each declared member's selection returned; supplied settings refused |
| `encoding/factory` | Encoding factory constructing the admitted member, public crate surface, and family integration test across factory, concrete, and description | `encoding/abi`, `encoding/admit_encoding_selection` | Generic surface every hashed, signed, stored, or framed value passes through |
| `kdf/blake3_keyed` | See [kdf/blake3_keyed ownership](#kdfblake3_keyed-ownership) below | `encoding/factory` | CR-05, CR-11 derivation contract and independent known-answer vectors |
| `kdf/lookup_kdf_declaration` | KDF declaration lookup returning a member's declaration without construction | `kdf/blake3_keyed` | Declaration read with no concrete constructed |
| `kdf/admit_kdf_selection` | KDF selection admission refusing supplied settings (no settable values) and returning the member selection | `kdf/blake3_keyed`, `kdf/lookup_kdf_declaration` | Each declared member's selection returned; supplied settings refused |
| `kdf/factory` | KDF factory constructing the admitted member, public crate surface, and family integration test | `kdf/blake3_keyed`, `kdf/admit_kdf_selection` | Surface every off-chain key derivation passes through |
| `signature/ed25519` | See [signature/ed25519 ownership](#signatureed25519-ownership) below | `encoding/factory`, `random/factory` | CR-03 contract and Ed25519 verification |
| `signature/secp256k1` | secp256k1 concrete via `alloy`, declaring recovery support and signing resolved chain-forms signed-intent bytes with no message format of its own; pins `alloy` | `signature/ed25519` | CR-03, IW-07, LC-13 signature verification |
| `signature/ml_dsa_65` | See [signature/ml_dsa_65 ownership](#signatureml_dsa_65-ownership) below | `signature/ed25519`, `random/factory` | CR-03 non-recovery lattice scheme against FIPS 204 known-answer vectors |
| `signature/lookup_signature_declaration` | Signature declaration lookup returning a member's declaration without construction | `signature/ed25519`, `signature/secp256k1`, `signature/ml_dsa_65` | Declaration read with no concrete constructed |
| `signature/admit_signature_selection` | Signature selection admission refusing supplied settings (no settable values) and returning the member selection | `signature/ed25519`, `signature/secp256k1`, `signature/ml_dsa_65`, `signature/lookup_signature_declaration` | Each declared member's selection returned; supplied settings refused |
| `signature/admit_signature_composition` | Signature composition admission comparing declared scheme identifier, layers served, key/signature lengths, and recovery support against `params` requirements (zero `chain-forms` dependency) | `signature/lookup_signature_declaration`, `signature/admit_signature_selection` | Signature requirements compared as typed identifiers before construction or signing; mismatch refused as `Incompatible` |
| `signature/factory` | Signature factory calling composition admission before constructing `ed25519`, `secp256k1`, or `ml_dsa_65`, public crate surface, cross-scheme substitution refusal integration test, and signature commit | `signature/ed25519`, `signature/secp256k1`, `signature/ml_dsa_65`, `signature/admit_signature_composition` | Surface every protocol layer signs through |
| `domain/handshake_key_commitment` | Commitment to an identity's bound handshake key paired with `signature`'s exported scheme identifier; fallible `try_new` refusing all-zero commitments | `signature/factory` | Bound handshake key commitment carried by every attempt context and identity binding |

#### workspace/cargo ownership

- Virtual workspace `Cargo.toml` declaring glob members `crates/*`, `adapters/*`, and `apps/*`, workspace lint table, and `[patch.crates-io]` overlay pointing `librqbit` at branch `chaintorrent-overlay` in `https://github.com/tsylvester/rqbit` (tagged upstream release existing prior to bootstrap).
- `rust-toolchain.toml`, `deny.toml` (license allowlist and `allow-git` entry for the overlay repo), and `.gitignore`, each authored once and complete.

#### hashing/blake3_bao ownership

- `BLAKE3`/`Bao` concrete as one adapter: unkeyed root and outboard construction via `bao`, streaming and random-access slice verification, random chunk challenge/response, and keyed plaintext-root mode taking a borrowed `Secret` key from `kdf` via `blake3` keyed mode.
- Authors, as its producers, the commitment interface, the root, outboard, path, and chunk types with fallible constructors (the root refusing the all-zero value and serving as asset identity — plaintext root for public assets, ciphertext root for private ones), the family member identifier, the commitment-scheme value identifier with total spellings and wire codes, the declaration (commitment scheme and chunk length, no concrete-name text), and the family mock.
- Operates strictly over bytes with zero digest or identity-hash operations and zero `encoding` dependency; creates `adapters/hashing`; pins `blake3` and `bao`.

#### encoding/canonical_field_reader ownership

- Family-owned canonical field reader checking field-list count and per-index field kind against a description's `FIELDS`: `try_new`, `read_value`, per-kind readers, and `read_form` carrying form refusals with index in one shared error enum.
- Authors in `encoding/factory`: member identifier, versioned encoding value identifier, canonical field-kind and `EncodingTypeName` value identifiers with spellings and wire codes, the eight canonical field kinds (including byte-string, fixed 20-byte, and 256-bit unsigned), field list, canonical-field contract, and mock builders; creates `adapters/encoding`.

#### encoding/abi ownership

- Ethereum ABI concrete via `alloy` `sol` types implementing `IEncoderAdapter` and `IDecoderAdapter` as one adapter, validating field lists through `encoding/canonical_field_reader`.
- Authors `IEncoderAdapter`, `IDecoderAdapter`, encoding types, declaration (mapping the eight canonical field kinds to `bytes32`, `bytes20`, `uint16`, `uint32`, `uint64`, `uint256`, `string`, and `bytes`, with `FixedBytes20` always `bytes20` and never `address`), and family mock; pins `alloy`.
- Proves known-answer vectors and malformed-input rejections (truncated, trailing bytes, non-canonical padding, wrong element count) over `hashing`'s root description, pairing precompile byte strings, and transcript party/entitlement widths.

#### kdf/blake3_keyed ownership

- `BLAKE3` keyed-derivation concrete over caller-encoded contexts (`encoding/factory`), freezing context strings, serialization, and output lengths against independent known-answer vectors.
- Authors the KDF interface, member identifier, KDF value identifier with total spellings and wire codes, declaration, and family mock; creates `adapters/kdf`; pins `blake3`.

#### signature/ed25519 ownership

- Ed25519 concrete with domain separation and complete-message binding; pins `ed25519-dalek` and creates `adapters/signature`.
- Authors `ISignatureAdapter` (`sign`, `isValidSignature` over associated public-key and signature types with fallible constructors, zero key recovery or address derivation in the trait), member identifier, declaration type, `uint8`-mapped scheme-identifier type exported via `provides`, per-layer capability declaration, and family mock.

#### signature/ml_dsa_65 ownership

- NIST Category 3 `FIPS 204` `ML-DSA-65` concrete implementing `ISignatureAdapter`: seed-based key generation, hedged signing via `random/factory`, verification, context-string domain separation, complete-message binding, length-checked public-key and signature constructors, and declaration for handshake and content-signing layers (no recovery); pins `fips204`.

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
        hashing_b3["hashing/blake3_bao"]
        hash_look["hashing/lookup_hashing_declaration"]
        hash_sel["hashing/admit_hashing_selection"]
        hash_comp["hashing/admit_hashing_composition"]
        hashing["hashing/factory"]
        hashing_b3 --> hash_look
        hash_look --> hash_sel
        hash_sel --> hash_comp
        hash_comp --> hashing
    end

    subgraph encoding_family["adapters/encoding"]
        direction TB
        f_reader["encoding/canonical_field_reader"]
        f_abi["encoding/abi"]
        enc_look["encoding/lookup_encoding_declaration"]
        enc_sel["encoding/admit_encoding_selection"]
        f_enc["encoding/factory"]
        f_reader --> f_abi
        f_abi --> enc_look
        enc_look --> enc_sel
        enc_sel --> f_enc
    end

    subgraph kdf_family["adapters/kdf"]
        direction TB
        kdf_b3["kdf/blake3_keyed"]
        kdf_look["kdf/lookup_kdf_declaration"]
        kdf_sel["kdf/admit_kdf_selection"]
        kdf["kdf/factory"]
        kdf_b3 --> kdf_look
        kdf_look --> kdf_sel
        kdf_sel --> kdf
    end

    subgraph signature_family["adapters/signature & Handshake Commitment"]
        direction TB
        sig_ed["signature/ed25519"]
        sig_k1["signature/secp256k1"]
        sig_mldsa["signature/ml_dsa_65"]
        sig_look["signature/lookup_signature_declaration"]
        sig_sel["signature/admit_signature_selection"]
        sig_comp["signature/admit_signature_composition"]
        sig["signature/factory"]
        dom_hkc["domain/handshake_key_commitment"]
        sig_ed --> sig_k1
        sig_ed --> sig_mldsa
        sig_k1 --> sig_look
        sig_mldsa --> sig_look
        sig_look --> sig_sel
        sig_sel --> sig_comp
        sig_comp --> sig
        sig --> dom_hkc
    end

    f_ws --> f_rand_os
    f_ws --> hashing_b3
    f_sec --> hashing_b3
    f_ws --> f_reader
    hashing --> f_abi
    f_enc --> kdf_b3
    f_enc --> sig_ed
    f_rand --> sig_ed
    f_rand --> sig_mldsa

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
    sig --> d_crypto
    dom_hkc --> d_chain
    hashing --> d_chain
    f_enc --> d_chain
    f_rand --> d_hgen
    f_enc --> d_hgen
    f_rand_sel --> d_hcfg
    enc_sel --> d_hcfg
    f_ci --> d_contracts
    hashing --> d_swarm
    f_enc --> d_swarm
    kdf --> d_host
    sig --> d_host
    kdf --> d_wf
    sig --> d_wf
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
  - [swarm-and-storage-adapters.md — Import: hashing/factory](./swarm-and-storage-adapters.md#import-hashingfactory)
  - [host-custody-and-submission-adapters.md — Import: hashing/factory](./host-custody-and-submission-adapters.md#import-hashingfactory)
  - [workflows-and-composition.md — Import: hashing/factory](./workflows-and-composition.md#import-hashingfactory)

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

### Export: kdf/factory
- **Producer:** `kdf/factory`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: kdf/factory](./host-custody-and-submission-adapters.md#import-kdffactory)
  - [workflows-and-composition.md — Import: kdf/factory](./workflows-and-composition.md#import-kdffactory)

### Export: signature/factory
- **Producer:** `signature/factory`
- **Downstream consumers:**
  - [cryptographic-delivery-families.md — Import: signature/factory](./cryptographic-delivery-families.md#import-signaturefactory)
  - [host-custody-and-submission-adapters.md — Import: signature/factory](./host-custody-and-submission-adapters.md#import-signaturefactory)
  - [workflows-and-composition.md — Import: signature/factory](./workflows-and-composition.md#import-signaturefactory)
  - [shells-services-and-release.md — Import: signature/factory](./shells-services-and-release.md#import-signaturefactory)

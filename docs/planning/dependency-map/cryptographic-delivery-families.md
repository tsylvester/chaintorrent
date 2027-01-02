# Dependency Subgroup: Cryptographic Primitive & Delivery Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** **`L1-CT` `torrent-core` (`Rank 1`)** Ring 2a family port packages for foundational cryptographic transforms (`hashing-port`, `kdf-port`, `signature-port`), chain transcript, deployment-binding, and signed-intent forms (`chain-forms-port`), and verifiable credential delivery (`kem-port`, `envelope-port`, `proof-port`).
Each package holds `5` flat child node folders ordered leaf-to-entry (`declaration` → `error` → `port` → `acceptance` → `call`; synchronous direct returns on `{hashing,kdf,chain-forms}-port`, heap-allocated `Send` futures on `{signature,kem,envelope,proof}-port`, zero `port_substitute`) with zero concrete implementations, zero `alloy-*` or algebraic-capability types on port signatures, zero `L1-CT <-> L1-TC` edge, and reusable producer/consumer contract test runners behind `test-support`. Mapped at flat `<package>/<folder>` **source-unit** resolution.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All seven `[L1-CT]` cryptographic and delivery family port packages (`hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`, `kem-port`, `envelope-port`, `proof-port`) importing `[L0]` `ct-boundary-wrappers/{secret_wrapper,single_use_wrapper}`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All seven `[L1-CT]` cryptographic and delivery family port packages importing `[L0]` `ct-core-types` (15-slot `HashCardProduct`, 9-slot `MetaRefProduct`, 11-slot object-hash-bound `ClaimVoucherProduct` with `claimant_key_commitment_64B`), `[L0]` `ct-chain-boundary` (**Handoff 1** `IChainCommitmentVerifier` / `IChainIntentCodec`), and `[L1-CT]` `chaintorrent-products` (zero `alloy-*`, outside-in 20-slot `BS33` `DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1` binding `(card_id_64B, target_member_index)`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `hashing-port/declaration` | `[L1-CT]` Family: `HashingIdentifier` (`name()`), Option C1 universal `O(log N)` streaming `CT-MERKLE-512-4K-V1` (`<= 1 MiB` slice / `<= 2 MiB` frame) and classical `BLAKE3`/`Bao` commitment, slice/challenge, raw `bytes64` digest, and extendable-output `XOF` form expectations (zero `SHAKE256` pinning on the port), and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02, CR-11, PR-02 concrete-independent byte-only commitment, `bytes64` digest, and `XOF` declarations |
| `hashing-port/error` | `[L1-CT]` Family: `HashingDisposition`, `HashingRefusalDetail`, and thread-safe `HashingError` with opaque member source | `hashing-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02 fail-closed hashing and slice-verification error fidelity |
| `hashing-port/port` | `[L1-CT]` Family: concrete-independent byte-only synchronous `dyn`-compatible `IHashingPort` over `chaintorrent-products/merkle_commitment` (reusing `L0` `ct-crypto-merkle` `BS33` forms) | `hashing-port/declaration`, `hashing-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02, EC-02, SW-04 dynamically dispatchable commitment, slice, challenge, `bytes64` digest, and `XOF` port |
| `hashing-port/acceptance` | `[L1-CT]` Family: hashing slot form and disclosure-mode acceptance function | `hashing-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-02 pre-run and receipt commitment-scheme form check |
| `hashing-port/call` | `[L1-CT]` Family: single synchronous `hashing-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `hashing-port/declaration`, `hashing-port/error`, `hashing-port/port`, `hashing-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02, CR-11 sole commitment, raw `bytes64` digest, and extendable-output `XOF` entrypoint |
| `kdf-port/declaration` | `[L1-CT]` Family: `KdfIdentifier` (`name()`), domain-separated derivation and dual-PRF combiner form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-11 declared `KMAC256` and classical `BLAKE3` derivation forms |
| `kdf-port/error` | `[L1-CT]` Family: `KdfDisposition`, `KdfRefusalDetail`, and `KdfError` returning unconsumed single-use secret inputs on refusal | `kdf-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-07 secret-safe KDF failure dispositions |
| `kdf-port/port` | `[L1-CT]` Family: synchronous `dyn`-compatible `IKdfPort` returning secret-wrapped derived key products | `kdf-port/declaration`, `kdf-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-11 dynamically dispatchable keyed-derivation port |
| `kdf-port/acceptance` | `[L1-CT]` Family: KDF slot form and output-width acceptance function | `kdf-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-05, CR-11 pre-run and receipt KDF form check |
| `kdf-port/call` | `[L1-CT]` Family: single synchronous `kdf-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `kdf-port/declaration`, `kdf-port/error`, `kdf-port/port`, `kdf-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-11 sole off-chain key-derivation and dual-PRF combiner entrypoint |
| `signature-port/declaration` | `[L1-CT]` Family: `SignatureIdentifier` (`name()` across all 8 schemes: `ml_dsa_87`, `ml_dsa_65`, `composite_mldsa87_p384`, `composite_mldsa65_p384`, `ed25519`, `secp256k1`, `p256`, `p384`), `uint16` `SignatureSchemeId` mapping, domain-context bounds (`0` address derivation, `0` subset-only public-key recovery), and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03, LC08, S40, X33 declared 8-scheme signature forms without subset-only recovery |
| `signature-port/error` | `[L1-CT]` Family: `SignatureDisposition`, `SignatureRefusalDetail`, and `SignatureError` with single-use signing-material recovery | `signature-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03 fail-closed signature error dispositions |
| `signature-port/port` | `[L1-CT]` Family: cohesive `Send`-future `dyn`-compatible `ISignaturePort` (`sign`, `verify`; zero address derivation, zero subset-only recovery) | `signature-port/declaration`, `signature-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03 cohesive dynamically dispatchable signature port |
| `signature-port/acceptance` | `[L1-CT]` Family: signature scheme, `RFC 10073` component-key non-reuse (`S40`), layer-authority (`0` `secp256k1` rotation/migration authority `X33`), and context-bound acceptance function | `signature-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03, S40, X33 pre-run and receipt signature form check |
| `signature-port/call` | `[L1-CT]` Family: single `signature-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `signature-port/declaration`, `signature-port/error`, `signature-port/port`, `signature-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03 sole protocol, account, attestation, and voucher signature entrypoint |
| `chain-forms-port/declaration` | See [chain-forms-port/declaration ownership](#chain-forms-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, FF-04, PC-03, LI-01, LC-13, LC04, BS32, BS33, S32, X33 separated `L0` `HashCardProduct` vs. `1..N` `L1-CT` 20-slot `BS33` `DeploymentHashCardProduct`, 11-slot `L0` `ClaimVoucherProduct`, and `evm`/`pq` chain-forms |
| `chain-forms-port/error` | `[L1-CT]` Family: `ChainFormsDisposition`, `ChainFormsRefusalDetail`, and `ChainFormsError` (including `(card_id_64B, target_member_index)` cross-record mismatch and BEP-52 `p == 0` vs. `p > 0` `Entitlement` isolation refusals) | `chain-forms-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, FF-04, LC-13 transcript, deployment-binding, and signed-intent error fidelity |
| `chain-forms-port/port` | `[L1-CT]` Family: synchronous `dyn`-compatible `IChainFormsPort` transforming `L0` `HashCardProduct`/`MetaRefProduct`/`ClaimVoucherProduct`, `1..N` `L1-CT` 20-slot `BS33` `DeploymentHashCardProduct`s, delivery statements, and explicit-nonce intents into `evm` or `pq` (`L0` `ct-chain-boundary` **Handoff 1**) chain-canonical products (zero `alloy-*` leaked) | `chain-forms-port/declaration`, `chain-forms-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, FF-04, PC-03, LC-13, BS32, BS33 dynamically dispatchable chain-forms port |
| `chain-forms-port/acceptance` | `[L1-CT]` Family: chain-forms word-layout (`256`-bit `evm` vs. `512`-bit `pq` `BS33`), identity-width (`20 B` vs. `64 B` `LC04`), `(card_id_64B, target_member_index)` coherence, and BEP-52 `p == 0` vs. `p > 0` `Entitlement` isolation acceptance function | `chain-forms-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, FF-04, LC04, BS33 pre-run and receipt chain-forms check |
| `chain-forms-port/call` | `[L1-CT]` Family: single synchronous `chain-forms-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `chain-forms-port/declaration`, `chain-forms-port/error`, `chain-forms-port/port`, `chain-forms-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, LC-13 sole chain-forms transform entrypoint |
| `kem-port/declaration` | See [kem-port/declaration ownership](#kem-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08, S32 declared credential-form, curve/lattice capability choice, and identity-scope forms |
| `kem-port/error` | `[L1-CT]` Family: `KemDisposition`, `KemRefusalDetail`, and `KemError` returning unconsumed single-use issuance/credential wrappers on refusal | `kem-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08 single-use credential recovery on pre-effect refusal |
| `kem-port/port` | `[L1-CT]` Family: `Send`-future `dyn`-compatible `IKemPort` (`setup`, `issue`, `reissue`, `encapsulate`, `decapsulate`) with zero leaked algebraic types | `kem-port/declaration`, `kem-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08 capability-isolated credential KEM port |
| `kem-port/acceptance` | `[L1-CT]` Family: KEM identity-scope (`IdentityScope::Asset` vs `IdentityScope::Entitlement`, refusing holder-assisted grant authorship under `IdentityScope::Entitlement` `CD-08`) and form acceptance function | `kem-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CD-08 fold and receipt KEM scope and form check |
| `kem-port/call` | `[L1-CT]` Family: single `kem-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `kem-port/declaration`, `kem-port/error`, `kem-port/port`, `kem-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08 sole credential KEM entrypoint |
| `envelope-port/declaration` | `[L1-CT]` Family: `EnvelopeIdentifier` (`name()`: `mlwe_cat5`, `mlwe_cat3`, `ml_kem_1024`, `ml_kem_1024_p384`, `dual_mlwe_elgamal_bls12_381`, `elgamal_*`), `Module-LWE` (`cat5`/`cat3`), `Q17g` `ML-KEM-1024` (`0x0042`) / `MLKEM1024-P384` (`0x0051`), `Alternative D` `DualModuleLweBls12_381` (`S32`), and curve-instantiated `ElGamal` envelope-algebra form descriptors | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, LC-08, IW-05, S32 declared recipient, dual, and `Q17g` pairwise envelope forms |
| `envelope-port/error` | `[L1-CT]` Family: `EnvelopeDisposition`, `EnvelopeRefusalDetail`, and `EnvelopeError` with unconsumed single-use input recovery | `envelope-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, IW-05 fail-closed envelope and PoP error fidelity |
| `envelope-port/port` | `[L1-CT]` Family: `Send`-future `dyn`-compatible `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, `unwrap`) over `chaintorrent-products/envelope_and_pop_forms` | `envelope-port/declaration`, `envelope-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, LC-08, IW-05 dynamically dispatchable recipient envelope port |
| `envelope-port/acceptance` | `[L1-CT]` Family: envelope algebra, credential-form compatibility, and PoP form acceptance function | `envelope-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, LC-08 fold and receipt envelope form check |
| `envelope-port/call` | `[L1-CT]` Family: single `envelope-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `envelope-port/declaration`, `envelope-port/error`, `envelope-port/port`, `envelope-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, IW-05 sole recipient envelope and `Q17g` transport entrypoint |
| `proof-port/declaration` | See [proof-port/declaration ownership](#proof-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, CD-01, CD-02, S32 declared `LNP22` 1-step, `Alternative D` conjunctive, and classical `E_o`-chained verifier-form descriptors |
| `proof-port/error` | `[L1-CT]` Family: `DeliveryProofDisposition`, `DeliveryProofRefusalDetail`, and `DeliveryProofError` with unconsumed single-use witness recovery | `proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09 fail-closed delivery-proof error dispositions |
| `proof-port/port` | `[L1-CT]` Family: `Send`-future `dyn`-compatible `IDeliveryProofPort` (`prove_mint`, `prove_transfer`, `verify`) over `chaintorrent-products/delivery_statements` | `proof-port/declaration`, `proof-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, CD-01, CD-02 dynamically dispatchable delivery-proof port |
| `proof-port/acceptance` | `[L1-CT]` Family: delivery-proof cross-slot form acceptance enforcing KEM, envelope, chain-forms, and verifier-form agreement across slots | `proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-09, S32 fold and receipt cross-slot proof form check |
| `proof-port/call` | `[L1-CT]` Family: single `proof-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `proof-port/declaration`, `proof-port/error`, `proof-port/port`, `proof-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, CD-01, CD-02 sole delivery-proof entrypoint |

#### chain-forms-port/declaration ownership

- Declares `ChainFormsIdentifier` (`name()`: `evm`, `pq`), separating price-free universal `L0` 15-slot `ct-core-types::HashCardProduct` (`card_id_64B`, `b"CTHC"`/`b"CTHS"` `@v1`, `<= 64 KiB` signed, zero price/currency fields) and 9-slot `ct-core-types::MetaRefProduct` (`metaref_id_64B`, `b"CTMR"`/`b"CTMS"` `@v1`) from `1..N` outside-in `L1-CT` 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` records (`b"CTED"`/`b"CTES"` `@v1`, zero `alloy-*`, binding `(card_id_64B, target_member_index)` and registry-assigned `deployment_id_64B` `FF-04` under **Owner Ruling A1**; 24-slot `EvmAbiCodec`-coupled layout `Retired 2027-01-01`), enforcing BEP-52 outer-free (`p == 0`, `MemberViewerRole` `0x00..=0x03`) vs. inner-priced (`p > 0`, `0x04` `PricedPayload`) `Entitlement` isolation ([hash-card-conclusion.md](../../research/hash-card-conclusion.md) §§1–3).
- Declares Stage-1 `evm` (`bytes20` identity, `256`-bit words, EIP-712 explicit-nonce signed-intent; `EvmAbiCodec` `alloy-*` confined strictly downstream to `concrete-chain-forms-evm`) and Stage-2 `pq` (`bytes64` identity `LC04`, `512`-bit `BS33` over `L0` `ct-chain-boundary` **Handoff 1** `ContentRegistry` `5 × 64 B = 320 B` `HashCard` / `3 × 64 B = 192 B` `MetaRefV1` tuples + `IChainIntentCodec`, `CAIP-2` `chainpq:<chain_id>` `ML-DSA-87` explicit-nonce signed-intent `BS32`, zero `alloy-*`, zero `L1-TC` edge), 11-slot object-hash-bound `L0` `ct-core-types::ClaimVoucherProduct` (`1..=64` sorted `subject_hashes_64B`, `claimant_key_commitment_64B`, `voucher_nonce` `X33`, plain `VerifierKeys`; `ClaimProofClassIdentifier` `Retired 2027-01-01`), and delivery-statement (`ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive` `S32`) form descriptors.

#### kem-port/declaration ownership

- Declares `KemIdentifier` (`name()`) with one distinct identifier per selectable instantiation (`c12_mp_cat5`, `c12_mp_cat3`, `dual_c12_bls12_381`, `bb1_bls12_381_arkworks`, `bb1_bls12_381_halo2curves`, `bb1_bn254_arkworks`, `bb1_bn254_halo2curves`), stating the algebraic capability choice (`ModuleLweCat5`, `ModuleLweCat3`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`), `O(1)` capsule geometry (`R01`), `∞`-hop `reissue` (`R09`), and `IdentityScope` (`Asset` vs `Entitlement`) directly as closed form properties checked by the DAG fold ([families.md](../../agents/standards/families.md)).

#### proof-port/declaration ownership

- Declares `DeliveryProofIdentifier` (`name()`) across `lnp22_ve_cat5` and `lnp22_ve_cat3` (`E77` exact `c_bar = 1` + `E84` 512-bit round-chained QROM Fiat–Shamir 1-step unchained `E_n` proof, zero outer parallel repetition `X31`), `dual_lnp22_schnorr_bls12_381` (`Alternative D` conjunctive `AlternativeDConjunctive` proof `S32`), and per-curve classical `schnorr_bls12_381_{arkworks,halo2curves}` / `schnorr_bn254_{arkworks,halo2curves}` instantiations (`E_o`-chained proofs), expressing curve/lattice category choice and `VerifierForm` as closed form properties matched against `kem-port`, `envelope-port`, `chain-forms-port`, and `chain-port`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports (L0 + L1-CT)"]
        u_bw["[L0] ct-boundary-wrappers"]
        u_pp["[L0] ct-core-types + ct-chain-boundary + [L1-CT] chaintorrent-products"]
    end

    subgraph prim_ports["L1-CT Hashing, KDF, Signature & Chain-Forms Family Ports"]
        direction TB
        h_d["hashing-port/declaration"] --> h_e["hashing-port/error"] --> h_p["hashing-port/port"] --> h_c["hashing-port/call"]
        h_d --> h_a["hashing-port/acceptance"] --> h_c

        k_d["kdf-port/declaration"] --> k_e["kdf-port/error"] --> k_p["kdf-port/port"] --> k_c["kdf-port/call"]
        k_d --> k_a["kdf-port/acceptance"] --> k_c

        s_d["signature-port/declaration"] --> s_e["signature-port/error"] --> s_p["signature-port/port"] --> s_c["signature-port/call"]
        s_d --> s_a["signature-port/acceptance"] --> s_c

        cf_d["chain-forms-port/declaration"] --> cf_e["chain-forms-port/error"] --> cf_p["chain-forms-port/port"] --> cf_c["chain-forms-port/call"]
        cf_d --> cf_a["chain-forms-port/acceptance"] --> cf_c
    end

    subgraph deliv_ports["L1-CT KEM, Recipient Envelope & Delivery-Proof Family Ports"]
        direction TB
        kem_d["kem-port/declaration"] --> kem_e["kem-port/error"] --> kem_p["kem-port/port"] --> kem_c["kem-port/call"]
        kem_d --> kem_a["kem-port/acceptance"] --> kem_c

        env_d["envelope-port/declaration"] --> env_e["envelope-port/error"] --> env_p["envelope-port/port"] --> env_c["envelope-port/call"]
        env_d --> env_a["envelope-port/acceptance"] --> env_c

        prf_d["proof-port/declaration"] --> prf_e["proof-port/error"] --> prf_p["proof-port/port"] --> prf_c["proof-port/call"]
        prf_d --> prf_a["proof-port/acceptance"] --> prf_c
    end

    u_bw --> prim_ports
    u_pp --> prim_ports
    u_bw --> deliv_ports
    u_pp --> deliv_ports

    subgraph downstream["Downstream Peer Consumers"]
        d_ledg["ledger-and-swarm-ports.md"]
        d_hostp["host-and-stage-ports.md"]
        d_cconc["cryptographic-and-process-concretes.md + 4 split crypto/delivery concrete peers"]
        d_swad["swarm-and-storage-adapters.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cf_c --> d_ledg
    env_c --> d_ledg
    h_c --> d_hostp
    h_c --> d_cconc
    k_c --> d_cconc
    s_c --> d_cconc
    cf_c --> d_cconc
    kem_c --> d_cconc
    env_c --> d_cconc
    prf_c --> d_cconc
    h_c --> d_swad
    h_c --> d_hcad
    k_c --> d_hcad
    s_c --> d_hcad
    cf_c --> d_hcad
    kem_c --> d_hcad
    env_c --> d_hcad
    prf_c --> d_hcad
    h_c --> d_wf
    k_c --> d_wf
    s_c --> d_wf
    cf_c --> d_wf
    kem_c --> d_wf
    env_c --> d_wf
    prf_c --> d_wf
    h_c --> d_shells
    k_c --> d_shells
    s_c --> d_shells
    cf_c --> d_shells
    kem_c --> d_shells
    env_c --> d_shells
    prf_c --> d_shells
```

---

## Outbound Peer Connections

### Export: hashing-port
- **Producers:** `[L1-CT]` `hashing-port/declaration`, `hashing-port/error`, `hashing-port/port`, `hashing-port/acceptance`, `hashing-port/call`
- **Downstream consumers:**
  - [host-and-stage-ports.md — Import: hashing-port](./host-and-stage-ports.md#import-hashing-port)
  - [cryptographic-and-process-concretes.md — Import: hashing-port](./cryptographic-and-process-concretes.md#import-hashing-port)
  - [kem-concretes.md — Import: hashing-port](./kem-concretes.md#import-hashing-port)
  - [envelope-concretes.md — Import: hashing-port](./envelope-concretes.md#import-hashing-port)
  - [delivery-proof-concretes.md — Import: hashing-port](./delivery-proof-concretes.md#import-hashing-port)
  - [swarm-and-storage-adapters.md — Import: hashing-port](./swarm-and-storage-adapters.md#import-hashing-port)
  - [cas-package-ingest-and-redirect-adapters.md — Import: hashing-port](./cas-package-ingest-and-redirect-adapters.md#import-hashing-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: hashing-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-hashing-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: hashing-port](./onboarding-identity-and-resolution-stage-concretes.md#import-hashing-port)
  - [host-custody-and-submission-adapters.md — Import: hashing-port](./host-custody-and-submission-adapters.md#import-hashing-port)
  - [workflows-and-composition.md — Import: hashing-port](./workflows-and-composition.md#import-hashing-port)
  - [shells-services-and-release.md — Import: hashing-port](./shells-services-and-release.md#import-hashing-port)

### Export: kdf-port
- **Producers:** `[L1-CT]` `kdf-port/declaration`, `kdf-port/error`, `kdf-port/port`, `kdf-port/acceptance`, `kdf-port/call`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: kdf-port](./cryptographic-and-process-concretes.md#import-kdf-port)
  - [kem-concretes.md — Import: kdf-port](./kem-concretes.md#import-kdf-port)
  - [envelope-concretes.md — Import: kdf-port](./envelope-concretes.md#import-kdf-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: kdf-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-kdf-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: kdf-port](./onboarding-identity-and-resolution-stage-concretes.md#import-kdf-port)
  - [host-custody-and-submission-adapters.md — Import: kdf-port](./host-custody-and-submission-adapters.md#import-kdf-port)
  - [workflows-and-composition.md — Import: kdf-port](./workflows-and-composition.md#import-kdf-port)
  - [shells-services-and-release.md — Import: kdf-port](./shells-services-and-release.md#import-kdf-port)

### Export: signature-port
- **Producers:** `[L1-CT]` `signature-port/declaration`, `signature-port/error`, `signature-port/port`, `signature-port/acceptance`, `signature-port/call`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: signature-port](./cryptographic-and-process-concretes.md#import-signature-port)
  - [signature-and-chain-forms-concretes.md — Import: signature-port](./signature-and-chain-forms-concretes.md#import-signature-port)
  - [cas-package-ingest-and-redirect-adapters.md — Import: signature-port](./cas-package-ingest-and-redirect-adapters.md#import-signature-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: signature-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-signature-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: signature-port](./onboarding-identity-and-resolution-stage-concretes.md#import-signature-port)
  - [host-custody-and-submission-adapters.md — Import: signature-port](./host-custody-and-submission-adapters.md#import-signature-port)
  - [workflows-and-composition.md — Import: signature-port](./workflows-and-composition.md#import-signature-port)
  - [shells-services-and-release.md — Import: signature-port](./shells-services-and-release.md#import-signature-port)

### Export: chain-forms-port
- **Producers:** `[L1-CT]` `chain-forms-port/declaration`, `chain-forms-port/error`, `chain-forms-port/port`, `chain-forms-port/acceptance`, `chain-forms-port/call`
- **Downstream consumers:**
  - [ledger-and-swarm-ports.md — Import: chain-forms-port](./ledger-and-swarm-ports.md#import-chain-forms-port)
  - [signature-and-chain-forms-concretes.md — Import: chain-forms-port](./signature-and-chain-forms-concretes.md#import-chain-forms-port)
  - [delivery-proof-concretes.md — Import: chain-forms-port](./delivery-proof-concretes.md#import-chain-forms-port)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: chain-forms-port](./core-custody-identity-and-sponsored-submission-adapters.md#import-chain-forms-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: chain-forms-port](./onboarding-identity-and-resolution-stage-concretes.md#import-chain-forms-port)
  - [host-custody-and-submission-adapters.md — Import: chain-forms-port](./host-custody-and-submission-adapters.md#import-chain-forms-port)
  - [workflows-and-composition.md — Import: chain-forms-port](./workflows-and-composition.md#import-chain-forms-port)
  - [shells-services-and-release.md — Import: chain-forms-port](./shells-services-and-release.md#import-chain-forms-port)

### Export: kem-port
- **Producers:** `[L1-CT]` `kem-port/declaration`, `kem-port/error`, `kem-port/port`, `kem-port/acceptance`, `kem-port/call`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: kem-port](./cryptographic-and-process-concretes.md#import-kem-port)
  - [kem-concretes.md — Import: kem-port](./kem-concretes.md#import-kem-port)
  - [delivery-proof-concretes.md — Import: kem-port](./delivery-proof-concretes.md#import-kem-port)
  - [host-custody-and-submission-adapters.md — Import: kem-port](./host-custody-and-submission-adapters.md#import-kem-port)
  - [workflows-and-composition.md — Import: kem-port](./workflows-and-composition.md#import-kem-port)
  - [shells-services-and-release.md — Import: kem-port](./shells-services-and-release.md#import-kem-port)

### Export: envelope-port
- **Producers:** `[L1-CT]` `envelope-port/declaration`, `envelope-port/error`, `envelope-port/port`, `envelope-port/acceptance`, `envelope-port/call`
- **Downstream consumers:**
  - [ledger-and-swarm-ports.md — Import: envelope-port](./ledger-and-swarm-ports.md#import-envelope-port)
  - [envelope-concretes.md — Import: envelope-port](./envelope-concretes.md#import-envelope-port)
  - [delivery-proof-concretes.md — Import: envelope-port](./delivery-proof-concretes.md#import-envelope-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: envelope-port](./onboarding-identity-and-resolution-stage-concretes.md#import-envelope-port)
  - [host-custody-and-submission-adapters.md — Import: envelope-port](./host-custody-and-submission-adapters.md#import-envelope-port)
  - [workflows-and-composition.md — Import: envelope-port](./workflows-and-composition.md#import-envelope-port)
  - [shells-services-and-release.md — Import: envelope-port](./shells-services-and-release.md#import-envelope-port)

### Export: proof-port
- **Producers:** `[L1-CT]` `proof-port/declaration`, `proof-port/error`, `proof-port/port`, `proof-port/acceptance`, `proof-port/call`
- **Downstream consumers:**
  - [delivery-proof-concretes.md — Import: proof-port](./delivery-proof-concretes.md#import-proof-port)
  - [host-custody-and-submission-adapters.md — Import: proof-port](./host-custody-and-submission-adapters.md#import-proof-port)
  - [workflows-and-composition.md — Import: proof-port](./workflows-and-composition.md#import-proof-port)
  - [shells-services-and-release.md — Import: proof-port](./shells-services-and-release.md#import-proof-port)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel port seam into `foundational-cryptographic-ports.md` (`hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`) and `credential-delivery-ports.md` (`kem-port`, `envelope-port`, `proof-port`).

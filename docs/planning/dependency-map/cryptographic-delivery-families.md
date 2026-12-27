# Dependency Subgroup: Cryptographic Primitive & Delivery Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Family port packages for foundational cryptographic transforms (`hashing-port`, `kdf-port`, `signature-port`), chain transcript and signed-intent forms (`chain-forms-port`), and verifiable credential delivery (`kem-port`, `envelope-port`, `proof-port`). Each package holds flat child node folders ordered leaf-to-entry (`declaration` → `error` → `port` → `acceptance` → `call`) with zero concrete implementations, zero algebraic-capability types on port signatures, and reusable producer/consumer contract test runners behind `test-support`. Mapped at flat `<package>/<folder>` **source-unit** resolution.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All seven cryptographic and delivery family port packages (`hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`, `kem-port`, `envelope-port`, `proof-port`)

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All seven cryptographic and delivery family port packages

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `hashing-port/declaration` | Family: `HashingIdentifier` (`name()`), Option C1 universal `CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao` commitment, slice/challenge, raw `bytes64` digest, and extendable-output `XOF` form expectations (zero `SHAKE256` pinning on the port), and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02, CR-11, PR-02 concrete-independent byte-only commitment, `bytes64` digest, and `XOF` declarations |
| `hashing-port/error` | Family: `HashingDisposition`, `HashingRefusalDetail`, and thread-safe `HashingError` with opaque member source | `hashing-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02 fail-closed hashing and slice-verification error fidelity |
| `hashing-port/port` | Family: concrete-independent byte-only `dyn`-compatible `IHashingPort` over `protocol-products/merkle_commitment` | `hashing-port/declaration`, `hashing-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02, EC-02, SW-04 dynamically dispatchable commitment, slice, challenge, `bytes64` digest, and `XOF` port |
| `hashing-port/acceptance` | Family: hashing slot form and disclosure-mode acceptance function | `hashing-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-02 pre-run and receipt commitment-scheme form check |
| `hashing-port/call` | Family: single `hashing-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `hashing-port/declaration`, `hashing-port/error`, `hashing-port/port`, `hashing-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-02, CR-11 sole commitment, raw `bytes64` digest, and extendable-output `XOF` entrypoint |
| `kdf-port/declaration` | Family: `KdfIdentifier` (`name()`), domain-separated derivation and dual-PRF combiner form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-11 declared `KMAC256` and classical `BLAKE3` derivation forms |
| `kdf-port/error` | Family: `KdfDisposition`, `KdfRefusalDetail`, and `KdfError` returning unconsumed single-use secret inputs on refusal | `kdf-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-07 secret-safe KDF failure dispositions |
| `kdf-port/port` | Family: `dyn`-compatible `IKdfPort` returning secret-wrapped derived key products | `kdf-port/declaration`, `kdf-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-11 dynamically dispatchable keyed-derivation port |
| `kdf-port/acceptance` | Family: KDF slot form and output-width acceptance function | `kdf-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-05, CR-11 pre-run and receipt KDF form check |
| `kdf-port/call` | Family: single `kdf-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `kdf-port/declaration`, `kdf-port/error`, `kdf-port/port`, `kdf-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-05, CR-11 sole off-chain key-derivation and dual-PRF combiner entrypoint |
| `signature-port/declaration` | Family: `SignatureIdentifier` (`name()` across all 8 schemes: `ml_dsa_87`, `ml_dsa_65`, `composite_mldsa87_p384`, `composite_mldsa65_p384`, `ed25519`, `secp256k1`, `p256`, `p384`), `uint16` `SignatureSchemeId` mapping, domain-context bounds (`0` address derivation, `0` subset-only public-key recovery), and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03, LC08, S40, X33 declared 8-scheme signature forms without subset-only recovery |
| `signature-port/error` | Family: `SignatureDisposition`, `SignatureRefusalDetail`, and `SignatureError` with single-use signing-material recovery | `signature-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03 fail-closed signature error dispositions |
| `signature-port/port` | Family: cohesive `dyn`-compatible `ISignaturePort` (`sign`, `verify`; zero address derivation, zero subset-only recovery) | `signature-port/declaration`, `signature-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03 cohesive dynamically dispatchable signature port |
| `signature-port/acceptance` | Family: signature scheme, `RFC 10073` component-key non-reuse (`S40`), layer-authority (`0` `secp256k1` rotation/migration authority `X33`), and context-bound acceptance function | `signature-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03, S40, X33 pre-run and receipt signature form check |
| `signature-port/call` | Family: single `signature-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `signature-port/declaration`, `signature-port/error`, `signature-port/port`, `signature-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-03 sole protocol, account, attestation, and voucher signature entrypoint |
| `chain-forms-port/declaration` | Family: `ChainFormsIdentifier` (`name()`: `evm`, `pq`), Stage-1 `evm` (`bytes20` identity, EIP-712 explicit-nonce signed-intent) and Stage-2 `pq` (`bytes64` identity `LC04`, `CAIP-2` `chainpq:<chain_id>` 512-bit `ML-DSA-87` explicit-nonce signed-intent `BS32`, `BS33`), and delivery-statement (`ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive`) form descriptors | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, LC-13, LC04, BS32, BS33, S32, X33 declared `evm` and `pq` chain transcript and signed-intent forms |
| `chain-forms-port/error` | Family: `ChainFormsDisposition`, `ChainFormsRefusalDetail`, and `ChainFormsError` | `chain-forms-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, LC-13 transcript and signed-intent error fidelity |
| `chain-forms-port/port` | Family: `dyn`-compatible `IChainFormsPort` transforming protocol statements and explicit-nonce intents into `evm` or `pq` chain-canonical products | `chain-forms-port/declaration`, `chain-forms-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, LC-13, BS32, BS33 dynamically dispatchable chain-forms port |
| `chain-forms-port/acceptance` | Family: chain-forms word-layout (`256`-bit `evm` vs. `512`-bit `pq` `BS33`) and identity-width (`20 B` vs. `64 B` `LC04`) acceptance function | `chain-forms-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, LC04, BS33 pre-run and receipt chain-forms check |
| `chain-forms-port/call` | Family: single `chain-forms-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `chain-forms-port/declaration`, `chain-forms-port/error`, `chain-forms-port/port`, `chain-forms-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, LC-13 sole chain-forms transform entrypoint |
| `kem-port/declaration` | See [kem-port/declaration ownership](#kem-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08, S32 declared credential-form, curve/lattice capability choice, and identity-scope forms |
| `kem-port/error` | Family: `KemDisposition`, `KemRefusalDetail`, and `KemError` returning unconsumed single-use issuance/credential wrappers on refusal | `kem-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08 single-use credential recovery on pre-effect refusal |
| `kem-port/port` | Family: `dyn`-compatible `IKemPort` (`setup`, `issue`, `reissue`, `encapsulate`, `decapsulate`) with zero leaked algebraic types | `kem-port/declaration`, `kem-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08 capability-isolated credential KEM port |
| `kem-port/acceptance` | Family: KEM identity-scope (`IdentityScope::Asset` vs `IdentityScope::Entitlement`, refusing holder-assisted grant authorship under `IdentityScope::Entitlement` `CD-08`) and form acceptance function | `kem-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CD-08 fold and receipt KEM scope and form check |
| `kem-port/call` | Family: single `kem-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `kem-port/declaration`, `kem-port/error`, `kem-port/port`, `kem-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-08, CD-08 sole credential KEM entrypoint |
| `envelope-port/declaration` | Family: `EnvelopeIdentifier` (`name()`: `mlwe_cat5`, `mlwe_cat3`, `ml_kem_1024`, `ml_kem_1024_p384`, `dual_mlwe_elgamal_bls12_381`, `elgamal_*`), `Module-LWE` (`cat5`/`cat3`), `Q17g` `ML-KEM-1024` (`0x0042`) / `MLKEM1024-P384` (`0x0051`), `Alternative D` `DualModuleLweBls12_381` (`S32`), and curve-instantiated `ElGamal` envelope-algebra form descriptors | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, LC-08, IW-05, S32 declared recipient, dual, and `Q17g` pairwise envelope forms |
| `envelope-port/error` | Family: `EnvelopeDisposition`, `EnvelopeRefusalDetail`, and `EnvelopeError` with unconsumed single-use input recovery | `envelope-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, IW-05 fail-closed envelope and PoP error fidelity |
| `envelope-port/port` | Family: `dyn`-compatible `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, `unwrap`) over `protocol-products` | `envelope-port/declaration`, `envelope-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, LC-08, IW-05 dynamically dispatchable recipient envelope port |
| `envelope-port/acceptance` | Family: envelope algebra, credential-form compatibility, and PoP form acceptance function | `envelope-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, LC-08 fold and receipt envelope form check |
| `envelope-port/call` | Family: single `envelope-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `envelope-port/declaration`, `envelope-port/error`, `envelope-port/port`, `envelope-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-04, IW-05 sole recipient envelope and `Q17g` transport entrypoint |
| `proof-port/declaration` | See [proof-port/declaration ownership](#proof-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, CD-01, CD-02, S32 declared `LNP22` 1-step, `Alternative D` conjunctive, and classical `E_o`-chained verifier-form descriptors |
| `proof-port/error` | Family: `DeliveryProofDisposition`, `DeliveryProofRefusalDetail`, and `DeliveryProofError` with unconsumed single-use witness recovery | `proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09 fail-closed delivery-proof error dispositions |
| `proof-port/port` | Family: `dyn`-compatible `IDeliveryProofPort` (`prove_mint`, `prove_transfer`, `verify`) over `protocol-products/delivery_statements` | `proof-port/declaration`, `proof-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, CD-01, CD-02 dynamically dispatchable delivery-proof port |
| `proof-port/acceptance` | Family: delivery-proof cross-slot form acceptance enforcing KEM, envelope, chain-forms, and verifier-form agreement across slots | `proof-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, CR-09, S32 fold and receipt cross-slot proof form check |
| `proof-port/call` | Family: single `proof-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `proof-port/declaration`, `proof-port/error`, `proof-port/port`, `proof-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | CR-09, CD-01, CD-02 sole delivery-proof entrypoint |

#### kem-port/declaration ownership

- Declares `KemIdentifier` (`name()`) with one distinct identifier per selectable instantiation (`c12_mp_cat5`, `c12_mp_cat3`, `dual_c12_bls12_381`, `bb1_bls12_381_arkworks`, `bb1_bls12_381_halo2curves`, `bb1_bn254_arkworks`, `bb1_bn254_halo2curves`), stating the algebraic capability choice (`ModuleLweCat5`, `ModuleLweCat3`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`), `O(1)` capsule geometry (`R01`), `∞`-hop `reissue` (`R09`), and `IdentityScope` (`Asset` vs `Entitlement`) directly as closed form properties checked by the DAG fold ([families.md](../../agents/standards/families.md)).

#### proof-port/declaration ownership

- Declares `DeliveryProofIdentifier` (`name()`) across `lnp22_ve_cat5` and `lnp22_ve_cat3` (`E77` exact `c_bar = 1` + `E84` 512-bit round-chained QROM Fiat–Shamir 1-step unchained `E_n` proof, zero outer parallel repetition `X31`), `dual_lnp22_schnorr_bls12_381` (`Alternative D` conjunctive `AlternativeDConjunctive` proof `S32`), and per-curve classical `schnorr_bls12_381_{arkworks,halo2curves}` / `schnorr_bn254_{arkworks,halo2curves}` instantiations (`E_o`-chained proofs), expressing curve/lattice category choice and `VerifierForm` as closed form properties matched against `kem-port`, `envelope-port`, `chain-forms-port`, and `chain-port`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
    end

    subgraph prim_ports["Hashing, KDF, Signature & Chain-Forms Family Ports"]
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

    subgraph deliv_ports["KEM, Recipient Envelope & Delivery-Proof Family Ports"]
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
- **Producers:** `hashing-port/declaration`, `hashing-port/error`, `hashing-port/port`, `hashing-port/acceptance`, `hashing-port/call`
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
- **Producers:** `kdf-port/declaration`, `kdf-port/error`, `kdf-port/port`, `kdf-port/acceptance`, `kdf-port/call`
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
- **Producers:** `signature-port/declaration`, `signature-port/error`, `signature-port/port`, `signature-port/acceptance`, `signature-port/call`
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
- **Producers:** `chain-forms-port/declaration`, `chain-forms-port/error`, `chain-forms-port/port`, `chain-forms-port/acceptance`, `chain-forms-port/call`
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
- **Producers:** `kem-port/declaration`, `kem-port/error`, `kem-port/port`, `kem-port/acceptance`, `kem-port/call`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: kem-port](./cryptographic-and-process-concretes.md#import-kem-port)
  - [kem-concretes.md — Import: kem-port](./kem-concretes.md#import-kem-port)
  - [delivery-proof-concretes.md — Import: kem-port](./delivery-proof-concretes.md#import-kem-port)
  - [host-custody-and-submission-adapters.md — Import: kem-port](./host-custody-and-submission-adapters.md#import-kem-port)
  - [workflows-and-composition.md — Import: kem-port](./workflows-and-composition.md#import-kem-port)
  - [shells-services-and-release.md — Import: kem-port](./shells-services-and-release.md#import-kem-port)

### Export: envelope-port
- **Producers:** `envelope-port/declaration`, `envelope-port/error`, `envelope-port/port`, `envelope-port/acceptance`, `envelope-port/call`
- **Downstream consumers:**
  - [ledger-and-swarm-ports.md — Import: envelope-port](./ledger-and-swarm-ports.md#import-envelope-port)
  - [envelope-concretes.md — Import: envelope-port](./envelope-concretes.md#import-envelope-port)
  - [delivery-proof-concretes.md — Import: envelope-port](./delivery-proof-concretes.md#import-envelope-port)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: envelope-port](./onboarding-identity-and-resolution-stage-concretes.md#import-envelope-port)
  - [host-custody-and-submission-adapters.md — Import: envelope-port](./host-custody-and-submission-adapters.md#import-envelope-port)
  - [workflows-and-composition.md — Import: envelope-port](./workflows-and-composition.md#import-envelope-port)
  - [shells-services-and-release.md — Import: envelope-port](./shells-services-and-release.md#import-envelope-port)

### Export: proof-port
- **Producers:** `proof-port/declaration`, `proof-port/error`, `proof-port/port`, `proof-port/acceptance`, `proof-port/call`
- **Downstream consumers:**
  - [delivery-proof-concretes.md — Import: proof-port](./delivery-proof-concretes.md#import-proof-port)
  - [host-custody-and-submission-adapters.md — Import: proof-port](./host-custody-and-submission-adapters.md#import-proof-port)
  - [workflows-and-composition.md — Import: proof-port](./workflows-and-composition.md#import-proof-port)
  - [shells-services-and-release.md — Import: proof-port](./shells-services-and-release.md#import-proof-port)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel port seam into `foundational-cryptographic-ports.md` (`hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`) and `credential-delivery-ports.md` (`kem-port`, `envelope-port`, `proof-port`).

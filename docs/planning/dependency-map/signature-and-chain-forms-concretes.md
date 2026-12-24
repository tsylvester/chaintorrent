# Dependency Subgroup: Remaining Signature & Chain-Forms Thin Concretes

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Thin per-identifier concrete packages implementing the remaining seven of eight cohesive `ISignaturePort` members (three hedged concretes `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384}` taking `entropy-port` in narrow `deps` and declaring `bench.rs`, and four deterministic concretes `concrete-signature-{ed25519,secp256k1,p256,p384}` holding zero `entropy-port` dependency in `deps`, alongside primary `concrete-signature-ml-dsa-87` in [cryptographic-and-process-concretes.md](./cryptographic-and-process-concretes.md)) and both zero-setting `IChainFormsPort` concretes (`concrete-chain-forms-{evm,pq}`) from [cryptographic-delivery-families.md](./cryptographic-delivery-families.md).
All nine packages (`36` flat `<package>/<folder>` source-unit rows) are mapped at **source-unit** resolution (`settings` → `declaration` → `error` → `concrete`), carrying zero algebraic-capability dependencies, zero production edges to sibling concretes or adapters, and zero production consumers outside composition roots.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All nine concrete packages in this subgroup

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec)
- **Consumed by:** `concrete-chain-forms-evm`, `concrete-chain-forms-pq`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All nine concrete packages in this subgroup

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384,ed25519,secp256k1,p256,p384}/concrete`, `concrete-chain-forms-evm/{settings,declaration,concrete}`, `concrete-chain-forms-pq/concrete`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** Hedged `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384}` only (deterministic `concrete-signature-{ed25519,secp256k1,p256,p384}` and `concrete-chain-forms-{evm,pq}` hold zero `entropy-port` dependency)

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384,ed25519,secp256k1,p256,p384}`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `concrete-chain-forms-evm`, `concrete-chain-forms-pq`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `concrete-signature-ml-dsa-65/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03 strict zero-setting configuration refusal |
| `concrete-signature-ml-dsa-65/declaration` | Concrete: static declaration for Category 3 `FIPS 204` `ML-DSA-65` (`ctx ≤ 255 B`, fixed `32 B` inner `entropy-port` selection) | `concrete-signature-ml-dsa-65/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03, LC-13 Category 3 `ML-DSA-65` declaration |
| `concrete-signature-ml-dsa-65/error` | Concrete: `MlDsa65Error` carrying inner `EntropyError` unchanged and recovering `SingleUseSigningMaterial` | `concrete-signature-ml-dsa-65/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03 inner entropy error preservation |
| `concrete-signature-ml-dsa-65/concrete` | Concrete: pure-Rust `fips204` `ML-DSA-65` `ISignaturePort` over private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification and injected `entropy-port/call` (ACVP/Wycheproof); declares `criterion` `bench.rs` | `concrete-signature-ml-dsa-65/settings`, `concrete-signature-ml-dsa-65/declaration`, `concrete-signature-ml-dsa-65/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-03, LC-13, E93 `ML-DSA-65` conformance, `CT-KEY-COMMIT-V1` binding, and microbenchmark |
| `concrete-signature-composite-mldsa87-p384/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03, S40 strict zero-setting configuration refusal |
| `concrete-signature-composite-mldsa87-p384/declaration` | Concrete: static declaration for `RFC 10073` Category 5 OID `.49` `MLDSA87-ECDSA-P384-SHA512` (`CompositeExclusiveNoComponentReuse` `S40`, inner `entropy-port`) | `concrete-signature-composite-mldsa87-p384/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03, LC-13, S40 Category 5 `P-384` composite declaration |
| `concrete-signature-composite-mldsa87-p384/error` | Concrete: `CompositeMlDsa87P384Error` preserving inner `EntropyError` and `S40` component-key isolation refusals | `concrete-signature-composite-mldsa87-p384/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03, S40 composite error and single-use recovery |
| `concrete-signature-composite-mldsa87-p384/concrete` | Concrete: hedged `ISignaturePort` over private `fips204` + `p384` + `sha2` (`SHA-512`), private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification, and `entropy-port/call`; declares `criterion` `bench.rs` | `concrete-signature-composite-mldsa87-p384/settings`, `concrete-signature-composite-mldsa87-p384/declaration`, `concrete-signature-composite-mldsa87-p384/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-03, LC-13, S40, E93 OID `.49` composite conformance, `CT-KEY-COMMIT-V1` binding, and microbenchmark |
| `concrete-signature-composite-mldsa65-p384/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03, S40 strict zero-setting configuration refusal |
| `concrete-signature-composite-mldsa65-p384/declaration` | Concrete: static declaration for `RFC 10073` Category 3 OID `.46` `MLDSA65-ECDSA-P384-SHA512` (`CompositeExclusiveNoComponentReuse` `S40`, inner `entropy-port`) | `concrete-signature-composite-mldsa65-p384/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03, LC-13, S40 Category 3 `P-384` composite declaration |
| `concrete-signature-composite-mldsa65-p384/error` | Concrete: `CompositeMlDsa65P384Error` preserving inner `EntropyError` and `S40` component-key isolation refusals | `concrete-signature-composite-mldsa65-p384/declaration`, [boundary-wrappers](#import-boundary-wrappers), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port) | CR-03, S40 composite error and single-use recovery |
| `concrete-signature-composite-mldsa65-p384/concrete` | Concrete: hedged `ISignaturePort` over private `fips204` + `p384` + `sha2` (`SHA-512`), private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification, and `entropy-port/call`; declares `criterion` `bench.rs` | `concrete-signature-composite-mldsa65-p384/settings`, `concrete-signature-composite-mldsa65-p384/declaration`, `concrete-signature-composite-mldsa65-p384/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [signature-port](#import-signature-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-03, LC-13, S40, E93 OID `.46` composite conformance, `CT-KEY-COMMIT-V1` binding, and microbenchmark |
| `concrete-signature-ed25519/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03 strict zero-setting configuration refusal |
| `concrete-signature-ed25519/declaration` | Concrete: static declaration for deterministic `RFC 8032` `Ed25519` (`SignatureCollaboratorSet::None`, zero `entropy-port` dep) | `concrete-signature-ed25519/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port) | CR-03, IW-07, LC-13 deterministic `Ed25519` declaration |
| `concrete-signature-ed25519/error` | Concrete: `Ed25519Error` confining `ed25519-dalek` failures and recovering `SingleUseSigningMaterial` | `concrete-signature-ed25519/declaration`, [boundary-wrappers](#import-boundary-wrappers), [signature-port](#import-signature-port) | CR-03 typed `Ed25519` error fidelity |
| `concrete-signature-ed25519/concrete` | Concrete: deterministic `ISignaturePort` over private `ed25519-dalek` and private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification with zero `entropy-port` in `deps` (Wycheproof + contract runners) | `concrete-signature-ed25519/settings`, `concrete-signature-ed25519/declaration`, `concrete-signature-ed25519/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-03, IW-07, LC-13 deterministic `Ed25519` conformance and `CT-KEY-COMMIT-V1` binding |
| `concrete-signature-secp256k1/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03, X33 strict zero-setting configuration refusal |
| `concrete-signature-secp256k1/declaration` | Concrete: static declaration for deterministic `secp256k1` (`SignatureCollaboratorSet::None`, Stage-1 `Base` layer only, `0` recovery, `0` rotation/migration authority `X33`) | `concrete-signature-secp256k1/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port) | CR-03, IW-07, LC-13, X33 `Base`-scoped `secp256k1` declaration |
| `concrete-signature-secp256k1/error` | Concrete: `Secp256k1Error` confining `k256`/`alloy-signer` failures and recovering `SingleUseSigningMaterial` | `concrete-signature-secp256k1/declaration`, [boundary-wrappers](#import-boundary-wrappers), [signature-port](#import-signature-port) | CR-03, X33 typed `secp256k1` error fidelity |
| `concrete-signature-secp256k1/concrete` | Concrete: deterministic `ISignaturePort` over private `k256`/`alloy-signer` and private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification with zero `entropy-port` in `deps` and zero `pq_key_commitment` rotation authority `X33` | `concrete-signature-secp256k1/settings`, `concrete-signature-secp256k1/declaration`, `concrete-signature-secp256k1/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-03, IW-07, LC-13, X33 deterministic `secp256k1` conformance and `CT-KEY-COMMIT-V1` binding |
| `concrete-signature-p256/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03, LC08 strict zero-setting configuration refusal |
| `concrete-signature-p256/declaration` | Concrete: static declaration for deterministic `RFC 6979` `ECDSA P-256` (`SignatureCollaboratorSet::None`, `LC08` upstream attestation & `Base`/voucher scoping) | `concrete-signature-p256/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port) | CR-03, IW-07, LC-13, LC08 deterministic `P-256` declaration |
| `concrete-signature-p256/error` | Concrete: `P256Error` confining RustCrypto `p256` failures and recovering `SingleUseSigningMaterial` | `concrete-signature-p256/declaration`, [boundary-wrappers](#import-boundary-wrappers), [signature-port](#import-signature-port) | CR-03, LC08 typed `P-256` error fidelity |
| `concrete-signature-p256/concrete` | Concrete: deterministic `ISignaturePort` over private RustCrypto `p256` and private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification with zero `entropy-port` in `deps` (Wycheproof + contract runners) | `concrete-signature-p256/settings`, `concrete-signature-p256/declaration`, `concrete-signature-p256/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-03, IW-07, LC-13, LC08 deterministic `P-256` conformance and `CT-KEY-COMMIT-V1` binding |
| `concrete-signature-p384/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [signature-port](#import-signature-port) | CR-03, LC08 strict zero-setting configuration refusal |
| `concrete-signature-p384/declaration` | Concrete: static declaration for deterministic `RFC 6979` `ECDSA P-384` (`SignatureCollaboratorSet::None`, `LC08` upstream attestation & `Base`/voucher scoping) | `concrete-signature-p384/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port) | CR-03, IW-07, LC-13, LC08 deterministic `P-384` declaration |
| `concrete-signature-p384/error` | Concrete: `P384Error` confining RustCrypto `p384` failures and recovering `SingleUseSigningMaterial` | `concrete-signature-p384/declaration`, [boundary-wrappers](#import-boundary-wrappers), [signature-port](#import-signature-port) | CR-03, LC08 typed `P-384` error fidelity |
| `concrete-signature-p384/concrete` | Concrete: deterministic `ISignaturePort` over private RustCrypto `p384` and private `tiny-keccak` (`cshake`) `CT-KEY-COMMIT-V1` verification with zero `entropy-port` in `deps` (Wycheproof + contract runners) | `concrete-signature-p384/settings`, `concrete-signature-p384/declaration`, `concrete-signature-p384/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [signature-port](#import-signature-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-03, IW-07, LC-13, LC08 deterministic `P-384` conformance and `CT-KEY-COMMIT-V1` binding |
| `concrete-chain-forms-evm/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [chain-forms-port](#import-chain-forms-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-09, LC-13 strict zero-setting configuration refusal |
| `concrete-chain-forms-evm/declaration` | Concrete: static `EvmChainFormsDeclaration` (`ChainFormsIdentifier::Evm`, `EvmWords256`, `eip155:<chain_id>`, zero signature-concrete dependency) | `concrete-chain-forms-evm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-09, LC-13, BS33, S32, X33 `evm` chain-forms declaration |
| `concrete-chain-forms-evm/error` | Concrete: `EvmChainFormsError` preserving unconsumed single-use deployment-allocation, voucher, and intent wrappers | `concrete-chain-forms-evm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [chain-forms-port](#import-chain-forms-port) | CR-09, LC-13, BS33, X33 `evm` chain-forms error and single-use recovery |
| `concrete-chain-forms-evm/concrete` | Concrete: synchronous `IChainFormsPort` (`bytes20` identity, `ChainedSchnorr`/`UnchainedLnp22`/`AlternativeDConjunctive` transcripts, EIP-712 explicit-`IntentNonce` intents) over `canonical-codec/evm_abi` | `concrete-chain-forms-evm/settings`, `concrete-chain-forms-evm/declaration`, `concrete-chain-forms-evm/error`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-09, LC-13, BS33, S32, X33 `evm` transcript and signed-intent conformance |
| `concrete-chain-forms-pq/settings` | Concrete: zero-setting admission refusing extra configuration keys (`fuzz/fuzz_targets/settings.rs`) | [chain-forms-port](#import-chain-forms-port) | CR-09, LC-13, LC04 strict zero-setting configuration refusal |
| `concrete-chain-forms-pq/declaration` | Concrete: static `PqChainFormsDeclaration` (`ChainFormsIdentifier::Pq`, `PqWords512`, `CAIP-2` `chainpq:<chain_id>` `ML-DSA-87`-only authority `BS32`/`X33`) | `concrete-chain-forms-pq/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port) | CR-09, LC-13, LC04, BS32, BS33, S32, X33 `pq` chain-forms declaration |
| `concrete-chain-forms-pq/error` | Concrete: `PqChainFormsError` preserving unconsumed single-use deployment-allocation, voucher, and intent wrappers | `concrete-chain-forms-pq/declaration`, [boundary-wrappers](#import-boundary-wrappers), [chain-forms-port](#import-chain-forms-port) | CR-09, LC-13, LC04, BS32, BS33, X33 `pq` chain-forms error and single-use recovery |
| `concrete-chain-forms-pq/concrete` | Concrete: synchronous `IChainFormsPort` (`bytes64` native identity `LC04`, 512-bit `QRVM` `UnchainedLnp22`/`AlternativeDConjunctive` transcripts `BS33`, `chainpq:<chain_id>` `ML-DSA-87` intents `BS32`) over `canonical-codec/field_frame` | `concrete-chain-forms-pq/settings`, `concrete-chain-forms-pq/declaration`, `concrete-chain-forms-pq/error`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | CR-09, LC-13, LC04, BS32, BS33, S32, X33 `pq` transcript and signed-intent conformance |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_cc["canonical-codec"]
        u_pp["protocol-products"]
        u_tc["telemetry-capture (test-support)"]
        u_ent["entropy-port"]
        u_sig["signature-port"]
        u_cf["chain-forms-port"]
    end

    subgraph sig_hedged["Hedged PQ & RFC 10073 P-384 Composite Signature Concretes (entropy-port)"]
        direction TB
        s65_s["concrete-signature-ml-dsa-65/settings"] --> s65_d["concrete-signature-ml-dsa-65/declaration"] --> s65_e["concrete-signature-ml-dsa-65/error"] --> s65_c["concrete-signature-ml-dsa-65/concrete"]
        sc87_s["concrete-signature-composite-mldsa87-p384/settings"] --> sc87_d["concrete-signature-composite-mldsa87-p384/declaration"] --> sc87_e["concrete-signature-composite-mldsa87-p384/error"] --> sc87_c["concrete-signature-composite-mldsa87-p384/concrete"]
        sc65_s["concrete-signature-composite-mldsa65-p384/settings"] --> sc65_d["concrete-signature-composite-mldsa65-p384/declaration"] --> sc65_e["concrete-signature-composite-mldsa65-p384/error"] --> sc65_c["concrete-signature-composite-mldsa65-p384/concrete"]
    end

    subgraph sig_det["Deterministic Classical Signature Concretes (0 entropy-port)"]
        direction TB
        sed_s["concrete-signature-ed25519/settings"] --> sed_d["concrete-signature-ed25519/declaration"] --> sed_e["concrete-signature-ed25519/error"] --> sed_c["concrete-signature-ed25519/concrete"]
        sk1_s["concrete-signature-secp256k1/settings"] --> sk1_d["concrete-signature-secp256k1/declaration"] --> sk1_e["concrete-signature-secp256k1/error"] --> sk1_c["concrete-signature-secp256k1/concrete"]
        sp2_s["concrete-signature-p256/settings"] --> sp2_d["concrete-signature-p256/declaration"] --> sp2_e["concrete-signature-p256/error"] --> sp2_c["concrete-signature-p256/concrete"]
        sp3_s["concrete-signature-p384/settings"] --> sp3_d["concrete-signature-p384/declaration"] --> sp3_e["concrete-signature-p384/error"] --> sp3_c["concrete-signature-p384/concrete"]
    end

    subgraph chain_forms["Zero-Setting EVM & Chain_PQ Chain-Forms Concretes"]
        direction TB
        cfe_s["concrete-chain-forms-evm/settings"] --> cfe_d["concrete-chain-forms-evm/declaration"] --> cfe_e["concrete-chain-forms-evm/error"] --> cfe_c["concrete-chain-forms-evm/concrete"]
        cfp_s["concrete-chain-forms-pq/settings"] --> cfp_d["concrete-chain-forms-pq/declaration"] --> cfp_e["concrete-chain-forms-pq/error"] --> cfp_c["concrete-chain-forms-pq/concrete"]
    end

    u_bw --> sig_hedged
    u_pp --> sig_hedged
    u_ent --> sig_hedged
    u_sig --> sig_hedged
    u_bw --> sig_det
    u_pp --> sig_det
    u_sig --> sig_det
    u_bw --> chain_forms
    u_cc --> cfe_c
    u_cc --> cfp_c
    u_pp --> chain_forms
    u_cf --> chain_forms
    u_tc -.->|test-support| sig_hedged
    u_tc -.->|test-support| sig_det
    u_tc -.->|test-support| chain_forms

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    sig_hedged --> d_wf
    sig_det --> d_wf
    chain_forms --> d_wf
    sig_hedged --> d_shells
    sig_det --> d_shells
    chain_forms --> d_shells
```

---

## Outbound Peer Connections

### Export: signature-and-chain-forms-concretes
- **Producers:** `concrete-signature-ml-dsa-65/{settings,declaration,error,concrete}`, `concrete-signature-composite-mldsa87-p384/{settings,declaration,error,concrete}`, `concrete-signature-composite-mldsa65-p384/{settings,declaration,error,concrete}`, `concrete-signature-ed25519/{settings,declaration,error,concrete}`, `concrete-signature-secp256k1/{settings,declaration,error,concrete}`, `concrete-signature-p256/{settings,declaration,error,concrete}`, `concrete-signature-p384/{settings,declaration,error,concrete}`, `concrete-chain-forms-evm/{settings,declaration,error,concrete}`, `concrete-chain-forms-pq/{settings,declaration,error,concrete}`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: signature-and-chain-forms-concretes](./workflows-and-composition.md#import-signature-and-chain-forms-concretes)
  - [shells-services-and-release.md — Import: signature-and-chain-forms-concretes](./shells-services-and-release.md#import-signature-and-chain-forms-concretes)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`36` internal nodes across `9` concrete packages) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel concrete seam into `hedged-and-chain-forms-concretes.md` (`concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384}`, `concrete-chain-forms-{evm,pq}`) and `deterministic-signature-concretes.md` (`concrete-signature-{ed25519,secp256k1,p256,p384}`).

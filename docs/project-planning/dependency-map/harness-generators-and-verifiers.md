# Dependency Subgroup: Validation Harness — Benchmarks, Delivery, Generators & Verifiers

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** The capability-exercising and artifact-producing half of `apps/harness-crypto` mapped at **ticket** resolution: curve benchmarks (`benchmark`), canonical mint and transfer delivery drivers (`delivery/mint`, `delivery/transfer`), the complete `harness-crypto/generate` family (`solidity/*`, lookup, selection admission, composition admission, `factory`), the complete `harness-crypto/verifier` family (`evm` authoring `IDeliveryVerifier.json`, lookup, selection admission, composition admission, `factory`), per-cell measurement (`measure`), and release-evidence reporting (`report`). Split from [harness-config-and-runner.md](./harness-config-and-runner.md) under the 40-node growth protocol along the one-way producer → config/runner seam (Rule A & Rule B).

---

## Inbound Peer Connections

### Import: domain/secret
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/secret](./foundation-and-core-primitives.md#export-domainsecret)
- **Consumed by:** `harness-crypto/delivery/mint`, `harness-crypto/delivery/transfer`

### Import: domain/suite_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/suite_identifier](./foundation-and-core-primitives.md#export-domainsuite_identifier)
- **Consumed by:** `harness-crypto/generate/solidity`

### Import: random/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: random/factory](./foundation-and-core-primitives.md#export-randomfactory)
- **Consumed by:** `harness-crypto/benchmark`, `harness-crypto/delivery/mint`, `harness-crypto/delivery/transfer`, `harness-crypto/generate/solidity/{group_vectors,mapping_vectors,possession_vectors,challenge_vectors}`, `harness-crypto/generate/solidity`, `harness-crypto/measure`

### Import: encoding/lookup_encoding_declaration
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/lookup_encoding_declaration](./foundation-and-core-primitives.md#export-encodinglookup_encoding_declaration)
- **Consumed by:** `harness-crypto/generate/admit_generate_composition`, `harness-crypto/verifier/admit_verifier_composition`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `harness-crypto/generate/solidity/{constants,group_vectors,rejection_vectors,mapping_vectors,possession_vectors,challenge_vectors,proof_vectors,settings}`, `harness-crypto/generate/solidity`, `harness-crypto/verifier/evm`

### Import: pairing/lookup_pairing_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: pairing/lookup_pairing_declaration](./cryptographic-delivery-families.md#export-pairinglookup_pairing_declaration)
- **Consumed by:** `harness-crypto/verifier/admit_verifier_composition`

### Import: pairing/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: pairing/factory](./cryptographic-delivery-families.md#export-pairingfactory)
- **Consumed by:** `harness-crypto/benchmark`, `harness-crypto/delivery/{mint,transfer}`, `harness-crypto/generate/solidity/{constants,group_vectors,rejection_vectors,mapping_vectors,possession_vectors,challenge_vectors,proof_vectors}`, `harness-crypto/generate/solidity`, `harness-crypto/measure`

### Import: hash-to-scalar/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: hash-to-scalar/factory](./cryptographic-delivery-families.md#export-hash-to-scalarfactory)
- **Consumed by:** `harness-crypto/generate/solidity/{mapping_vectors,challenge_vectors}`, `harness-crypto/generate/solidity`

### Import: kem/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: kem/factory](./cryptographic-delivery-families.md#export-kemfactory)
- **Consumed by:** `harness-crypto/delivery/{mint,transfer}`, `harness-crypto/generate/solidity/{constants,mapping_vectors,proof_vectors}`, `harness-crypto/generate/solidity`, `harness-crypto/measure`

### Import: envelope/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope/factory](./cryptographic-delivery-families.md#export-envelopefactory)
- **Consumed by:** `harness-crypto/delivery/{mint,transfer}`, `harness-crypto/generate/solidity/{constants,mapping_vectors,possession_vectors,proof_vectors}`, `harness-crypto/generate/solidity`, `harness-crypto/measure`

### Import: chain-forms/lookup_chain_forms_declaration
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/lookup_chain_forms_declaration](./cryptographic-delivery-families.md#export-chain-formslookup_chain_forms_declaration)
- **Consumed by:** `harness-crypto/generate/admit_generate_composition`, `harness-crypto/verifier/admit_verifier_composition`

### Import: chain-forms/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms/factory](./cryptographic-delivery-families.md#export-chain-formsfactory)
- **Consumed by:** `harness-crypto/delivery/{mint,transfer}`, `harness-crypto/generate/solidity/{constants,challenge_vectors,proof_vectors,settings}`, `harness-crypto/generate/solidity`, `harness-crypto/generate/factory`, `harness-crypto/verifier/evm`, `harness-crypto/measure`

### Import: proof/factory
- **Upstream source:** [cryptographic-delivery-families.md — Export: proof/factory](./cryptographic-delivery-families.md#export-prooffactory)
- **Consumed by:** `harness-crypto/delivery/{mint,transfer}`, `harness-crypto/generate/solidity/{constants,mapping_vectors,challenge_vectors,proof_vectors}`, `harness-crypto/generate/solidity`, `harness-crypto/verifier/evm`, `harness-crypto/measure`

### Import: chain/lookup_chain_declaration
- **Upstream source:** [chain-client-family.md — Export: chain/lookup_chain_declaration](./chain-client-family.md#export-chainlookup_chain_declaration)
- **Consumed by:** `harness-crypto/verifier/admit_verifier_composition`

### Import: chain/factory
- **Upstream source:** [chain-client-family.md — Export: chain/factory](./chain-client-family.md#export-chainfactory)
- **Consumed by:** `harness-crypto/verifier/evm`, `harness-crypto/verifier/factory`

---

## Components

| Ticket | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `harness-crypto/benchmark` | Scalar mul, MSM, and pairing timing over every selected pairing concrete constructed via `pairing/factory` (names no library); creates `apps/harness-crypto` | [pairing/factory](#import-pairingfactory), [random/factory](#import-randomfactory) | Each selected pairing concrete's measurements recorded |
| `harness-crypto/delivery/mint` | See [harness-crypto/delivery/mint ownership](#harness-cryptodeliverymint-ownership) below | [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [pairing/factory](#import-pairingfactory), [chain-forms/factory](#import-chain-formsfactory), [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret) | CD-01 mint delivery returning statement, proof, holder, uniforms, and copied witnesses |
| `harness-crypto/delivery/transfer` | See [harness-crypto/delivery/transfer ownership](#harness-cryptodeliverytransfer-ownership) below | `harness-crypto/delivery/mint`, [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [pairing/factory](#import-pairingfactory), [chain-forms/factory](#import-chain-formsfactory), [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret) | CD-02 chainable sale/grant transfer delivery with copied witnesses |
| `harness-crypto/generate/solidity/render` | See [harness-crypto/generate/solidity/render ownership](#harness-cryptogeneratesolidityrender-ownership) below | `harness-crypto/benchmark` | CR-09 parity inputs: pure Solidity constants and vector-record library rendering |
| `harness-crypto/generate/solidity/constants` | See [harness-crypto/generate/solidity/constants ownership](#harness-cryptogeneratesolidityconstants-ownership) below | `harness-crypto/generate/solidity/render`, [encoding/factory](#import-encodingfactory), [pairing/factory](#import-pairingfactory), [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [chain-forms/factory](#import-chain-formsfactory) | CR-09 parity inputs; CR-11 tags/modulus; LC-13 key id and signed-intent typed data |
| `harness-crypto/generate/solidity/group_vectors` | Drawn group-op and pairing-product vector records (`G1` add/mul and pairing check for all curves; `G2` add and `G1`/`G2` MSM where second-group verifier arithmetic is declared); declares `VectorCount`, `MsmTermCount`, and `VectorKind` in `generate/factory` | `harness-crypto/generate/solidity/render`, [encoding/factory](#import-encodingfactory), [pairing/factory](#import-pairingfactory), [random/factory](#import-randomfactory) | CR-10 on-chain group and pairing vectors |
| `harness-crypto/generate/solidity/rejection_vectors` | Enumerated decode-rejection vector records per source group and scalar (outside-subgroup reference encodings where proper subgroup, plus non-canonical scalar order) | `harness-crypto/generate/solidity/render`, [encoding/factory](#import-encodingfactory), [pairing/factory](#import-pairingfactory) | CR-10 subgroup and non-canonical scalar rejection vectors |
| `harness-crypto/generate/solidity/mapping_vectors` | Drawn hash-to-scalar records across all declared family domain tags plus configured-input KEM identity-mapping records over pre-admitted `AdmittedKemIdentity` values | `harness-crypto/generate/solidity/render`, `harness-crypto/delivery/mint`, [encoding/factory](#import-encodingfactory), [hash-to-scalar/factory](#import-hash-to-scalarfactory), [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [pairing/factory](#import-pairingfactory), [random/factory](#import-randomfactory) | CR-08, CR-11 identity-mapping and domain-tag binding vectors |
| `harness-crypto/generate/solidity/possession_vectors` | Drawn envelope-key and proof-of-possession vector records from recorded secret draws (adapter-internal nonces unrecorded) | `harness-crypto/generate/solidity/render`, [encoding/factory](#import-encodingfactory), [envelope/factory](#import-envelopefactory), [pairing/factory](#import-pairingfactory), [random/factory](#import-randomfactory) | LC-08 on-chain PoP vectors |
| `harness-crypto/generate/solidity/challenge_vectors` | Drawn standalone mint/transfer transcript and Fiat–Shamir challenge records; declares `CanonicalDeliveryContext` and `DeliveryContextField` until moved by their first config/run consumers | `harness-crypto/generate/solidity/render`, `harness-crypto/delivery/mint`, [proof/factory](#import-prooffactory), [encoding/factory](#import-encodingfactory), [hash-to-scalar/factory](#import-hash-to-scalarfactory), [chain-forms/factory](#import-chain-formsfactory), [pairing/factory](#import-pairingfactory), [random/factory](#import-randomfactory) | CR-09, CR-11 transcript challenge vectors |
| `harness-crypto/generate/solidity/proof_vectors` | Drawn mint-proof (6 uniforms from `delivery/mint`) and transfer-proof (9 uniforms from `delivery/mint` + `delivery/transfer`) records in precompile encodings | `harness-crypto/generate/solidity/render`, `harness-crypto/delivery/mint`, `harness-crypto/delivery/transfer`, [encoding/factory](#import-encodingfactory), [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [pairing/factory](#import-pairingfactory), [chain-forms/factory](#import-chain-formsfactory) | CR-09 mint and transfer proof parity vectors |
| `harness-crypto/generate/solidity/settings` | See [harness-crypto/generate/solidity/settings ownership](#harness-cryptogeneratesoliditysettings-ownership) below | `harness-crypto/generate/solidity/render`, `harness-crypto/generate/solidity/group_vectors`, [encoding/factory](#import-encodingfactory), [chain-forms/factory](#import-chain-formsfactory) | Generate concrete settings admitted within declared bounds; generate declaration authored |
| `harness-crypto/generate/solidity` | See [harness-crypto/generate/solidity ownership](#harness-cryptogeneratesolidity-ownership) below | `harness-crypto/generate/solidity/{settings,constants,group_vectors,rejection_vectors,mapping_vectors,possession_vectors,challenge_vectors,proof_vectors}`, `harness-crypto/delivery/mint`, [pairing/factory](#import-pairingfactory), [random/factory](#import-randomfactory), [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [hash-to-scalar/factory](#import-hash-to-scalarfactory), [encoding/factory](#import-encodingfactory), [chain-forms/factory](#import-chain-formsfactory), [domain/suite_identifier](#import-domainsuite_identifier) | CR-09, CR-10, CR-11 committed vector files and rendered Solidity libraries |
| `harness-crypto/generate/lookup_generate_declaration` | Generate declaration lookup from member identifier without construction | `harness-crypto/generate/solidity` | Generate requirements and emitted suite identity read before construction |
| `harness-crypto/generate/admit_generate_selection` | Generate selection admission narrowing the member's own settings table via its guard and invoking its settings admission over its looked-up declaration | `harness-crypto/generate/solidity/settings`, `harness-crypto/generate/solidity`, `harness-crypto/generate/lookup_generate_declaration` | Settings-carrying generate selection built only inside `generate` |
| `harness-crypto/generate/admit_generate_composition` | Generate composition admission comparing required chain-forms and versioned encoding identifiers against resolved declarations before construction or file writes | `harness-crypto/generate/solidity`, `harness-crypto/generate/lookup_generate_declaration`, `harness-crypto/generate/admit_generate_selection`, [chain-forms/lookup_chain_forms_declaration](#import-chain-formslookup_chain_forms_declaration), [encoding/lookup_encoding_declaration](#import-encodinglookup_encoding_declaration) | Incompatible forms or encoder refused as `Incompatible` before file emission |
| `harness-crypto/generate/factory` | Generate factory checking per-kind count/set configuration, calling composition admission before construction, handing the generic `Forms`-matched concrete to `IGenerateConsumer`, and running the family integration test | `harness-crypto/generate/solidity`, [chain-forms/factory](#import-chain-formsfactory), `harness-crypto/generate/admit_generate_selection`, `harness-crypto/generate/lookup_generate_declaration`, `harness-crypto/generate/admit_generate_composition` | CR-09 parity-input generation surface |
| `harness-crypto/verifier/evm` | See [harness-crypto/verifier/evm ownership](#harness-cryptoverifierevm-ownership) below | [proof/factory](#import-prooffactory), [encoding/factory](#import-encodingfactory), [chain-forms/factory](#import-chain-formsfactory), [chain/factory](#import-chainfactory) | CD-03 cross-verification client and `IDeliveryVerifier.json` ABI description |
| `harness-crypto/verifier/lookup_verifier_declaration` | Verifier declaration lookup from member identifier without construction | `harness-crypto/verifier/evm` | Verifier requirements read before construction |
| `harness-crypto/verifier/admit_verifier_selection` | Verifier selection admission refusing supplied settings (EVM concrete has no settable values) and returning the member selection | `harness-crypto/verifier/evm`, `harness-crypto/verifier/lookup_verifier_declaration` | Verifier selection built only inside `verifier` |
| `harness-crypto/verifier/admit_verifier_composition` | Verifier composition admission comparing required chain, forms, encoding, curve, verifier-form, and contract-suite value identifiers against resolved declarations | `harness-crypto/verifier/evm`, `harness-crypto/verifier/lookup_verifier_declaration`, `harness-crypto/verifier/admit_verifier_selection`, [chain/lookup_chain_declaration](#import-chainlookup_chain_declaration), [chain-forms/lookup_chain_forms_declaration](#import-chain-formslookup_chain_forms_declaration), [encoding/lookup_encoding_declaration](#import-encodinglookup_encoding_declaration), [pairing/lookup_pairing_declaration](#import-pairinglookup_pairing_declaration), `harness-crypto/generate/lookup_generate_declaration` | Incompatible chain, encoding, curve, or contract suite refused before effort |
| `harness-crypto/verifier/factory` | Verifier factory calling composition admission before constructing the concrete over the borrowed chain and deployed location `params`; public surface and integration test | `harness-crypto/verifier/evm`, `harness-crypto/verifier/admit_verifier_selection`, `harness-crypto/verifier/lookup_verifier_declaration`, `harness-crypto/verifier/admit_verifier_composition`, [chain/factory](#import-chainfactory) | CD-03 cross-verification factory contract |
| `harness-crypto/measure` | Monotonic-clock timing (`prove_mint`, `prove_transfer`, `verify`, `decapsulate`), byte-size capture (capsule, envelope, proofs), and deployed-verifier cost capture over fresh untimed `delivery/{mint,transfer}` inputs | `harness-crypto/delivery/mint`, `harness-crypto/delivery/transfer`, [kem/factory](#import-kemfactory), [envelope/factory](#import-envelopefactory), [proof/factory](#import-prooffactory), [pairing/factory](#import-pairingfactory), [chain-forms/factory](#import-chain-formsfactory), [random/factory](#import-randomfactory), `harness-crypto/verifier/factory` | CD-07, RO-03 per-cell timing, size, and gas/fee capture |
| `harness-crypto/report` | Release-evidence report recording measurements, piece-group size and curve defaults in force, and data-supported adjustments (selecting nothing against a threshold) | `harness-crypto/measure` | AS-21 release-evidence measurement report |

#### harness-crypto/delivery/mint ownership

- Generic over `IChainForms` over borrowed KEM, envelope, proof, and randomness adapters: sets up parameter set, derives identity element, issues credential, generates/admits recipient keys, wraps credential, and proves mint statement (drawing master, `u0`, `u1`, issue, recipient `x`, `y` in order).
- Owns `AdmittedKemIdentity` (`Clone + Copy`), `DeliveryHolder`, `MintDelivery`, and `MintWitnesses` (copying witnesses via `Secret::try_new`), and adds manual `Clone` for `DeliveryContext` plus `Clone + Copy` on `SetupScope`/`KemIdentity`; creates `delivery` module.

#### harness-crypto/delivery/transfer ownership

- Generic over `IChainForms` from a `DeliveryHolder`: unwraps holder envelope, rerandomizes credential, generates/admits buyer keys, wraps credential, and proves transfer statement (drawing buyer `x`, `y`, and rerandomization in order), returning chainable buyer `DeliveryHolder`, uniforms, and copied `TransferWitnesses` (`TransferDelivery`).

#### harness-crypto/generate/solidity/render ownership

- Pure renderer (touching no OS facility or adapter) emitting Solidity constants and vector-record libraries with configured SPDX license and pragma, `abi.decode` per-line record decoders over resolved `SolidityAbiType` names (`Text`/`Bytes` in `memory`), and file-name path constants; creates `generate/solidity`.

#### harness-crypto/generate/solidity/constants ownership

- Collects domain tags from KEM, envelope, and proof declarations, delivery-statement version and `uint16` purpose codes, mint/transfer field-type sequences from the borrowed encoder, EIP-712 signed-intent metadata from `IChainForms`, nonce/expiry/canonical ABI type names, and the cell values record (curve spelling, precompile encoding spelling, scalar order, generators, second-group flag).

#### harness-crypto/generate/solidity/settings ownership

- Trusted-form settings admission and untrusted-table guard for `generate/solidity` (per-kind names, library names, file-name and generated-directory types, Foundry root, compiler version, license id); authors `GenerateDeclaration`, member identifier, vector-kind sizing/second-group gate in `generate/factory`, and Solidity concrete declaration constant.

#### harness-crypto/generate/solidity ownership

- Filesystem-writing Solidity generate adapter generic over `IChainForms`: invokes its vector and constants functions, encodes records to `0x`-hex lines per cell directory (`<generated>/<pairing>/<encoding>`), renders `Constants` and `VectorRecords` libraries outside cell directories, authors `IGenerateAdapter`, per-kind settings type, and family mock, calling no factory and holding zero literals.

#### harness-crypto/verifier/evm ownership

- Authors complete `contracts/evm/abi/IDeliveryVerifier.json` and binds it via `alloy::sol!` (zero contract source or toolchain files), submitting statements/proofs to the `params`-supplied deployed address on the borrowed chain adapter and returning acceptance plus the verifier cost description carrying `chain`'s estimated-fee description; authors verifier interface, declaration, member id, and mock; pins `alloy`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_sec["domain/{secret,suite_identifier}"]
        u_rand["random/factory"]
        u_enc["encoding/{lookup,factory}"]
        u_crypto["{pairing,hash-to-scalar,kem,envelope,chain-forms,proof} surfaces"]
        u_chain["chain/{lookup,factory}"]
    end

    subgraph bench_deliv["Benchmark & Delivery Drivers"]
        direction TB
        bench["harness-crypto/benchmark"]
        h_mint["harness-crypto/delivery/mint"]
        h_xfer["harness-crypto/delivery/transfer"]
        h_mint --> h_xfer
    end

    subgraph gen_fam["harness-crypto/generate Family"]
        direction TB
        gen_render["generate/solidity/render"]
        gen_const["generate/solidity/constants"]
        gen_group["generate/solidity/group_vectors"]
        gen_vecs["generate/solidity/{rejection,mapping,possession,challenge,proof}_vectors"]
        gen_set["generate/solidity/settings"]
        gen_sol["generate/solidity"]
        gen_look["generate/lookup_generate_declaration"]
        gen_sel["generate/admit_generate_selection"]
        gen_comp["generate/admit_generate_composition"]
        gen_fac["generate/factory"]

        bench --> gen_render
        gen_render --> gen_const --> gen_sol
        gen_render --> gen_group --> gen_set --> gen_sol
        gen_render --> gen_vecs --> gen_sol
        h_mint --> gen_vecs
        h_xfer --> gen_vecs
        gen_sol --> gen_look --> gen_sel --> gen_comp --> gen_fac
    end

    subgraph ver_measure["harness-crypto/verifier Family, Measure & Report"]
        direction TB
        hv_evm["verifier/evm"]
        hv_look["verifier/lookup_verifier_declaration"]
        hv_sel["verifier/admit_verifier_selection"]
        hv_comp["verifier/admit_verifier_composition"]
        hv_fac["verifier/factory"]
        h_meas["harness-crypto/measure"]
        h_rep["harness-crypto/report"]

        hv_evm --> hv_look --> hv_sel --> hv_comp --> hv_fac --> h_meas --> h_rep
        gen_look --> hv_comp
        h_xfer --> h_meas
    end

    u_rand --> bench
    u_crypto --> bench
    u_sec --> h_mint
    u_crypto --> h_mint
    u_enc --> gen_sol
    u_chain --> hv_evm
    u_crypto --> hv_evm

    subgraph downstream["Downstream Peer Consumers"]
        d_hcfg["harness-config-and-runner.md"]
        d_contracts["contract-suites.md"]
        d_shells["shells-services-and-release.md"]
    end

    bench --> d_hcfg
    h_mint --> d_hcfg
    gen_fac --> d_hcfg
    hv_fac --> d_hcfg
    h_meas --> d_hcfg
    h_rep --> d_hcfg
    gen_const --> d_contracts
    gen_fac --> d_contracts
    hv_evm --> d_contracts
    h_rep --> d_shells
```

---

## Outbound Peer Connections

### Export: harness-crypto/benchmark
- **Producer:** `harness-crypto/benchmark`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/benchmark](./harness-config-and-runner.md#import-harness-cryptobenchmark)

### Export: harness-crypto/delivery/mint
- **Producer:** `harness-crypto/delivery/mint`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/delivery/mint](./harness-config-and-runner.md#import-harness-cryptodeliverymint)

### Export: harness-crypto/generate/solidity/constants
- **Producer:** `harness-crypto/generate/solidity/constants`
- **Downstream consumers:**
  - [contract-suites.md — Import: harness-crypto/generate/solidity/constants](./contract-suites.md#import-harness-cryptogeneratesolidityconstants)

### Export: harness-crypto/generate/solidity/group_vectors
- **Producer:** `harness-crypto/generate/solidity/group_vectors`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/generate/solidity/group_vectors](./harness-config-and-runner.md#import-harness-cryptogeneratesoliditygroup_vectors)

### Export: harness-crypto/generate/solidity/challenge_vectors
- **Producer:** `harness-crypto/generate/solidity/challenge_vectors`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/generate/solidity/challenge_vectors](./harness-config-and-runner.md#import-harness-cryptogeneratesoliditychallenge_vectors)

### Export: harness-crypto/generate/lookup_generate_declaration
- **Producer:** `harness-crypto/generate/lookup_generate_declaration`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/generate/lookup_generate_declaration](./harness-config-and-runner.md#import-harness-cryptogeneratelookup_generate_declaration)

### Export: harness-crypto/generate/admit_generate_selection
- **Producer:** `harness-crypto/generate/admit_generate_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/generate/admit_generate_selection](./harness-config-and-runner.md#import-harness-cryptogenerateadmit_generate_selection)

### Export: harness-crypto/generate/admit_generate_composition
- **Producer:** `harness-crypto/generate/admit_generate_composition`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/generate/admit_generate_composition](./harness-config-and-runner.md#import-harness-cryptogenerateadmit_generate_composition)

### Export: harness-crypto/generate/factory
- **Producer:** `harness-crypto/generate/factory`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/generate/factory](./harness-config-and-runner.md#import-harness-cryptogeneratefactory)
  - [contract-suites.md — Import: harness-crypto/generate/factory](./contract-suites.md#import-harness-cryptogeneratefactory)

### Export: harness-crypto/verifier/evm-abi-description
- **Producer:** `harness-crypto/verifier/evm` (`contracts/evm/abi/IDeliveryVerifier.json`)
- **Downstream consumers:**
  - [contract-suites.md — Import: harness-crypto/verifier/evm-abi-description](./contract-suites.md#import-harness-cryptoverifierevm-abi-description)

### Export: harness-crypto/verifier/lookup_verifier_declaration
- **Producer:** `harness-crypto/verifier/lookup_verifier_declaration`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/verifier/lookup_verifier_declaration](./harness-config-and-runner.md#import-harness-cryptoverifierlookup_verifier_declaration)

### Export: harness-crypto/verifier/admit_verifier_selection
- **Producer:** `harness-crypto/verifier/admit_verifier_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/verifier/admit_verifier_selection](./harness-config-and-runner.md#import-harness-cryptoverifieradmit_verifier_selection)

### Export: harness-crypto/verifier/admit_verifier_composition
- **Producer:** `harness-crypto/verifier/admit_verifier_composition`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/verifier/admit_verifier_composition](./harness-config-and-runner.md#import-harness-cryptoverifieradmit_verifier_composition)

### Export: harness-crypto/verifier/factory
- **Producer:** `harness-crypto/verifier/factory`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/verifier/factory](./harness-config-and-runner.md#import-harness-cryptoverifierfactory)

### Export: harness-crypto/measure
- **Producer:** `harness-crypto/measure`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/measure](./harness-config-and-runner.md#import-harness-cryptomeasure)

### Export: harness-crypto/report
- **Producer:** `harness-crypto/report`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: harness-crypto/report](./harness-config-and-runner.md#import-harness-cryptoreport)
  - [shells-services-and-release.md — Import: harness-crypto/report](./shells-services-and-release.md#import-harness-cryptoreport)

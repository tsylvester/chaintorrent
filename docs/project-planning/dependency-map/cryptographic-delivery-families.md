# Dependency Subgroup: Cryptographic Delivery Families, Domain Model & Payload Cipher

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Pairing (`adapters/pairing`), hash-to-scalar (`adapters/hash-to-scalar`), credential KEM (`adapters/kem`), recipient envelope (`adapters/envelope`), chain transcript forms (`adapters/chain-forms`), and delivery proof (`adapters/proof`) families at **ticket** resolution, followed by the remaining protocol **domain model** and **payload cipher** (`adapters/cipher`) sprints that depend on those families' exported surfaces.

---

## Inbound Peer Connections

### Import: workspace/cargo
- **Upstream source:** [foundation-and-core-primitives.md — Export: workspace/cargo](./foundation-and-core-primitives.md#export-workspacecargo)
- **Consumed by:** `pairing/bn254_arkworks`

### Import: domain/secret
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/secret](./foundation-and-core-primitives.md#export-domainsecret)
- **Consumed by:** `kem/bb1_depth_one`, `envelope/pairing_elgamal`, `Domain model`

### Import: domain/suite_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/suite_identifier](./foundation-and-core-primitives.md#export-domainsuite_identifier)
- **Consumed by:** `proof/mint_statement`

### Import: domain/parameter_set_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/parameter_set_identifier](./foundation-and-core-primitives.md#export-domainparameter_set_identifier)
- **Consumed by:** `proof/mint_statement`

### Import: random/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: random/factory](./foundation-and-core-primitives.md#export-randomfactory)
- **Consumed by:** `pairing/bn254_arkworks`, `kem/bb1_depth_one`, `envelope/pairing_elgamal`, `proof/schnorr_fs`

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `kem/bb1_depth_one`, `proof/mint_statement`

### Import: encoding/lookup_encoding_declaration
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/lookup_encoding_declaration](./foundation-and-core-primitives.md#export-encodinglookup_encoding_declaration)
- **Consumed by:** `chain-forms/admit_chain_forms_composition`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `hash-to-scalar/keccak256`, `kem/bb1_depth_one`, `envelope/possession_statement`, `envelope/pairing_elgamal`, `chain-forms/evm`, `proof/mint_statement`, `proof/schnorr_fs/challenge`, `Domain model`

### Import: signature/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: signature/factory](./foundation-and-core-primitives.md#export-signaturefactory)
- **Consumed by:** `chain-forms/evm` (consumes `signature`'s exported scheme-identifier type via `provides`)

---

## Components

| Unit | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `pairing/bn254_arkworks` | See [pairing/bn254_arkworks ownership](#pairingbn254_arkworks-ownership) below | [workspace/cargo](#import-workspacecargo), [random/factory](#import-randomfactory) | CR-10 contract and BN254 vectors; declaration read by proof and chain compositions |
| `pairing/bn254_halo2curves` | BN254 concrete on `halo2curves`: precompile encodings, first-group-only verifier declaration, fallible subgroup-checked scalar/group types, uniform scalar sampling; pins `halo2curves` | `pairing/bn254_arkworks` | CR-10 on BN254 (`halo2curves` parity) |
| `pairing/bls12_381_arkworks` | BLS12-381 concrete on `arkworks`: precompile encodings, subgroup checks on every input, second-group verifier declaration, CFRG draft vector parity, uniform scalar sampling; pins `ark-bls12-381` | `pairing/bn254_arkworks` | CR-10 on BLS12-381 (`arkworks` + CFRG vectors) |
| `pairing/bls12_381_halo2curves` | BLS12-381 concrete on `halo2curves`: precompile encodings, subgroup checks on every input, second-group verifier declaration, CFRG draft vector parity, uniform scalar sampling | `pairing/bn254_arkworks` | CR-10 on BLS12-381 (`halo2curves` + CFRG vectors) |
| `pairing/lookup_pairing_declaration` | Pairing declaration lookup returning a member's declaration without construction | `pairing/bn254_arkworks`, `pairing/bn254_halo2curves`, `pairing/bls12_381_arkworks`, `pairing/bls12_381_halo2curves` | Declaration read with no concrete constructed |
| `pairing/admit_pairing_selection` | Pairing selection admission refusing supplied settings (no settable values) and returning the member selection | `pairing/bn254_arkworks`, `pairing/bn254_halo2curves`, `pairing/bls12_381_arkworks`, `pairing/bls12_381_halo2curves`, `pairing/lookup_pairing_declaration` | Each declared member's selection returned; supplied settings refused |
| `pairing/admit_pairing_composition` | Pairing composition admission comparing declared curve, verifier-form, arithmetic, precompile-encoding, and target-group-encoding provisions against required `params` | `pairing/lookup_pairing_declaration`, `pairing/admit_pairing_selection` | Required target-group encoding and verifier capabilities checked before construction; mismatch refused as `Incompatible` |
| `pairing/factory` | Pairing factory calling composition admission before construction, public surface (`PRECOMPILE_ENCODINGS`, `TARGET_GROUP_ENCODING_IDENTIFIERS`), and cross-library curve parity integration test | `pairing/bn254_arkworks`, `pairing/bn254_halo2curves`, `pairing/bls12_381_arkworks`, `pairing/bls12_381_halo2curves`, `pairing/admit_pairing_composition` | Surface consumed by hash-to-scalar, KEM, envelope, proof, and chain tickets |
| `hash-to-scalar/keccak256` | See [hash-to-scalar/keccak256 ownership](#hash-to-scalarkeccak256-ownership) below | [encoding/factory](#import-encodingfactory), `pairing/factory` | CR-08, CR-09 identity-mapping and challenge contract and vectors |
| `hash-to-scalar/lookup_hash_to_scalar_declaration` | Hash-to-scalar declaration lookup returning a member's declaration without construction | `hash-to-scalar/keccak256` | Declaration read with no concrete constructed |
| `hash-to-scalar/admit_hash_to_scalar_selection` | Hash-to-scalar selection admission refusing supplied settings (no settable values) and returning the member selection | `hash-to-scalar/keccak256`, `hash-to-scalar/lookup_hash_to_scalar_declaration` | Each declared member's selection returned; supplied settings refused |
| `hash-to-scalar/factory` | Hash-to-scalar factory constructing the admitted member, public crate surface, and family integration test | `hash-to-scalar/keccak256`, `hash-to-scalar/lookup_hash_to_scalar_declaration`, `hash-to-scalar/admit_hash_to_scalar_selection` | Surface every contract-recomputed scalar mapping passes through |
| `kem/bb1_depth_one` | See [kem/bb1_depth_one ownership](#kembb1_depth_one-ownership) below | `pairing/factory`, `hash-to-scalar/factory`, [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | CR-08 contract and algebraic properties; LC-08; EC-06; CD-08 declaration |
| `kem/lookup_kem_declaration` | KEM declaration lookup returning a member's declaration without construction | `kem/bb1_depth_one` | Declaration read with no concrete constructed |
| `kem/admit_kem_selection` | KEM selection admission refusing supplied settings (no settable values) and returning the member selection | `kem/bb1_depth_one`, `kem/lookup_kem_declaration` | Each declared member's selection returned; supplied settings refused |
| `kem/admit_kem_composition` | KEM composition admission comparing declared identity scopes against required `params` scope and returning `Incompatible` on mismatch | `kem/lookup_kem_declaration`, `kem/admit_kem_selection` | Suite's declared scope compared before construction; mismatch refused as `Incompatible` |
| `kem/factory` | Credential KEM factory calling composition admission before construction, public crate surface, and family integration test | `kem/bb1_depth_one`, `kem/admit_kem_composition` | CD-08 admission; surface consumed by sidecar, generate, and delivery tickets |
| `envelope/possession_statement` | Family-owned canonical-field description of a proof-of-possession statement over typed pairing groups, flattening to precompile encodings at the encoding boundary and validating on reconstruction; creates `adapters/envelope` | [encoding/factory](#import-encodingfactory), `pairing/factory` | LC-08 and CR-09 possession statement frozen as one canonical field sequence |
| `envelope/pairing_elgamal` | See [envelope/pairing_elgamal ownership](#envelopepairing_elgamal-ownership) below | `envelope/possession_statement`, `pairing/factory`, `hash-to-scalar/factory`, [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), [encoding/factory](#import-encodingfactory), `kem/factory` | CR-04 contract; LC-08 at the algebra level |
| `envelope/lookup_envelope_declaration` | Envelope declaration lookup returning a member's declaration without construction | `envelope/pairing_elgamal` | Declaration read with no concrete constructed |
| `envelope/admit_envelope_selection` | Envelope selection admission refusing supplied settings (no settable values) and returning the member selection | `envelope/pairing_elgamal`, `envelope/lookup_envelope_declaration` | Each declared member's selection returned; supplied settings refused |
| `envelope/factory` | Envelope factory constructing the admitted member, public crate surface, and family integration test | `envelope/pairing_elgamal`, `envelope/admit_envelope_selection` | Surface every credential envelope passes through |
| `chain-forms/evm` | See [chain-forms/evm ownership](#chain-formsevm-ownership) below | [encoding/factory](#import-encodingfactory), [signature/factory](#import-signaturefactory) | CR-09 declared transcript identity, entitlement, interval, chain-id, and EIP-712 intent forms |
| `chain-forms/lookup_chain_forms_declaration` | Chain-forms declaration lookup returning a member's declaration without construction | `chain-forms/evm` | Declaration read with no concrete constructed |
| `chain-forms/admit_chain_forms_selection` | Chain-forms selection admission refusing supplied settings (no settable values) and returning the hash-card/config forms selection | `chain-forms/evm`, `chain-forms/lookup_chain_forms_declaration` | Each declared member's selection returned; supplied settings refused |
| `chain-forms/admit_chain_forms_composition` | Chain-forms composition admission comparing required forms identifier and handed encoder's versioned encoding identifier before construction or side effects | `chain-forms/lookup_chain_forms_declaration`, `chain-forms/admit_chain_forms_selection`, [encoding/lookup_encoding_declaration](#import-encodinglookup_encoding_declaration) | Incompatible encoder refused as `Incompatible` before construction |
| `chain-forms/factory` | Chain-forms factory calling composition admission before constructing the concrete over a borrowed encoder for a generic `IChainForms` consumer; public surface and integration test | `chain-forms/evm`, `chain-forms/admit_chain_forms_composition` | Surface consumed by proof, chain, generator, verifier client, and measurement |
| `proof/mint_statement` | See [proof/mint_statement ownership](#proofmint_statement-ownership) below | [encoding/factory](#import-encodingfactory), `pairing/factory`, `envelope/factory`, `chain-forms/factory`, [hashing/factory](#import-hashingfactory), [domain/suite_identifier](#import-domainsuite_identifier), [domain/parameter_set_identifier](#import-domainparameter_set_identifier) | CR-09 mint transcript frozen as one canonical field sequence |
| `proof/transfer_statement` | Family-owned version-one transfer transcript description serving sale (`source == target`) and grant (author entitlement, current interval, new counter `0`), validating group encodings on reconstruction | `proof/mint_statement`, `pairing/factory`, `envelope/factory`, `chain-forms/factory` | CR-09; CD-05 grant and sale transfer statement frozen as one field sequence |
| `proof/schnorr_fs/challenge` | Concrete-owned Fiat–Shamir challenge mapping transcript encodings to scalars via hash-to-scalar and encoding concretes named by the hash-card; creates `schnorr_fs` module | `proof/mint_statement`, `proof/transfer_statement`, `hash-to-scalar/factory`, [encoding/factory](#import-encodingfactory), `pairing/factory`, `chain-forms/factory` | CR-09 statement challenge binding |
| `proof/schnorr_fs` | See [proof/schnorr_fs ownership](#proofschnorr_fs-ownership) below | `proof/schnorr_fs/challenge`, `pairing/factory`, `envelope/factory`, `kem/factory`, [random/factory](#import-randomfactory), `chain-forms/factory` | CR-09, CD-01, CD-02 mint, transfer, and dual-form reference verification |
| `proof/lookup_proof_declaration` | Proof declaration lookup returning a member's declaration without construction | `proof/schnorr_fs` | Declaration read with no concrete constructed |
| `proof/admit_proof_selection` | Proof selection admission refusing supplied settings (no settable values) and returning the member selection | `proof/schnorr_fs`, `proof/lookup_proof_declaration` | Each declared member's selection returned; supplied settings refused |
| `proof/admit_proof_composition` | Proof composition admission comparing declared supported envelope algebras, pairing verifier-form requirement, and delivery-statement version before construction | `proof/lookup_proof_declaration`, `proof/admit_proof_selection`, `envelope/lookup_envelope_declaration`, `pairing/lookup_pairing_declaration` | Envelope algebra, verifier form, and statement version checked before construction; mismatch refused as `Incompatible` |
| `proof/factory` | Delivery-proof factory calling composition admission before constructing the selected member, public crate surface, and family integration test | `proof/schnorr_fs`, `chain-forms/factory`, `proof/admit_proof_composition` | CR-09 contract and composition admission rule |
| `Domain model` (sprint) | See [Domain model ownership](#domain-model-ownership) below | [domain/secret](#import-domainsecret), [encoding/factory](#import-encodingfactory), `kem/factory` | Remaining `domain` types and their `encoding/<type>` canonical descriptions |
| `Payload cipher family` (sprint) | `cipher/aes_ctr` (preceded by settings admission if settable), authoring `IPayloadCipherAdapter`, counter-layout and extent declarations, mock, admissions, and `cipher/factory`; creates `adapters/cipher` | `Domain model` | CR-01 payload encryption contract, counter layout, and extent bounds |

#### pairing/bn254_arkworks ownership

- BN254 concrete on `arkworks` with precompile-matching encodings, declaring curve, first-group-only verifier arithmetic, verifier form, precompile encodings, and target-group encoding in family value identifiers (proven by executing identifier definitions in tests).
- Authors `IPairingAdapter` (generators, add, mul, MSM, subgroup check, pairing-product check), `IPairingReference` (scalar field order and outside-subgroup precompile point encodings), scalar/group associated types with uniform-byte sampling bound, member/value identifiers with total spellings and wire codes, declaration type, and family mock.
- Owns private `arkworks`-backed scalar and group-element types behind fallible subgroup/encoding constructors; creates `adapters/pairing`; pins `ark-ec`, `ark-ff`, and `ark-bn254`.

#### hash-to-scalar/keccak256 ownership

- `keccak256` concrete mapping domain-tagged bytes to scalars reduced modulo the group order, with vectors mirrored by the contract generator.
- Authors the hash-to-scalar interface, fallible domain-tag types, member identifier, hash-to-scalar and domain-tag value identifiers with total spellings and wire codes, declaration, and family mock; creates `adapters/hash-to-scalar`.

#### kem/bb1_depth_one ownership

- Depth-one Boneh–Boyen concrete as one adapter: escrow master scalar and parameter-set setup, issuance refusing trivial identity elements, seller rerandomization without the master scalar, public validity check (encoding + subgroup), asset-scope and entitlement-scope encapsulation, well-formedness, and decapsulation.
- Authors `ICredentialKemAdapter` (`setup`, `deriveIdentity`, `issue`, `rerandomize`, `isValid`, `encapsulate`, `isWellFormed`, `decapsulate`), associated types, root canonical-field identity mapping, member and identity-scope value identifiers with wire codes, declaration, and family mock; creates `adapters/kem`.

#### envelope/pairing_elgamal ownership

- Pairing ElGamal concrete as one adapter: dual independently keyed envelope keys from caller secret draws with Schnorr proofs of possession over `envelope/possession_statement`, identity/shared-secret rejection, `CredentialComponents` encryption under fresh `random/factory` coins, and recipient decryption.
- Authors `IKeyAgreementAdapter` (`wrap`, `unwrap`, PoP-gated recipient key admission), associated key-pair/public-key/possession/envelope types with fallible constructors, member and envelope-algebra value identifiers with wire codes, declaration, and family mock.

#### chain-forms/evm ownership

- Private EVM concrete of `adapters/chain-forms`: `ICanonicalField`-bounded identity (`bytes20`), entitlement (`uint256`), interval (`uint64`), and chain-id (`uint256`) forms, scheme-tagged address derivation (`signature` scheme id), and EIP-712 signed-intent form reading ABI type names from a borrowed encoder.
- Authors `IChainForms`, forms/member identifiers, `ChainFormsDeclaration` (requiring a versioned encoding identifier), and family mock; creates `adapters/chain-forms` depending on `adapters/encoding` and `adapters/signature`.

#### proof/mint_statement ownership

- Version-one mint transcript canonical-field description generic over pairing and `IChainForms`: suite id, chain id, entitlement contract, asset root, parameter-set digest, source/target entitlements, old/new intervals, purpose (`uint16` wire codes), seller/issuer, buyer, buyer envelope keys, new envelope, expiry, and typed mint first messages; creates `adapters/proof`.

#### proof/schnorr_fs ownership

- Generalized Schnorr concrete as one adapter: mint prover, transfer prover (fresh seller decryption + total offset), and reference verifier in both second-group and hash-weighted first-group-only forms.
- Authors `IDeliveryProofAdapter` (`proveMint`, `proveTransfer`, `verify`), algebraic statement types, associated proof type, member/purpose/statement-version value identifiers with wire codes, declaration, and family mock.

#### Domain model ownership

- Remaining `crates/domain` types authored in the node of their first consumer (holding no asset identity and no derivation context) plus each encoded `domain` type's canonical description module `encoding/<type>` authored before its first encoding consumer (`domain/handshake_key_commitment` is already mapped in [foundation-and-core-primitives.md](./foundation-and-core-primitives.md)).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_ws["workspace/cargo"]
        u_sec["domain/secret"]
        u_dom["domain/{suite,parameter_set}_identifier"]
        u_rand["random/factory"]
        u_hash["hashing/factory"]
        u_enc_look["encoding/lookup_encoding_declaration"]
        u_enc["encoding/factory"]
        u_sig["signature/factory"]
    end

    subgraph pairing_fam["adapters/pairing"]
        direction TB
        pair_bn_ark["pairing/bn254_arkworks"]
        pair_others["pairing/{bn254_h2c,bls12_381_ark,bls12_381_h2c}"]
        pair_look["pairing/lookup_pairing_declaration"]
        pair_sel["pairing/admit_pairing_selection"]
        pair_comp["pairing/admit_pairing_composition"]
        pair["pairing/factory"]
        pair_bn_ark --> pair_others --> pair_look --> pair_sel --> pair_comp --> pair
    end

    subgraph h2s_fam["adapters/hash-to-scalar"]
        direction TB
        h2s_k["hash-to-scalar/keccak256"]
        h2s_look["hash-to-scalar/lookup_hash_to_scalar_declaration"]
        h2s_sel["hash-to-scalar/admit_hash_to_scalar_selection"]
        h2s["hash-to-scalar/factory"]
        h2s_k --> h2s_look --> h2s_sel --> h2s
    end

    subgraph kem_fam["adapters/kem"]
        direction TB
        kem_bb1["kem/bb1_depth_one"]
        kem_look["kem/lookup_kem_declaration"]
        kem_sel["kem/admit_kem_selection"]
        kem_comp["kem/admit_kem_composition"]
        kem["kem/factory"]
        kem_bb1 --> kem_look --> kem_sel --> kem_comp --> kem
    end

    subgraph env_fam["adapters/envelope"]
        direction TB
        env_ps["envelope/possession_statement"]
        env_eg["envelope/pairing_elgamal"]
        env_look["envelope/lookup_envelope_declaration"]
        env_sel["envelope/admit_envelope_selection"]
        env["envelope/factory"]
        env_ps --> env_eg --> env_look --> env_sel --> env
    end

    subgraph cf_fam["adapters/chain-forms"]
        direction TB
        cf_evm["chain-forms/evm"]
        cf_look["chain-forms/lookup_chain_forms_declaration"]
        cf_sel["chain-forms/admit_chain_forms_selection"]
        cf_comp["chain-forms/admit_chain_forms_composition"]
        cf["chain-forms/factory"]
        cf_evm --> cf_look --> cf_sel --> cf_comp --> cf
    end

    subgraph proof_fam["adapters/proof"]
        direction TB
        proof_ms["proof/mint_statement"]
        proof_ts["proof/transfer_statement"]
        proof_ch["proof/schnorr_fs/challenge"]
        proof_sfs["proof/schnorr_fs"]
        proof_look["proof/lookup_proof_declaration"]
        proof_sel["proof/admit_proof_selection"]
        proof_comp["proof/admit_proof_composition"]
        proof["proof/factory"]
        proof_ms --> proof_ts --> proof_ch --> proof_sfs --> proof_look --> proof_sel --> proof_comp --> proof
    end

    subgraph dom_cipher["Domain Model & Payload Cipher Sprints"]
        direction TB
        s_domain["Sprint: Domain model"]
        s_cipher["Sprint: Payload cipher family (adapters/cipher)"]
        s_domain --> s_cipher
    end

    u_ws --> pair_bn_ark
    u_rand --> pair_bn_ark
    u_enc --> h2s_k
    pair --> h2s_k
    pair --> kem_bb1
    h2s --> kem_bb1
    u_sec --> kem_bb1
    u_hash --> kem_bb1
    u_enc --> env_ps
    pair --> env_ps
    h2s --> env_eg
    kem --> env_eg
    u_enc --> cf_evm
    u_sig --> cf_evm
    u_enc_look --> cf_comp
    u_dom --> proof_ms
    pair --> proof_ms
    env --> proof_ms
    cf --> proof_ms
    h2s --> proof_ch
    kem --> proof_sfs
    env_look --> proof_comp
    pair_look --> proof_comp
    kem --> s_domain
    u_sec --> s_domain
    u_enc --> s_domain

    subgraph downstream["Downstream Peer Consumers"]
        d_chain["chain-client-family.md"]
        d_hgen["harness-generators-and-verifiers.md"]
        d_hcfg["harness-config-and-runner.md"]
        d_contracts["contract-suites.md"]
        d_host["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    pair --> d_chain
    env --> d_chain
    cf --> d_chain
    proof --> d_chain
    pair --> d_hgen
    h2s --> d_hgen
    kem --> d_hgen
    env --> d_hgen
    cf --> d_hgen
    proof --> d_hgen
    pair_sel --> d_hcfg
    kem_sel --> d_hcfg
    proof_sel --> d_hcfg
    s_domain --> d_contracts
    s_domain --> d_host
    env --> d_host
    cf --> d_host
    kem --> d_wf
    env --> d_wf
    proof --> d_wf
    s_domain --> d_wf
    s_cipher --> d_wf
    s_cipher --> d_shells
```

---

## Outbound Peer Connections

### Export: pairing/lookup_pairing_declaration
- **Producer:** `pairing/lookup_pairing_declaration`
- **Downstream consumers:**
  - [harness-generators-and-verifiers.md — Import: pairing/lookup_pairing_declaration](./harness-generators-and-verifiers.md#import-pairinglookup_pairing_declaration)
  - [harness-config-and-runner.md — Import: pairing/lookup_pairing_declaration](./harness-config-and-runner.md#import-pairinglookup_pairing_declaration)

### Export: pairing/admit_pairing_selection
- **Producer:** `pairing/admit_pairing_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: pairing/admit_pairing_selection](./harness-config-and-runner.md#import-pairingadmit_pairing_selection)

### Export: pairing/factory
- **Producer:** `pairing/factory`
- **Downstream consumers:**
  - [chain-client-family.md — Import: pairing/factory](./chain-client-family.md#import-pairingfactory)
  - [harness-generators-and-verifiers.md — Import: pairing/factory](./harness-generators-and-verifiers.md#import-pairingfactory)
  - [harness-config-and-runner.md — Import: pairing/factory](./harness-config-and-runner.md#import-pairingfactory)

### Export: hash-to-scalar/admit_hash_to_scalar_selection
- **Producer:** `hash-to-scalar/admit_hash_to_scalar_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: hash-to-scalar/admit_hash_to_scalar_selection](./harness-config-and-runner.md#import-hash-to-scalaradmit_hash_to_scalar_selection)

### Export: hash-to-scalar/factory
- **Producer:** `hash-to-scalar/factory`
- **Downstream consumers:**
  - [harness-generators-and-verifiers.md — Import: hash-to-scalar/factory](./harness-generators-and-verifiers.md#import-hash-to-scalarfactory)
  - [harness-config-and-runner.md — Import: hash-to-scalar/factory](./harness-config-and-runner.md#import-hash-to-scalarfactory)

### Export: kem/lookup_kem_declaration
- **Producer:** `kem/lookup_kem_declaration`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: kem/lookup_kem_declaration](./harness-config-and-runner.md#import-kemlookup_kem_declaration)
  - [workflows-and-composition.md — Import: kem/lookup_kem_declaration](./workflows-and-composition.md#import-kemlookup_kem_declaration)

### Export: kem/admit_kem_selection
- **Producer:** `kem/admit_kem_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: kem/admit_kem_selection](./harness-config-and-runner.md#import-kemadmit_kem_selection)
  - [workflows-and-composition.md — Import: kem/admit_kem_selection](./workflows-and-composition.md#import-kemadmit_kem_selection)

### Export: kem/factory
- **Producer:** `kem/factory`
- **Downstream consumers:**
  - [harness-generators-and-verifiers.md — Import: kem/factory](./harness-generators-and-verifiers.md#import-kemfactory)
  - [harness-config-and-runner.md — Import: kem/factory](./harness-config-and-runner.md#import-kemfactory)
  - [workflows-and-composition.md — Import: kem/factory](./workflows-and-composition.md#import-kemfactory)

### Export: envelope/admit_envelope_selection
- **Producer:** `envelope/admit_envelope_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: envelope/admit_envelope_selection](./harness-config-and-runner.md#import-envelopeadmit_envelope_selection)
  - [workflows-and-composition.md — Import: envelope/admit_envelope_selection](./workflows-and-composition.md#import-envelopeadmit_envelope_selection)

### Export: envelope/factory
- **Producer:** `envelope/factory`
- **Downstream consumers:**
  - [chain-client-family.md — Import: envelope/factory](./chain-client-family.md#import-envelopefactory)
  - [harness-generators-and-verifiers.md — Import: envelope/factory](./harness-generators-and-verifiers.md#import-envelopefactory)
  - [harness-config-and-runner.md — Import: envelope/factory](./harness-config-and-runner.md#import-envelopefactory)
  - [host-custody-and-submission-adapters.md — Import: envelope/factory](./host-custody-and-submission-adapters.md#import-envelopefactory)
  - [workflows-and-composition.md — Import: envelope/factory](./workflows-and-composition.md#import-envelopefactory)

### Export: chain-forms/lookup_chain_forms_declaration
- **Producer:** `chain-forms/lookup_chain_forms_declaration`
- **Downstream consumers:**
  - [chain-client-family.md — Import: chain-forms/lookup_chain_forms_declaration](./chain-client-family.md#import-chain-formslookup_chain_forms_declaration)
  - [harness-generators-and-verifiers.md — Import: chain-forms/lookup_chain_forms_declaration](./harness-generators-and-verifiers.md#import-chain-formslookup_chain_forms_declaration)
  - [workflows-and-composition.md — Import: chain-forms/lookup_chain_forms_declaration](./workflows-and-composition.md#import-chain-formslookup_chain_forms_declaration)

### Export: chain-forms/admit_chain_forms_selection
- **Producer:** `chain-forms/admit_chain_forms_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: chain-forms/admit_chain_forms_selection](./harness-config-and-runner.md#import-chain-formsadmit_chain_forms_selection)
  - [workflows-and-composition.md — Import: chain-forms/admit_chain_forms_selection](./workflows-and-composition.md#import-chain-formsadmit_chain_forms_selection)

### Export: chain-forms/factory
- **Producer:** `chain-forms/factory`
- **Downstream consumers:**
  - [chain-client-family.md — Import: chain-forms/factory](./chain-client-family.md#import-chain-formsfactory)
  - [harness-generators-and-verifiers.md — Import: chain-forms/factory](./harness-generators-and-verifiers.md#import-chain-formsfactory)
  - [harness-config-and-runner.md — Import: chain-forms/factory](./harness-config-and-runner.md#import-chain-formsfactory)
  - [host-custody-and-submission-adapters.md — Import: chain-forms/factory](./host-custody-and-submission-adapters.md#import-chain-formsfactory)
  - [workflows-and-composition.md — Import: chain-forms/factory](./workflows-and-composition.md#import-chain-formsfactory)

### Export: proof/lookup_proof_declaration
- **Producer:** `proof/lookup_proof_declaration`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: proof/lookup_proof_declaration](./harness-config-and-runner.md#import-prooflookup_proof_declaration)
  - [workflows-and-composition.md — Import: proof/lookup_proof_declaration](./workflows-and-composition.md#import-prooflookup_proof_declaration)

### Export: proof/admit_proof_selection
- **Producer:** `proof/admit_proof_selection`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: proof/admit_proof_selection](./harness-config-and-runner.md#import-proofadmit_proof_selection)
  - [workflows-and-composition.md — Import: proof/admit_proof_selection](./workflows-and-composition.md#import-proofadmit_proof_selection)

### Export: proof/factory
- **Producer:** `proof/factory`
- **Downstream consumers:**
  - [chain-client-family.md — Import: proof/factory](./chain-client-family.md#import-prooffactory)
  - [harness-generators-and-verifiers.md — Import: proof/factory](./harness-generators-and-verifiers.md#import-prooffactory)
  - [harness-config-and-runner.md — Import: proof/factory](./harness-config-and-runner.md#import-prooffactory)
  - [workflows-and-composition.md — Import: proof/factory](./workflows-and-composition.md#import-prooffactory)

### Export: domain-model
- **Producer:** `Domain model`
- **Downstream consumers:**
  - [contract-suites.md — Import: domain-model](./contract-suites.md#import-domain-model)
  - [host-custody-and-submission-adapters.md — Import: domain-model](./host-custody-and-submission-adapters.md#import-domain-model)
  - [workflows-and-composition.md — Import: domain-model](./workflows-and-composition.md#import-domain-model)

### Export: cipher/factory
- **Producer:** `Payload cipher family` (`cipher/factory`)
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: cipher/factory](./workflows-and-composition.md#import-cipherfactory)
  - [shells-services-and-release.md — Import: cipher/factory](./shells-services-and-release.md#import-cipherfactory)

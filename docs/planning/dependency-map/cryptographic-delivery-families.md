# Dependency Subgroup: Cryptographic Delivery Families, Domain Model & Payload Cipher

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Subset-only pairing (`adapters/pairing`) and scalar-mapping (`adapters/hash-to-scalar`) collaborator families alongside capability-only credential KEM (`adapters/kem`), recipient envelope (`adapters/envelope`), chain transcript forms (`adapters/chain-forms`), and delivery proof (`adapters/proof`) families at **source-unit** resolution (40 source units), followed by the protocol **domain model** and **payload cipher** (`adapters/cipher`) **module-clusters** (2 clusters).

---

## Inbound Peer Connections

### Import: workspace/cargo
- **Upstream source:** [foundation-and-core-primitives.md — Export: workspace/cargo](./foundation-and-core-primitives.md#export-workspacecargo)
- **Consumed by:** `pairing/bn254_arkworks`

### Import: domain/secret
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/secret](./foundation-and-core-primitives.md#export-domainsecret)
- **Consumed by:** `kem/{c12_mp,bb1_depth_one}`, `envelope/{mlwe_envelope,pairing_elgamal,ml_kem_pairwise}`, `proof/{lnp22_ve,schnorr_fs}`, `Domain model`

### Import: domain/suite_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/suite_identifier](./foundation-and-core-primitives.md#export-domainsuite_identifier)
- **Consumed by:** `proof/mint_statement`, `Domain model`

### Import: domain/parameter_set_identifier
- **Upstream source:** [foundation-and-core-primitives.md — Export: domain/parameter_set_identifier](./foundation-and-core-primitives.md#export-domainparameter_set_identifier)
- **Consumed by:** `proof/mint_statement`, `Domain model`

### Import: random/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: random/factory](./foundation-and-core-primitives.md#export-randomfactory)
- **Consumed by:** `pairing/bn254_arkworks`, `kem/{c12_mp,bb1_depth_one}`, `envelope/{mlwe_envelope,pairing_elgamal,ml_kem_pairwise}`, `proof/{lnp22_ve,schnorr_fs}`

### Import: hashing/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: hashing/factory](./foundation-and-core-primitives.md#export-hashingfactory)
- **Consumed by:** `kem/{c12_mp,bb1_depth_one}`, `envelope/mlwe_envelope`, `proof/{mint_statement,lnp22_ve}`

### Import: encoding/lookup_encoding_declaration
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/lookup_encoding_declaration](./foundation-and-core-primitives.md#export-encodinglookup_encoding_declaration)
- **Consumed by:** `chain-forms/admit_chain_forms_composition`

### Import: encoding/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: encoding/factory](./foundation-and-core-primitives.md#export-encodingfactory)
- **Consumed by:** `hash-to-scalar/keccak256`, `kem/{c12_mp,bb1_depth_one}`, `envelope/{possession_statement,mlwe_envelope,pairing_elgamal,ml_kem_pairwise}`, `chain-forms/{evm,pq}`, `proof/{mint_statement,lnp22_ve,schnorr_fs/challenge}`, `Domain model`

### Import: kdf/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: kdf/factory](./foundation-and-core-primitives.md#export-kdffactory)
- **Consumed by:** `kem/{c12_mp,bb1_depth_one}` (Option H1 `KMAC256` & optional `Alternative D` dual-PRF combiner), `envelope/{mlwe_envelope,ml_kem_pairwise}`

### Import: signature/factory
- **Upstream source:** [foundation-and-core-primitives.md — Export: signature/factory](./foundation-and-core-primitives.md#export-signaturefactory)
- **Consumed by:** `chain-forms/{evm,pq}` (consumes `signature`'s exported `scheme_id: uint16` via `provides` with zero signature-concrete dependencies)

---

## Components

| Source unit / Cluster | Owns | Depends on | Proves |
| --- | --- | --- | --- |
| `pairing/bn254_arkworks` | See [pairing/bn254_arkworks ownership](#pairingbn254_arkworks-ownership) below | [workspace/cargo](#import-workspacecargo), [random/factory](#import-randomfactory) | CR-10 exact `(p^12 - 1)/r` Miller-loop & BN254 vectors (`ark-bn254` 0.6.0) |
| `pairing/bn254_halo2curves` | BN254 concrete on `halo2curves` 0.10.0: precompile encodings, first-group-only verifier declaration, exact `(p^12 - 1)/r` target-group encoding parity, subgroup-checked scalar/group types | `pairing/bn254_arkworks` | CR-10 on BN254 (`halo2curves` parity) |
| `pairing/bls12_381_arkworks` | Primary `Base` BLS12-381 concrete on `ark-bls12-381` 0.6.0: `EIP-2537` precompile encodings, subgroup checks, second-group verifier declaration, exact `(p^12 - 1)/r` & CFRG vectors | `pairing/bn254_arkworks` | CR-10 on BLS12-381 (`arkworks` + CFRG vectors) |
| `pairing/bls12_381_halo2curves` | BLS12-381 concrete on `halo2curves` 0.10.0: `EIP-2537` encodings, subgroup checks, second-group verifier declaration, exact `(p^12 - 1)/r` & CFRG vector parity | `pairing/bn254_arkworks` | CR-10 on BLS12-381 (`halo2curves` + CFRG vectors) |
| `pairing/lookup_pairing_declaration` | Pairing declaration lookup returning a member's declaration without construction | `pairing/{bn254_arkworks,bn254_halo2curves,bls12_381_arkworks,bls12_381_halo2curves}` | Declaration read with no concrete constructed |
| `pairing/admit_pairing_selection` | Pairing selection admission refusing supplied settings (no settable values) and returning the member selection | `pairing/{bn254_arkworks,bn254_halo2curves,bls12_381_arkworks,bls12_381_halo2curves}`, `pairing/lookup_pairing_declaration` | Each declared member's selection returned; supplied settings refused |
| `pairing/admit_pairing_composition` | Pairing composition admission comparing curve, verifier-form, arithmetic, precompile-encoding, and target-group-encoding provisions against required `params` | `pairing/lookup_pairing_declaration`, `pairing/admit_pairing_selection` | Target-group encoding and verifier capabilities checked before construction |
| `pairing/factory` | Pairing collaborator factory calling composition admission before construction, public surface, and cross-library curve parity integration test | `pairing/{bn254_arkworks,bn254_halo2curves,bls12_381_arkworks,bls12_381_halo2curves}`, `pairing/admit_pairing_composition` | Subset-only collaborator surface of pairing-based concretes (`Gate A`) |
| `hash-to-scalar/keccak256` | See [hash-to-scalar/keccak256 ownership](#hash-to-scalarkeccak256-ownership) below | [encoding/factory](#import-encodingfactory) | CR-08, CR-10 `params`-supplied scalar-field mapping (zero `pairing` dependency) |
| `hash-to-scalar/lookup_hash_to_scalar_declaration` | Hash-to-scalar declaration lookup returning a member's declaration without construction | `hash-to-scalar/keccak256` | Declaration read with no concrete constructed |
| `hash-to-scalar/admit_hash_to_scalar_selection` | Hash-to-scalar selection admission refusing supplied settings (no settable values) and returning the member selection | `hash-to-scalar/keccak256`, `hash-to-scalar/lookup_hash_to_scalar_declaration` | Each declared member's selection returned; supplied settings refused |
| `hash-to-scalar/factory` | Hash-to-scalar collaborator factory constructing the admitted member, public crate surface, and family integration test | `hash-to-scalar/keccak256`, `hash-to-scalar/lookup_hash_to_scalar_declaration`, `hash-to-scalar/admit_hash_to_scalar_selection` | Subset-only collaborator surface of `bb1_depth_one` and `schnorr_fs` |
| `kem/c12_mp` | See [kem/c12_mp ownership](#kemc12_mp-ownership) below | [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), [hashing/factory](#import-hashingfactory), [kdf/factory](#import-kdffactory), [encoding/factory](#import-encodingfactory) | CR-08, CD-08 `C12-MP` (`Alternative B` asset scope, `∞`-hop `R09`, 0-byte `FO`) |
| `kem/bb1_depth_one` | See [kem/bb1_depth_one ownership](#kembb1_depth_one-ownership) below | `kem/c12_mp`, `pairing/factory`, `hash-to-scalar/factory`, [kdf/factory](#import-kdffactory), [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), [hashing/factory](#import-hashingfactory), [encoding/factory](#import-encodingfactory) | CR-08, LC-08, EC-06, CD-08 classical `Base` & optional `Alternative D` combiner |
| `kem/lookup_kem_declaration` | KEM declaration lookup (`credential-form`, `identity-scope`, `KemCollaboratorSet`) without construction | `kem/c12_mp`, `kem/bb1_depth_one` | Declaration read with no concrete constructed |
| `kem/admit_kem_selection` | KEM selection admission refusing supplied settings (no settable values) and returning the member selection | `kem/c12_mp`, `kem/bb1_depth_one`, `kem/lookup_kem_declaration` | Each declared member's selection returned; supplied settings refused |
| `kem/admit_kem_composition` | KEM composition admission comparing `identity-scope`, `credential-form`, and `declaration.collaborators == B::SET` (`KemCollaboratorSet`) before construction | `kem/lookup_kem_declaration`, `kem/admit_kem_selection` | Scope and collaborator bundle checked before construction; mismatch refused as `Incompatible` |
| `kem/factory` | Capability-only credential KEM factory dispatching `IKemCollaborators` (`None`, `PairingAndHashToScalar`, `LatticeXof`) after composition admission, plus integration test | `kem/c12_mp`, `kem/bb1_depth_one`, `kem/admit_kem_composition` | CD-08 capability-only surface with zero pairing types leaked |
| `envelope/possession_statement` | Family-owned canonical-field description of a recipient key proof-of-possession statement (`0x09` `T1` short-key PoP & Schnorr PoP), validating field sequences on reconstruction; creates `adapters/envelope` | [encoding/factory](#import-encodingfactory) | LC-08 and CR-09 possession statement frozen over canonical fields |
| `envelope/mlwe_envelope` | See [envelope/mlwe_envelope ownership](#envelopemlwe_envelope-ownership) below | `envelope/possession_statement`, [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), [hashing/factory](#import-hashingfactory), [kdf/factory](#import-kdffactory), [encoding/factory](#import-encodingfactory) | CR-04, LC-08 primary PQ `Module-LWE` `(seed_B, t_B)` + `0x09` `T1` PoP + stream mask |
| `envelope/pairing_elgamal` | Classical `Base` & `Alternative D` pairing ElGamal concrete (`EnvelopeCollaboratorSet::Pairing`): dual source-group secrets, Schnorr PoP, identity-element rejection, canonical-field `wrap`/`unwrap` (zero `kem` dependency) | `envelope/mlwe_envelope`, `pairing/factory`, `hash-to-scalar/factory`, [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), [encoding/factory](#import-encodingfactory) | CR-04, LC-08 classical pairing envelope over canonical fields |
| `envelope/ml_kem_pairwise` | `Q17g` pairwise `FIPS 203` `ML-KEM-1024` (`0x0042` / `MLKEM1024-P384` `0x0051` floor over `ml-kem` + `p384`) concrete: §7.2 `ek` check, mandatory hedged coin `m` (`X33`), immediate `dk_pair` zeroization (`IW-05`) | `envelope/mlwe_envelope`, [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), [kdf/factory](#import-kdffactory), [encoding/factory](#import-encodingfactory) | IW-05, `X33` hedged `ML-KEM-1024` reader pairing transport |
| `envelope/lookup_envelope_declaration` | Envelope declaration lookup (`envelope-algebra`, supported `credential-form` values, `EnvelopeCollaboratorSet`) without construction | `envelope/{mlwe_envelope,pairing_elgamal,ml_kem_pairwise}` | Declaration read with no concrete constructed |
| `envelope/admit_envelope_selection` | Envelope selection admission refusing supplied settings (no settable values) and returning the member selection | `envelope/{mlwe_envelope,pairing_elgamal,ml_kem_pairwise}`, `envelope/lookup_envelope_declaration` | Each declared member's selection returned; supplied settings refused |
| `envelope/admit_envelope_composition` | Envelope composition admission comparing `envelope-algebra`, `credential-form` compatibility, and `declaration.collaborators == B::SET` (`EnvelopeCollaboratorSet`) | `envelope/lookup_envelope_declaration`, `envelope/admit_envelope_selection` | Algebra and collaborator bundle checked before construction |
| `envelope/factory` | Capability-only envelope factory dispatching `IEnvelopeCollaborators` (`None`, `Pairing`, `Lattice`) after composition admission, plus family integration test | `envelope/{mlwe_envelope,pairing_elgamal,ml_kem_pairwise}`, `envelope/admit_envelope_composition` | Capability-only surface every credential envelope and `Q17g` session passes through |
| `chain-forms/evm` | Private EVM concrete (`20 B` right-padded `bytes20` identity, `uint256` entitlement/chain-id, `uint64` interval, `uint16` `scheme_id` address derivation, EIP-712 signed intents); creates `adapters/chain-forms` | [encoding/factory](#import-encodingfactory), [signature/factory](#import-signaturefactory) | CR-09, LC-13 `Base` EVM transcript and EIP-712 forms |
| `chain-forms/pq` | Private `Chain_PQ` concrete (`64 B` `bytes64` native account identity `LC04`, `64 B`-word `QRVM` ABI forms, `uint16` `scheme_id` derivation, `ML-DSA-87` signed intents) | `chain-forms/evm`, [encoding/factory](#import-encodingfactory), [signature/factory](#import-signaturefactory) | CR-09, LC-13, `LC04`, `X32` `Chain_PQ` 64-byte forms |
| `chain-forms/lookup_chain_forms_declaration` | Chain-forms declaration lookup returning a member's declaration without construction | `chain-forms/evm`, `chain-forms/pq` | Declaration read with no concrete constructed |
| `chain-forms/admit_chain_forms_selection` | Chain-forms selection admission refusing supplied settings (no settable values) and returning the member selection | `chain-forms/evm`, `chain-forms/pq`, `chain-forms/lookup_chain_forms_declaration` | Each declared member's selection returned; supplied settings refused |
| `chain-forms/admit_chain_forms_composition` | Chain-forms composition admission comparing required forms identifier and borrowed encoder's versioned encoding identifier before construction | `chain-forms/lookup_chain_forms_declaration`, `chain-forms/admit_chain_forms_selection`, [encoding/lookup_encoding_declaration](#import-encodinglookup_encoding_declaration) | Incompatible encoder refused as `Incompatible` before construction |
| `chain-forms/factory` | Chain-forms factory calling composition admission before constructing `evm` or `pq` over a borrowed encoder for a generic `IChainForms` consumer; public surface and integration test | `chain-forms/evm`, `chain-forms/pq`, `chain-forms/admit_chain_forms_composition` | Surface consumed by `proof`, `chain`, `generate`, `verifier`, and `measure` |
| `proof/mint_statement` | Capability-only mint transcript canonical-field description generic over `IChainForms` (`bytes64` asset root & parameter-set digest, `uint16` purpose codes, canonical envelope/key fields, zero `pairing` dependency); creates `adapters/proof` | [encoding/factory](#import-encodingfactory), `envelope/factory`, `chain-forms/factory`, [hashing/factory](#import-hashingfactory), [domain/suite_identifier](#import-domainsuite_identifier), [domain/parameter_set_identifier](#import-domainparameter_set_identifier) | CR-09 mint transcript frozen as one canonical field sequence |
| `proof/transfer_statement` | Capability-only transfer transcript description serving sale and holder-assisted grant (1-step unchained `E_n` under `lnp22_ve`; `E_o`-carrying under `schnorr_fs`, zero `pairing` dependency) | `proof/mint_statement`, `envelope/factory`, `chain-forms/factory` | CR-09, CD-05 sale and grant transfer statement frozen over canonical fields |
| `proof/lnp22_ve` | See [proof/lnp22_ve ownership](#prooflnp22_ve-ownership) below | `proof/mint_statement`, `proof/transfer_statement`, `envelope/factory`, `kem/factory`, [hashing/factory](#import-hashingfactory), [random/factory](#import-randomfactory), [encoding/factory](#import-encodingfactory), [domain/secret](#import-domainsecret), `chain-forms/factory` | CR-09, CD-01, CD-02 exact `c_bar = 1` `E77`+`E84` 1-step QROM VE (`X29`, `X31`) |
| `proof/schnorr_fs/challenge` | Classical concrete-owned Fiat–Shamir challenge mapping transcript encodings into the `params`-named scalar field via `hash-to-scalar`; creates `schnorr_fs` module | `proof/mint_statement`, `proof/transfer_statement`, `hash-to-scalar/factory`, [encoding/factory](#import-encodingfactory), `pairing/factory`, `chain-forms/factory` | CR-09 classical statement challenge binding |
| `proof/schnorr_fs` | Classical `E_o`-chained Schnorr concrete (`DeliveryProofCollaboratorSet::Pairing`) on `Base` & `Alternative D`: mint prover, transfer prover, and dual-form (`G2` / hash-weighted `G1`-only) reference verifier | `proof/lnp22_ve`, `proof/schnorr_fs/challenge`, `pairing/factory`, `envelope/factory`, `kem/factory`, [random/factory](#import-randomfactory), [domain/secret](#import-domainsecret), `chain-forms/factory` | CR-09, CD-01, CD-02 classical mint, transfer, and dual-form verification |
| `proof/lookup_proof_declaration` | Proof declaration lookup (`credential-form`, `envelope-algebra`, `verifier-form`, `delivery-statement-version`, `DeliveryProofCollaboratorSet`) without construction | `proof/lnp22_ve`, `proof/schnorr_fs` | Declaration read with no concrete constructed |
| `proof/admit_proof_selection` | Proof selection admission refusing supplied settings (no settable values) and returning the member selection | `proof/lnp22_ve`, `proof/schnorr_fs`, `proof/lookup_proof_declaration` | Each declared member's selection returned; supplied settings refused |
| `proof/admit_proof_composition` | Proof composition admission comparing `credential-form`, `envelope-algebra`, `verifier-form`, `delivery-statement-version`, and `declaration.collaborators == B::SET` (`DeliveryProofCollaboratorSet`) | `proof/lookup_proof_declaration`, `proof/admit_proof_selection`, `kem/lookup_kem_declaration`, `envelope/lookup_envelope_declaration`, `pairing/lookup_pairing_declaration` | Suite algebra, version, and collaborator bundle admitted before construction |
| `proof/factory` | Capability-only delivery-proof factory dispatching `IDeliveryProofCollaborators` (`None`, `Pairing`, `Lattice`) after composition admission, plus family integration test | `proof/lnp22_ve`, `proof/schnorr_fs`, `chain-forms/factory`, `proof/admit_proof_composition` | CR-09 capability-only delivery-proof contract |
| `Domain model` (module cluster) | Remaining `crates/domain` modules (`suite/` immutable compatibility statement `IC-05`/`IC-09`, `hash_card/` Option C1 descriptor, `attempt/`, etc.) and `encoding/<type>` canonical descriptions (holding zero asset identity) | [domain/secret](#import-domainsecret), [domain/suite_identifier](#import-domainsuite_identifier), [domain/parameter_set_identifier](#import-domainparameter_set_identifier), [encoding/factory](#import-encodingfactory), `kem/factory` | `IC-05`, `IC-09` compatibility-statement & Option C1 hash-card domain invariants |
| `Payload cipher family` (module cluster) | `cipher/aes_ctr` (`AES-256-CTR`, `64`-bit IV ‖ `64`-bit block counter, NIST Category 5, `2^68` `maxAddressableBytes` via RustCrypto `aes`/`ctr`), admissions, and `cipher/factory`; creates `adapters/cipher` | `Domain model` | CR-01 payload encryption contract, `(IV << 64) \| block_index` layout, and extent bounds |

#### pairing/bn254_arkworks ownership

- BN254 concrete on `arkworks` (`ark-ec`, `ark-ff`, `ark-bn254` 0.6.0) adapting its reduced-pairing multiple to exact `(p^12 - 1)/r` (`num-bigint` 0.4.8 in tests, `CR-10`), declaring curve, first-group-only arithmetic, verifier form, precompile encodings, and target-group encoding.
- Authors `IPairingAdapter` (**subset-only collaborator** of pairing concretes, never on `kem`/`envelope`/`proof` surfaces), `IPairingReference`, subgroup-checked scalar/group types, value identifiers with wire codes, declaration type, and family mock; creates `adapters/pairing`.

#### hash-to-scalar/keccak256 ownership

- `keccak256` collaborator concrete mapping domain-tagged bytes into the scalar field its `params` name (supplied from `bb1_depth_one` / `schnorr_fs` declarations, never an ambient `pairing` dependency and never computing protocol `bytes64` digests).
- Authors the hash-to-scalar interface, domain-tag and scalar-field value identifiers with wire codes, declaration, and family mock; creates `adapters/hash-to-scalar`.

#### kem/c12_mp ownership

- Primary post-quantum pure-Rust `[MP12]` `Module-LWE` concrete (`Alternative B` asset scope, `R_p = Z_p[X]/(X^{256}+1)`, `p ≡ 5 mod 8`, `KemCollaboratorSet::LatticeXof`): trapdoor `T_0` issuance secret (`R_Z` zeroized on setup, public `z_pub`), `e_{rest} = (a_{tail}, b_1, b_2)` (`26.9–32.3 KiB` Cat 3 / `35.0–44.6 KiB` Cat 5) reconstructing `a_head` mod `p`, 1D integer Gaussian `reissue` keeping invariants constant across `∞` resales (`R09`), `SHAKE256` `FO` capsules (`45.6–75.8 KiB`), and 0-byte `checkCapsule` (`E93`, `E94`).
- Authors capability-only `ICredentialKemAdapter` (`setup`, `bindIdentity`, `issue`, `reissue`, `checkCredential`, `encapsulate`, `checkCapsule`, `decapsulate`), `KemCollaboratorSet` & `IKemCollaborators` (`None`, `PairingAndHashToScalar`, `LatticeXof`), `credential-form` and `identity-scope` value identifiers, declaration type, and family mock; creates `adapters/kem`.

#### kem/bb1_depth_one ownership

- Classical depth-one Boneh–Boyen concrete (`KemCollaboratorSet::PairingAndHashToScalar`) for public-plaintext `Base` (`C11a` entitlement scope / `C11c` escrow asset scope) plus optional explicit-publisher `Alternative D` (`C11a` + `C12-MP` `KMAC256` dual-PRF combiner on `Chain_PQ`, `S32`): issuance secret (private scalar `α`), `reissue` without the issuance secret, subgroup/pairing `checkCredential` & `checkCapsule`, and canonical-field serialization.

#### envelope/mlwe_envelope ownership

- Primary post-quantum pure-Rust `Module-LWE` recipient envelope concrete (`EnvelopeCollaboratorSet::Lattice`): `(seed_B, t_B)` public keys (`3.8–6.6 KiB`), mandatory `0x09` `T1` short-key PoP (`75–112 KiB` QROM), and 1-step deterministic `I_ν`-omitted stream mask (`52.5–94.1 KiB`) over canonical field sequences.
- Authors capability-only `IKeyAgreementAdapter` (`generateRecipientKeys`, `admitRecipientKeys`, `wrap`, `unwrap` over canonical field sequences), `EnvelopeCollaboratorSet` & `IEnvelopeCollaborators` (`None`, `Pairing`, `Lattice`), `envelope-algebra` identifier, declaration type, and family mock.

#### proof/lnp22_ve ownership

- Primary post-quantum pure-Rust lattice verifiable-encryption concrete (`DeliveryProofCollaboratorSet::Lattice`): `E77` (`LNP22`) exact (`c_bar = 1, α_slack = 1`) `ABDLOP` binary-decomposition norm proofs over `Z` (`7`-layer NTT or `d_{zkp}=128` radix-`2^{18}` `uint64` arithmetic) + `E84` 512-bit round-chained QROM Fiat–Shamir (zero outer `FS[Π^t]` repetition `X31`), proving 1-step unchained linear validity of `E_n` across mint, sale, grant, and replacement (`223–350 KiB` Regime B QROM; `422–676 KiB` Regime A QROM, `E93`, `E94`).
- Authors capability-only `IDeliveryProofAdapter` (`proveMint`, `proveTransfer`, `verify` over canonical field sequences and secret-typed witness descriptions), `DeliveryProofCollaboratorSet` & `IDeliveryProofCollaborators` (`None`, `Pairing`, `Lattice`), `delivery-statement-version` and `verifier-form` identifiers, declaration type, and family mock.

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
        u_kdf["kdf/factory"]
        u_sig["signature/factory"]
    end

    subgraph pairing_fam["adapters/pairing (subset collaborator)"]
        direction TB
        pair_bn_ark["pairing/bn254_arkworks"]
        pair_others["pairing/{bn254_h2c,bls12_381_ark,bls12_381_h2c}"]
        pair_look["pairing/lookup_pairing_declaration"]
        pair_sel["pairing/admit_pairing_selection"]
        pair_comp["pairing/admit_pairing_composition"]
        pair["pairing/factory"]
        pair_bn_ark --> pair_others --> pair_look --> pair_sel --> pair_comp --> pair
    end

    subgraph h2s_fam["adapters/hash-to-scalar (subset collaborator)"]
        direction TB
        h2s_k["hash-to-scalar/keccak256"]
        h2s_look["hash-to-scalar/lookup_hash_to_scalar_declaration"]
        h2s_sel["hash-to-scalar/admit_hash_to_scalar_selection"]
        h2s["hash-to-scalar/factory"]
        h2s_k --> h2s_look --> h2s_sel --> h2s
    end

    subgraph kem_fam["adapters/kem (capability-only)"]
        direction TB
        kem_c12["kem/c12_mp"]
        kem_bb1["kem/bb1_depth_one"]
        kem_look["kem/lookup_kem_declaration"]
        kem_sel["kem/admit_kem_selection"]
        kem_comp["kem/admit_kem_composition"]
        kem["kem/factory"]
        kem_c12 --> kem_bb1 --> kem_look --> kem_sel --> kem_comp --> kem
    end

    subgraph env_fam["adapters/envelope (capability-only)"]
        direction TB
        env_ps["envelope/possession_statement"]
        env_mlwe["envelope/mlwe_envelope"]
        env_others["envelope/{pairing_elgamal,ml_kem_pairwise}"]
        env_look["envelope/lookup_envelope_declaration"]
        env_sel["envelope/admit_envelope_selection"]
        env_comp["envelope/admit_envelope_composition"]
        env["envelope/factory"]
        env_ps --> env_mlwe --> env_others --> env_look --> env_sel --> env_comp --> env
    end

    subgraph cf_fam["adapters/chain-forms"]
        direction TB
        cf_concs["chain-forms/{evm,pq}"]
        cf_look["chain-forms/lookup_chain_forms_declaration"]
        cf_sel["chain-forms/admit_chain_forms_selection"]
        cf_comp["chain-forms/admit_chain_forms_composition"]
        cf["chain-forms/factory"]
        cf_concs --> cf_look --> cf_sel --> cf_comp --> cf
    end

    subgraph proof_fam["adapters/proof (capability-only)"]
        direction TB
        proof_ms["proof/mint_statement"]
        proof_ts["proof/transfer_statement"]
        proof_lnp["proof/lnp22_ve"]
        proof_sfs["proof/schnorr_fs (+ challenge)"]
        proof_look["proof/lookup_proof_declaration"]
        proof_sel["proof/admit_proof_selection"]
        proof_comp["proof/admit_proof_composition"]
        proof["proof/factory"]
        proof_ms --> proof_ts --> proof_lnp --> proof_sfs --> proof_look --> proof_sel --> proof_comp --> proof
    end

    subgraph dom_cipher["Domain Model & Payload Cipher Clusters"]
        direction TB
        s_domain["Cluster: Domain model (suite, hash_card)"]
        s_cipher["Cluster: Payload cipher family (adapters/cipher)"]
        s_domain --> s_cipher
    end

    u_ws --> pair_bn_ark
    u_rand --> pair_bn_ark
    u_enc --> h2s_k
    u_sec --> kem_c12
    u_hash --> kem_c12
    u_kdf --> kem_c12
    pair --> kem_bb1
    h2s --> kem_bb1
    u_enc --> env_ps
    u_kdf --> env_mlwe
    pair --> env_others
    h2s --> env_others
    u_enc --> cf_concs
    u_sig --> cf_concs
    u_enc_look --> cf_comp
    u_dom --> proof_ms
    env --> proof_ms
    cf --> proof_ms
    kem --> proof_lnp
    pair --> proof_sfs
    h2s --> proof_sfs
    kem_look --> proof_comp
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
    env_look --> d_hcfg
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
    kem --> d_shells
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
  - [shells-services-and-release.md — Import: kem/factory](./shells-services-and-release.md#import-kemfactory)

### Export: envelope/lookup_envelope_declaration
- **Producer:** `envelope/lookup_envelope_declaration`
- **Downstream consumers:**
  - [harness-config-and-runner.md — Import: envelope/lookup_envelope_declaration](./harness-config-and-runner.md#import-envelopelookup_envelope_declaration)
  - [workflows-and-composition.md — Import: envelope/lookup_envelope_declaration](./workflows-and-composition.md#import-envelopelookup_envelope_declaration)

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

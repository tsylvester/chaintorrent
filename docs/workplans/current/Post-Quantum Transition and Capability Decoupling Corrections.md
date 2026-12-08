* `[ ]`   `incomplete item`

* `[✅]`   `complete item`

# Post-Quantum Transition and Capability Decoupling Corrections

## Purpose of Correction

Reconciled post-quantum cryptographic research (`P16`, `Q11`–`Q20`, `S23`–`S45`, `X24`–`X34`, `E93`, `E94`, `Log 57`), capability-only adapter decoupling and subset-only collaborator dependency injection (`Gate A` in [To-Do Coupling Discovery.md](./To-Do%20Coupling%20Discovery.md), [composition.md](../../agents/composition.md), [families.md](../../agents/families.md), [dependency-injection.md](../../agents/dependency-injection.md), and [mocks.md](../../agents/mocks.md)), the canonical specifications (`Gate B` in [docs/research](../../research/)), and all twelve planning documents in [docs/project-planning](../../project-planning/) (including the ten subgroup maps under [docs/project-planning/dependency-map](../../project-planning/dependency-map/)) are complete on disk.

The existing workplans under `docs/workplans/current/` predate both `Gate A` and `Log 57`: their nodes still put pairing-concrete vocabulary and group elements on the `kem`, `envelope`, `proof`, and `hash-to-scalar` family surfaces, construct subset-only collaborators privately or unconditionally across runner chains, assume 32-byte `BLAKE3`/Bao roots, `BLAKE3`/`keccak256` derivations, and 1-byte signature scheme codes, and omit the post-quantum sponge, lattice KEM/envelope/proof, signature, `Chain_PQ` forms/client/harness, and collaborator-router source units mapped in [docs/project-planning/dependency-map](../../project-planning/dependency-map/).

This correction plan guides restating existing nodes and inserting newly mapped source-unit nodes in `docs/workplans/current/` under two hard scope boundaries:

- **Developed source-unit span (`MS-07` boundary).** Node-level restatements and new node insertions apply **strictly through the `Swarm transport and seed host` milestone** — covering `Workspace and discipline bootstrap`, the `Cryptographic validation harness` grouping (`Core cryptographic primitives, sponge commitments, and pairing collaborators`, `Credential KEM` including `workflows/sidecar/{derivation_context,wrap,unwrap}`, `Envelope`, `Delivery proof and on-chain verifier`, and `Harness measurement and report`), `Signature services`, `Post-quantum signature concretes`, and `Swarm transport and seed host` ([milestones.md](../../project-planning/milestones.md), [master-plan.md](../../project-planning/master-plan.md)). Milestones after `Swarm transport and seed host` carry `Log 57` and `Chain_PQ` updates strictly at **milestone-level overview granularity** where pre-WBS sections summarize them and **must never be expanded to per-file WBS nodes** in this pass.
- **Files excluded from modification.** Leave `docs/workplans/to-do.md` (unscheduled debt only), `Family, Identifer, and Admissions Corrections.md`, and the frozen blind re-derivation reports ([PQ Rederivation Full Report.md](../../research/PQ%20Rederivation%20Full%20Report.md) and [PQ Rederivation Summary Conclusion.md](../../research/PQ%20Rederivation%20Summary%20Conclusion.md)) untouched.

## The Corrections to be Made

Every workplan pre-WBS section and every WBS node inside the developed span must satisfy all eight correction categories below, checked against [To-Do Coupling Discovery.md](./To-Do%20Coupling%20Discovery.md) and [docs/project-planning](../../project-planning/).

- **Capability-only family surfaces, canonical-field handoff, and `issuance secret` vocabulary (`Gate A`, `To-Do Coupling Discovery.md`, `families.md`).**
  - **Shared terminology:** Replace pairing-only `master scalar`, `identity element`, `rerandomize`, credential group-component tuples, and pairing group-element statement fields on every shared surface, workflow, delivery driver, and custody description with **`issuance secret`** (`[MP12]` trapdoor `T_0` with `R_Z` zeroized on setup in `kem/c12_mp`; private scalar `α` strictly inside `kem/bb1_depth_one`), `bind_identity` (over canonical identity bytes), `reissue` (without the issuance secret), `check_credential`, `check_capsule`, canonical field sequences (`encoding` family), and secret-typed witness/coins descriptions.
  - **`adapters/kem` (`ICredentialKemAdapter`):** Capability-only methods (`setup`, `bind_identity`, `issue`, `reissue`, `check_credential`, `encapsulate`, `check_capsule`, `decapsulate` returning a family-owned `Secret`-typed byte value of declared length); associated types `ParameterSet`, `IssuanceSecret`, `Identity`, `Credential`, `Capsule`, and `ReissueWitness`; family-owned `CredentialForm` and `IdentityScope` (`Asset` vs. `Entitlement`) value identifiers; zero pairing types or pairing bounds on `kem` surfaces.
  - **`adapters/envelope` (`IKeyAgreementAdapter`):** Capability-only methods (`generate_recipient_keys`, `admit_recipient_keys`, `wrap`, `unwrap`) receiving and returning credentials as `encoding` canonical field sequences (each concrete rebuilds and validates its own typed values from those fields, with zero `kem` concrete or `pairing` types on `envelope` surfaces); family-owned `EnvelopeAlgebra` value identifier and declared `CredentialForm` compatibility.
  - **`adapters/proof` (`IDeliveryProofAdapter`):** Capability-only methods (`prove_mint`, `prove_transfer`, `verify`) taking secret-typed `ReissueWitness` / issuance-witness and wrap-coins descriptions (`families.md` `# A result only one member's model shapes`) plus factory-owned statement types (`proof/mint_statement`, `proof/transfer_statement`) generic over `IChainForms` whose credential, recipient-key, and envelope fields are canonical field sequences beside `bytes64` digests and `uint16` purpose/version codes (zero `pairing` dependency on `proof` surfaces or transcript statements); family-owned `DeliveryStatementVersion` and `VerifierForm` value identifiers.
  - **`adapters/hash-to-scalar` & `adapters/pairing`:** Remove every `pairing` dependency and `"scalar of the resolved pairing's field"` phrasing from `hash-to-scalar`; `hash-to-scalar` maps domain-tagged bytes (via `encoding/factory`) into the scalar field its `params` name (owning domain-tag and scalar-field value identifiers with wire codes), supplied by requiring pairing concretes (`kem/bb1_depth_one`, `proof/schnorr_fs/challenge`) from their own declarations. Position `adapters/pairing` (`bn254_arkworks`, `bn254_halo2curves`, `bls12_381_arkworks`, `bls12_381_halo2curves`, proving exact `(p^12 - 1)/r` Miller-loop and CFRG vectors `CR-10`) strictly as a subset-only collaborator family of pairing-based concretes.
  - **Immutable compatibility statement (`IC-05`, `IC-09`):** Chaining selection and composition admissions across composed families and compared value identifiers (`CredentialForm`, `IdentityScope`, `EnvelopeAlgebra`, `DeliveryStatementVersion`, `VerifierForm`, commitment/KDF/encoding/forms identifiers, plus collaborator identifiers only when a selected member requires them) defines the deployment compatibility statement (`domain/suite_identifier`, `bytes64`), failing closed as `Incompatible` before construction or side effects.

- **Subset-only collaborator visitor bundles and per-set case runners (`Gate A`, `composition.md`, `dependency-injection.md`, `mocks.md`).**
  - Each family whose members differ in collaborator requirements owns in `factory/interface.rs` a `<Family>CollaboratorSet` value identifier (`const fn name(self) -> &'static str`), an `I<Family>Collaborators` trait held on `Create<Family>Deps<B, C>` as `pub collaborators: B` with `const SET: <Family>CollaboratorSet` and three-argument visitor-dispatch methods returning `Mismatch { expected, provided }` (propagated in `Create<Family>ErrorReturn::Collaborators`), and capability-named bundle structs carrying **only** the lifetimes and type parameters their own fields hold (zero `Option` collaborator fields, zero placeholder generics, zero `Box<dyn Any>`/`unsafe`/`panic!`, and zero private collaborator construction inside `create_<family>`):
    - `kem/factory` (`KemCollaboratorSet`): `None` (`NoKemCollaborators`, used by `MockICredentialKemAdapter`), `PairingAndHashToScalar` (`PairingKemCollaborators`, required by `kem/bb1_depth_one`), and `LatticeXof` (`LatticeXofKemCollaborators`, required by `kem/c12_mp`).
    - `envelope/factory` (`EnvelopeCollaboratorSet`): `None` (`NoEnvelopeCollaborators`, used by `MockIKeyAgreementAdapter`), `Pairing` (`PairingEnvelopeCollaborators`, required by `envelope/pairing_elgamal`), and `Lattice` (`LatticeEnvelopeCollaborators`, required by `envelope/mlwe_envelope` and `envelope/ml_kem_pairwise`).
    - `proof/factory` (`DeliveryProofCollaboratorSet`): `None` (`NoDeliveryProofCollaborators`, used by `MockIDeliveryProofAdapter`), `Pairing` (`PairingProofCollaborators`, required by `proof/schnorr_fs`), and `Lattice` (`LatticeProofCollaborators`, required by `proof/lnp22_ve`).
    - `signature/factory` (`SignatureCollaboratorSet`): `None` (`NoSignatureCollaborators`, required by deterministic `ed25519`, `secp256k1`, and `MockISignatureAdapter`) and `RandomSource` (`RandomSourceSignatureCollaborators`, required by hedged `ml_dsa_87`, `ml_dsa_65`, and `composite_mldsa_p384`), removing `CreateRandomSourceParams` from `CreateSignatureParams` and removing private `create_random_source` calls inside `create_signature`.
  - `admit_<family>_composition` verifies `declaration.collaborators == B::SET` before construction; `factory/mock.rs` provides bundle builders (`build_no_<family>_collaborators`, handed collaborator-borrow builders) and one case runner per non-empty `<Family>CollaboratorSet`, routing declared-set integration blocks via `lookup_<family>_declaration` rather than matching concrete names (`mocks.md`).

- **64-byte identifiers, `Keccak-f[1600]` Option H1 sponge/KDF, Option C1 `CT-MERKLE-512-4K-V1` commitments, and EVM/`QRVM` ABI encoding (`S41`, `S45`, `X32`, `CR-02`, `CR-11`).**
  - **Domain identifiers (`crates/domain`):** Restate `domain/deployment_identity`, `domain/suite_identifier`, and `domain/parameter_set_identifier` to `bytes64` (`64`-byte / `512`-bit raw non-scalar digests) with fallible `try_new` constructors, and verify `domain/group_index` and `domain/piece_geometry` carry zero hardcoded piece-group defaults.
  - **`adapters/hashing` (`foundation-and-core-primitives.md`):**
    - Insert new first concrete node **`hashing/ct_merkle_512_4k`** ahead of `hashing/blake3_bao` (creating `adapters/hashing` and authoring the 64-byte root/outboard/path/chunk types refusing all-zero roots, `CT-MERKLE-512-4K-V1` `4 KiB` leaves over `sha3`/`tiny-keccak` `cSHAKE256-512`, `3.125%` outboard, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte single-leaf root `CV_leaf(0, 0x01 ‖ u64le(0), "")`, `Public`/`Keyed`/`Absent` modes, raw `bytes64` non-scalar digests, and `SHAKE256` XOF, with zero name-hashing `PR-02` and zero `encoding` dependency).
    - Enforce **Option C1**: 64-byte `CT-MERKLE-512-4K-V1` is universal for `Public` `asset_root` and local CAS while per-deployment `commitmentSchemeId` (`ciphertextRoot`, `sidecar.root`) is publisher-selectable; restate `hashing/blake3_bao` as second concrete (legacy classical `Base` suites only) and restate `lookup_hashing_declaration`, `admit_hashing_selection`, `admit_hashing_composition`, and `hashing/factory`.
  - **`adapters/encoding` (`foundation-and-core-primitives.md`):** Restate `encoding/canonical_field_reader` (`bytes64`, `bytes32`, `bytes20`, `uint16`, `uint32`, `uint64`, `uint256`, `string`, `bytes` field kinds and `EncodingTypeName` wire codes) and `encoding/abi` (`alloy` 32-byte EVM ABI with `FixedBytes20` always `bytes20` and `bytes64` as `bytes32[2]` / `64 B` slice, plus `64 B`-word `QRVM` ABI for `Chain_PQ`, alongside 64-byte `encoding/root`), plus `lookup_encoding_declaration`, `admit_encoding_selection`, and `encoding/factory`.
  - **`adapters/kdf` & `workflows/sidecar/{derivation_context,wrap,unwrap}`:** Insert new first concrete node **`kdf/kmac256`** (`NIST SP 800-185` Option H1 canonical default over `sha3`/`tiny-keccak`, freezing customization strings and 256-bit/512-bit outputs against NIST CAVP vectors) ahead of restated second concrete `kdf/blake3_keyed` (legacy `Base` only) and `kdf/{lookup_kdf_declaration,admit_kdf_selection,factory}`; restate `workflows/sidecar/{derivation_context,wrap,unwrap}` over 64-byte `hashing` root, `bytes64` domain identifiers, capability-only `kem` `EncapsulatedKey` secret bytes, and Option H1 `KMAC256` (`blake3_keyed` legacy).

- **Post-quantum `kem`, `envelope`, and `proof` concretes and restated classical concretes (`cryptographic-delivery-families.md`, `Q12`–`Q15`, `S27`, `S32`, `S35`–`S39`, `S44`, `S45`, `X24`–`X31`, `X34`).**
  - **`adapters/kem`:** Insert **`kem/c12_mp`** (pure-Rust `[MP12]` `Module-LWE` `Alternative B` asset-scope primary PQ target over `R_p = Z_p[X]/(X^{256}+1)`, `p ≡ 5 mod 8`, `KemCollaboratorSet::LatticeXof`: trapdoor `T_0` `issuance secret` with `R_Z` zeroized on setup, `z_pub = (z_top, 2, m_2)` or Planted-Bézout `(1+fg, f)` tail, `e_{rest} = (a_{tail}, b_1, b_2)` reconstructing `a_head` mod `p` at `26.9–44.6 KiB`, 1D integer Gaussian `reissue` keeping `2a - z_top·b_1` and `m_2·b_1 - 2b_2` constant across `∞` resales `R09`, `SHAKE256` `FO` capsules at `45.6–75.8 KiB`, and 0-byte `check_capsule`), restate **`kem/bb1_depth_one`** (`KemCollaboratorSet::PairingAndHashToScalar` for `$0.00` public-plaintext `Base` `C11a`/`C11c` and optional `Alternative D` `C11a` + `C12-MP` `KMAC256` combiner on `Chain_PQ`), and restate `kem/{lookup_kem_declaration,admit_kem_selection,admit_kem_composition,factory}`.
  - **`adapters/envelope`:** Restate **`envelope/possession_statement`** over `encoding/factory` alone (covering `0x09` `T1` short-key PoP and Schnorr PoP with zero `pairing` dependency); insert **`envelope/mlwe_envelope`** (`EnvelopeCollaboratorSet::Lattice`: `(seed_B, t_B)` `3.8–6.6 KiB` public keys, mandatory `0x09` `T1` short-key PoP `75–112 KiB` QROM, 1-step deterministic `I_ν`-omitted stream mask `52.5–94.1 KiB`), restate **`envelope/pairing_elgamal`** (`EnvelopeCollaboratorSet::Pairing`, canonical-field `wrap`/`unwrap` with zero `kem` dependency), insert **`envelope/ml_kem_pairwise`** (`Q17g` `FIPS 203` `ML-KEM-1024` `0x0042` / `MLKEM1024-P384` `0x0051` floor over `ml-kem` + `p384`, §7.2 `ek` validation, mandatory hedged coin `m` `X33`, immediate `dk_pair` zeroization `IW-05`), and author/restate `envelope/{lookup_envelope_declaration,admit_envelope_selection,admit_envelope_composition,factory}`.
  - **`adapters/proof`:**
    - Restate **`proof/mint_statement`** and **`proof/transfer_statement`** over canonical field sequences, `bytes64` digests, and `uint16` purpose/version codes (supporting 1-step unchained `E_n` under `lnp22_ve` and `E_o`-carrying transfers under `schnorr_fs`, zero `pairing` dependency).
    - Insert **`proof/lnp22_ve`** (`DeliveryProofCollaboratorSet::Lattice`: `E77` exact `c_bar = 1, α_slack = 1` `ABDLOP` binary-decomposition norm proof over `Z` via 7-layer NTT or `d_{zkp}=128` radix-`2^{18}` `uint64` split + `E84` 512-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir, zero outer `FS[Π^t]` repetition `X31`, proving 1-step unchained linear validity of `E_n` across mint, sale, grant, and replacement); restate **`proof/schnorr_fs/challenge`** (concrete-owned helper over `hash-to-scalar` `params`-named scalar field), **`proof/schnorr_fs`** (`DeliveryProofCollaboratorSet::Pairing`), and `proof/{lookup_proof_declaration,admit_proof_selection,admit_proof_composition,factory}`.

- **Post-quantum `signature` concretes, `uint16` `schemeId`, `bytes64` key commitments, and `S40`/`X33` guards (`foundation-and-core-primitives.md`, `Q17a`, `Q17d`, `S40`, `S42`, `X33`).**
  - Restate `adapters/signature` around `SignatureCollaboratorSet` (`None` vs. `RandomSource`), `scheme_id: uint16` exported via `provides` (zero address derivation on `ISignatureAdapter`), and explicit-nonce replay discipline (`X33`, never signature bytes): deterministic `signature/ed25519` and `signature/secp256k1` (`Base` chain layer only, zero `Chain_PQ` migration or `pq_key_commitment` rotation authority `X33`) under `None`.
  - Author/restate hedged **`signature/ml_dsa_87`** (NIST Category 5 primary target, `2,592 B` pk / `4,627 B` sig over pure-Rust `fips204` 0.5.0, `ctx ≤ 255 B` with `ctx = ""` in `RFC 9964` JOSE and `"chaintorrent.claim-voucher.v1"` in vouchers), `signature/ml_dsa_65` (Category 3 floor over `fips204` 0.5.0), and **`signature/composite_mldsa_p384`** (`RFC 10073` `.49`/`.46` `P-384`-only Cat 5 hybrid floor over `fips204` + `p384` + `sha2`, zero component-key reuse `S40`) under `RandomSource`, plus `lookup_signature_declaration`, `admit_signature_selection`, `admit_signature_composition` (`declaration.collaborators == B::SET`), and `signature/factory` (using member-increment nodes per `families.md` `# A further concrete extends its family` where `Signature services` precedes `Post-quantum signature concretes`).
  - Restate **`domain/handshake_key_commitment`** to `bytes64` (`H_512("CT-KEY-COMMIT-V1" ‖ u16be(scheme_id) ‖ u32be(|pk|) ‖ pk)`) paired with `signature`'s `uint16` `scheme_id` over `hashing/factory` and `signature/factory`, refusing all-zero bytes and covering both handshake commitments and Day-1 `ML-DSA-87` `pq_key_commitment` anchors.

- **Two-stage `chain-forms`, `chain` clients, `apps/harness-crypto` collaborator routing, and foundational `contracts/evm` units (`chain-client-family.md`, `harness-generators-and-verifiers.md`, `harness-config-and-runner.md`, `contract-suites.md`).**
  - **`adapters/chain-forms`:** Restate `chain-forms/evm` (`20 B` right-padded `bytes20` identity, `32 B` block/`txid` reference forms, and EIP-712 signed intents with explicit `IntentNonce` `X33` and `uint16` `scheme_id`), insert **`chain-forms/pq`** (`64 B` `bytes64` native `Chain_PQ` identity `LC04`, `64 B` `cSHAKE256-512` block/`txid` reference forms `BS32`, `64 B`-word `QRVM` ABI forms, `uint16` `scheme_id`, `ML-DSA-87` signed intents compatible with `CAIP-2` `chainpq:<chain_id>` external signers and explicit `IntentNonce` `X33`), and restate `chain-forms/{lookup_chain_forms_declaration,admit_chain_forms_selection,admit_chain_forms_composition,factory}`.
  - **`adapters/chain` (harness-path units only; `chain/quorum_view` remains post-swarm):**
    - Restate `chain/factory` types authored by `chain/base/settings` and `chain/base`: replace the duplicate internal 32-byte `HandshakeKeyCommitment` with `domain/handshake_key_commitment` (`bytes64`), parameterize or widen `SettlementReference` (block hash) and `RecoveredEnvelope` (`txid`) via `IChainForms` so `Chain_PQ` carries native `64 B` `cSHAKE256-512` digests beside `Base` `32 B` hashes (`BS32`), and expose `ct_getProof` (`CT-JMT-512`/`MMR`) and `receipts_root_64B`-verified `ct_getEvents` hooks (`BS23`, `BS30`).
    - Restate `chain/base/settings` (keeping `Base` pairing precompile encodings inside `base`'s declaration off the generic `chain` surface) and `chain/base` (`alloy` 2.5.0 over `XA-11` TLS 1.3, `$0.00` public-plaintext `Base` stage `LC-03`, Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation calldata check `X33`, updated `contracts/evm/abi/{Registry,IEntitlement}.json`).
    - Insert **`chain/pq/settings`** and **`chain/pq`** (`theQRL/go-qrl` `QRVM` client over `XA-11` TLS 1.3 with zero unconditional `pairing` dependency, authoring `contracts/pq/abi/{Registry,IEntitlement}.json`, ~2 s BFT tier mapping `LC05`, `1.5 MiB` 1-step `E_n` recovery `LC06`, `ct_getProof` and `receipts_root_64B` `ct_getEvents` verification, `R_Base(B_freeze)` views `LC09`, and `QRVM` 3D vector gas/fee descriptions across `0x03`, `0x08`–`0x0E`, and conjunctive `0x10`–`0x19`), and restate `chain/{lookup_chain_declaration,admit_chain_selection,admit_chain_composition,factory}`.
  - **`apps/harness-crypto`:**
    - Restate `benchmark` (adding `ct_merkle_512_4k` and `kmac256` timings `E93`) and capability-only `delivery/mint` and `delivery/transfer` (removing all `pairing` bounds; operating over `issuance secret`, canonical field sequences, witness/coins descriptions, and both 1-step unchained `E_n` and `E_o`-chained transfers).
    - Restate `generate/solidity/{render,constants,group_vectors,rejection_vectors,mapping_vectors,possession_vectors,challenge_vectors,proof_vectors,settings}` and `generate/solidity` (`bytes64` digests, `uint16` codes, `IntentNonce` `X33`, `<generated>/<suite_or_pairing>/<encoding>` cell directories); insert `Chain_PQ` **`generate/qrvm`** source unit(s) (with `qrvm/settings`, decomposing per-file helpers under the 600-line ceiling of `dependency-injection.md` to emit `contracts/pq/generated/` sponge/`0x08`–`0x0A` lattice vectors with zero `pairing` dependency); restate `generate/{lookup_generate_declaration,admit_generate_selection,admit_generate_composition,factory}`.
    - Restate `verifier/evm` (`contracts/evm/abi/IDeliveryVerifier.json` over `bytes64` digests and `uint16` codes), insert **`verifier/qrvm`** (`contracts/pq/abi/IDeliveryVerifier.json` over `0x09` `ctMlwePopVerify` and `0x0A` `ctMlweDeliverVerify`, zero `pairing` dependency), and restate `verifier/{lookup_verifier_declaration,admit_verifier_selection,admit_verifier_composition,factory}`, `measure` (sizing via `encoding`/declared lengths rather than pairing-only encoders), and `report` (`16 KiB` classical and `4 MiB` PQ piece-group defaults; `Q15` `Chain_PQ` free-path dollar ceiling held on live fee parameters).
    - Restate `config/{layers,admit_selections,admit_statements,admit_generate,admit_output}` and `config` (`harness.toml` covering classical `base`/`solidity`/`evm` and PQ `pq`/`qrvm` tables, `bytes64` digests, `20 B` and `64 B` deployment-record addresses).
    - Restate `run/{admit_contexts,generate_consumer,verifier_consumer,delivery_proof_consumer,key_agreement_consumer,kem_consumer,chain_consumer,chain_forms_consumer,encoding_consumer}`, **replace unconditional outer `pairing`/`hash-to-scalar` runner consumers with `run/collaborator_consumer`** (routing `PairingAndHashToScalar`/`Pairing` bundles strictly to classical cells and `LatticeXof`/`Lattice` bundles to PQ cells by reading `declaration.collaborators` via `lookup_{kem,envelope,proof,verifier}_declaration`), and restate `run`, `output`, and `main`.
  - **Foundational `contracts/evm` harness-span units (`ParameterSets`, `PairingLib`, `DeliveryVerifier`, `IdentityAccount`, `Binding`, `Registry`, `deploy` only):** Restate to `bytes64` (`bytes32[2]` / `64 B`) digests/roots/commitments, `uint16` `schemeId`/version/purpose codes, explicit monotonic `IntentNonce` (`X33`), Day-1 `bytes64` `pqKeyCommitment` (`ML-DSA-87` rotation calldata signature guard `S43`, `X33`) and `bytes64` JCS DID `anchorHash` on `Binding`, and `$0.00` public-plaintext-only `Base` enforcement (`LC-03`, Option C1 `commitmentSchemeId`) on `Registry`. Leave all post-harness `contracts/evm` and `contracts/pq` clusters at milestone level (`MS-07`).

- **Swarm transport, discovery, storage, and seed-host source units (`swarm-and-storage-adapters.md`, `SW-01`–`SW-07`, `EC-02`).**
  - Restate `transport/rqbit/settings`, `transport/rqbit`, and `transport/{lookup_transport_declaration,admit_transport_selection,factory}` for `bytes64` ciphertext/sidecar roots (`hashing/factory`), post-SHA-1 streaming Merkle piece verification under `CT-MERKLE-512-4K-V1` (`4 KiB` leaves, `3.125%` outboard, `u64le(i)`, `u64le(total_len)`, `0`-byte root check) or the deployment's declared Option C1 `commitment_scheme_id` (`blake3_bao` legacy), and `MerkleStreamNative` reserved V2 naming (replacing `Blake3Native`).
  - Restate `discovery/{admit_peers,local/*,locator_of,dht/*,pex/*,tracker/*,aggregate,lookup_discovery_declaration,admit_discovery_selection,admit_discovery_composition,factory}` and `storage/{redb,lookup_storage_declaration,admit_storage_selection,factory}` where 64-byte `bytes64` roots/keys cross `hashing/factory` or `encoding/factory` (leaving `discovery/seeder_map` at post-swarm milestone level).
  - Restate `seed-host/owned/settings`, `seed-host/owned`, `seed-host/rqbit/settings`, `seed-host/rqbit`, and `seed-host/{lookup_seed_host_declaration,admit_seed_host_selection,factory}` for `bytes64`-root-keyed ciphertext/sidecar storage, `3.125%` `CT-MERKLE-512-4K-V1` / `commitment_scheme_id` outboards, and random verified-streaming Merkle chunk custody challenges (`SW-04`) via `hashing/factory`.

- **Repository node-authoring and governance invariants (`docs/agents/`).**
  - Every revised or inserted node is written tautologically and idempotently in present tense (`workplan-structure.md`: zero `AMENDED`/`REVISED`/`UPDATED` markers, zero "was X, now Y" history, zero conditional counts), omits teaching-only `## N. Title` headers and `Conforms to:` lines (node-template canaries), obeys immutable TDD element ordering (`tdd-ordering.md`), carries complete `interaction.spec.md` integration entries/callee dispositions/routes/surfaces, declares multi-family case-runner types in `interface.rs` (`#[cfg(any(test, feature = "mocks"))]`) and builders/levels/runners in `mock.rs` (`mocks.md`), reopens (`[ ]`) every changed/added line and its ancestor lines up to the node's top-level line where files on disk do not yet satisfy it, uses zero ordinal container/node numbering, and keeps every line strictly `< 1,000` characters (`line-length.md`).

## Producers of the Items to be Corrected

Each producer below is corrected before any node that consumes it.

- **`workspace/cargo`, `domain/secret`, `adapters/random`, and `workspace/ci`.** Workspace lint table, `librqbit` `chaintorrent-overlay` `[patch.crates-io]` source and `deny.toml` gate, non-formattable `zeroize`-on-drop `Secret` wrapper, and no-settings `random/factory` (`random/os`) feeding hedged `signature`, `kem`, `envelope`, `proof`, and `pairing` concretes.
- **Core `bytes64` domain identifiers (`domain/{deployment_identity,suite_identifier,parameter_set_identifier,group_index,piece_geometry}`).** `64`-byte fallible-constructor identifiers consumed by `workflows/sidecar`, `proof/{mint_statement,transfer_statement}`, `chain/{base,pq}`, and `apps/harness-crypto`.
- **`adapters/hashing` (`hashing/ct_merkle_512_4k` first, `hashing/blake3_bao` second, admissions, `hashing/factory`).** Owns the 64-byte root/outboard/path/chunk types, `CT-MERKLE-512-4K-V1` (Option C1 universal `Public` `asset_root` & CAS key), raw `bytes64` non-scalar digests, `SHAKE256` XOF (`Keccak-f[1600]`), and commitment-scheme value identifiers consumed by `encoding`, `domain/handshake_key_commitment`, `kem`, `envelope`, `proof`, `chain`, `workflows/sidecar`, `apps/harness-crypto`, `transport`, and `seed-host`.
- **`adapters/encoding` (`encoding/canonical_field_reader`, `encoding/abi` over EVM & `64 B`-word `QRVM`, `encoding/root`, admissions, `encoding/factory`).** Owns the canonical-field contract (`bytes64`, `bytes32`, `bytes20`, integers, slices) and versioned encoding identifiers consumed by `kdf`, `signature`, `hash-to-scalar`, `kem`, `envelope`, `chain-forms`, `proof`, `chain`, `workflows/sidecar`, `apps/harness-crypto`, `transport`, `storage`, and `seed-host`.
- **`adapters/kdf` (`kdf/kmac256` Option H1 first, `kdf/blake3_keyed` second, admissions, `kdf/factory`).** Owns Option H1 `NIST SP 800-185` `KMAC256` and KDF value identifiers consumed by `kem/{c12_mp,bb1_depth_one}`, `envelope/{mlwe_envelope,ml_kem_pairwise}`, `workflows/sidecar/{wrap,unwrap}`, and `apps/harness-crypto`.
- **`adapters/signature` (`SignatureCollaboratorSet`, `uint16` `scheme_id`, `ed25519`, `secp256k1`, `ml_dsa_87`, `ml_dsa_65`, `composite_mldsa_p384`, admissions, `signature/factory`) and `domain/handshake_key_commitment`.** Owns `ISignatureAdapter`, `ISignatureCollaborators`, and exported `scheme_id: uint16` consumed by `domain/handshake_key_commitment` (`bytes64`) and `adapters/chain-forms`, which precede `adapters/chain`.
- **Subset-only `adapters/pairing` and `adapters/hash-to-scalar` (`params`-named scalar field, zero `pairing` dependency).** Own pairing curve/verifier-form/target-group-encoding and scalar-field/domain-tag value identifiers consumed exclusively by pairing-based concretes (`kem/bb1_depth_one`, `envelope/pairing_elgamal`, `proof/schnorr_fs/challenge`, `proof/schnorr_fs`, `chain/base`, `generate/solidity`) and `run/collaborator_consumer`.
- **Capability-only `adapters/kem` (`KemCollaboratorSet`, `kem/c12_mp`, `kem/bb1_depth_one`, admissions, `kem/factory`) and `workflows/sidecar/{derivation_context,wrap,unwrap}`.** Own `ICredentialKemAdapter`, `IKemCollaborators`, `CredentialForm`, and `IdentityScope` consumed by `envelope/admit_envelope_composition`, `proof`, `workflows/sidecar`, and `apps/harness-crypto`.
- **Capability-only `adapters/envelope` (`EnvelopeCollaboratorSet`, `possession_statement`, `mlwe_envelope`, `pairing_elgamal`, `ml_kem_pairwise`, admissions, `envelope/factory`).** Owns `IKeyAgreementAdapter`, `IEnvelopeCollaborators`, and `EnvelopeAlgebra` consumed by `proof`, `chain/{base,pq}`, and `apps/harness-crypto`.
- **`adapters/chain-forms` (`chain-forms/evm` `20 B` / `32 B` refs, `chain-forms/pq` `64 B` principals & `64 B` refs, admissions, `chain-forms/factory`).** Owns `IChainForms` and forms identifiers consumed by `proof`, `chain`, `generate`, `verifier`, `measure`, and `run`.
- **Capability-only `adapters/proof` (`DeliveryProofCollaboratorSet`, `mint_statement`, `transfer_statement`, `lnp22_ve`, `schnorr_fs/challenge`, `schnorr_fs`, admissions, `proof/factory`).** Owns `IDeliveryProofAdapter`, `IDeliveryProofCollaborators`, `DeliveryStatementVersion`, and `VerifierForm` consumed by `chain/{base,pq}` and `apps/harness-crypto`.
- **`adapters/chain` harness-path units (`chain/base/settings`, `chain/base`, `chain/pq/settings`, `chain/pq`, admissions, `chain/factory`).** Own `ISettlementAdapter`, `IEntitlementStateAdapter`, `AttemptContext` (over `domain/handshake_key_commitment` `bytes64`), forms-associated `SettlementReference` and `RecoveredEnvelope` hashes (`BS32`), `ct_getProof`/`ct_getEvents` hooks (`BS23`, `BS30`), fee descriptions, and `contracts/{evm,pq}/abi/{Registry,IEntitlement}.json` consumed by `apps/harness-crypto/{verifier,config,run}` and foundational `contracts/evm/Registry`.
- **`apps/harness-crypto` producers (`benchmark`, `delivery/{mint,transfer}`, `generate/{solidity/*,qrvm,admissions,factory}`, `verifier/{evm,qrvm,admissions,factory}`, `measure`, `report`, `config/*`, `config`).** Precede the `run/*` consumer chain (`run/collaborator_consumer`), `run`, `output`, `main`, and foundational `contracts/evm/{PairingLib,DeliveryVerifier,IdentityAccount,Binding,Registry,deploy}` (`ParameterSets` precedes `PairingLib`, `IdentityAccount`, `Binding`, and `Registry`).
- **Parallel swarm/storage producers (`transport/*` → `discovery/*` & `storage/*` → `seed-host/*`).** Consume `hashing/factory` (`bytes64` roots, `CT-MERKLE-512-4K-V1` / `commitment_scheme_id` streaming Merkle verification and challenges) and `encoding/factory` in producer-first order through `Swarm transport and seed host`.

## Order of the Required Correction

The specifications precede the planning documents, and the planning documents precede the workplans, because each layer states what the layer below it cites. Within the specification layer and the planning layer, a document is corrected after every document it cites. Within the workplans, the pre-WBS sections precede the nodes, and nodes are corrected in Work Breakdown Structure order, so every corrected node's producers are corrected before it. Each document and each node is corrected once, for every coupling it carries.

Here, the specification layer ([docs/research](../../research/) `Gate B`) and the planning layer ([docs/project-planning](../../project-planning/) `#1`–`#12` plus all ten subgroup files in [docs/project-planning/dependency-map](../../project-planning/dependency-map/)) are already complete and verified on disk (`0` lines `>= 1,000` characters, `0` descendant references, `0` diagnostics). Work in this correction plan proceeds across the active workplan files in `docs/workplans/current/` (`ChainTorrent MVP.md` and numbered continuation files covering the developed span through `Swarm transport and seed host`), updating pre-WBS sections first and then walking WBS nodes strictly in topological producer-to-consumer order without expanding any milestone beyond `Swarm transport and seed host` (`MS-07`) and without touching `to-do.md`, `Family, Identifer, and Admissions Corrections.md`, or the frozen forensic re-derivation reports.

A node marked complete whose content changes returns to unbuilt, and its files are rebuilt from the corrected node. A node the corrected dependency map adds inside the span the workplans already author is inserted at its dependency position. A node whose content no coupling touches is unchanged.

## Document Writing Procedure

**How to work.**
- Pick up the first document that has no sub-items.
- Read the whole document or node and every rules topic applicable to it before authoring corrections.
- At each instance of a rule violation, create a new bullet under the document or node, with an anchor to the start and end of the string or section that requires correction.
- Give the exact instruction for correcting that instance to its compliant state. A factory entry marked for revision receives these anchored correction bullets just as every other revised node does; a placeholder saying only that the node must be revised is not a correction.
- Increment through the document or node until every violation has been bulleted and given a method of correction. Do not limit the review to instances resembling the first defect found.
- Review the whole document or node against the applicable rules again, ensuring that the bullets are comprehensive, coherent, complete, and correct and that no unlisted violation remains.
- Halt and ask the user to review your work.

## Correction Procedure

**How to work.**
- Find each node by its heading, the backticked node name at the start of a top-level bullet, in the document.
- Do not read forward. You will not benefit from swamping your context by trying to read everything at once. Read incrementally as you go. 
- Edit only the text identified by the correction bullets. The bullets do not limit the review: if whole-node review discovers a violation for which no correction bullet exists, report the discovery and halt so the correction document can receive the required correction before workplan editing continues.
- Elements in a workplan node follow the status marking rules from `workplan-structure.md`.
- Where an item says "replace X with Y", X is quoted from the node exactly; find it and substitute Y word for word.
- Keep each bullet on one unbroken line.
- Put no rule names or explanations into node text. Write the text the item gives.
- Complete one item at a time. 
- Mark each correction item completed only when its specified correction has been applied. A node's corrections are complete only when every violation in that node has been addressed and a whole-node review finds no remaining violation.
- Do not batch edits to any document. One edit per document per item. No lumps, blobs, or batches. 
- Move to the next item.
- Do not try to apply multiple edits from this document at once. Work one by one.  
- If you make a discovery, you must explain the discovery to the user following `discovery-halt.md`. 
- Proofs are explicitly labeled. If you haven't reached a labeled proof marker at the end of a group, you haven't completed the proofs. 
- Halt when you reach an item marked "Halt", when you complete the entire set of proofs for a group, or when you make a discovery.

## Workplan layer

Each entry names its nodes in Work Breakdown Structure order and, per node, the elements that change. An element not named is unchanged. Within a named node, every restatement of a changed item in `objective`, `role`, `module`, `deps`, `context_slice`, and `requirements` is corrected with it.

* `[ ]`   `domain/secret`
* `[ ]`   `random/os`
* `[ ]`   `domain/deployment_identity`
* `[ ]`   `domain/suite_identifier`
* `[ ]`   `domain/parameter_set_identifier`

* `[ ]`   `hashing/ct_merkle_512_4k`
* `[ ]`   `hashing/blake3_bao`
* `[ ]`   `hashing/lookup_hashing_declaration`
* `[ ]`   `hashing/admit_hashing_selection`
* `[ ]`   `hashing/admit_hashing_composition`
* `[ ]`   `hashing/factory`

* `[ ]`   `encoding/canonical_field_reader`
* `[ ]`   `encoding/abi`
* `[ ]`   `encoding/lookup_encoding_declaration`
* `[ ]`   `encoding/admit_encoding_selection`
* `[ ]`   `encoding/factory`

* `[ ]`   `kdf/kmac256`
* `[ ]`   `kdf/blake3_keyed`
* `[ ]`   `kdf/lookup_kdf_declaration`
* `[ ]`   `kdf/admit_kdf_selection`
* `[ ]`   `kdf/factory`

* `[ ]`   `signature/ed25519`
* `[ ]`   `signature/secp256k1`
* `[ ]`   `signature/ml_dsa_87`
* `[ ]`   `signature/ml_dsa_65`
* `[ ]`   `signature/composite_mldsa_p384`
* `[ ]`   `signature/lookup_signature_declaration`
* `[ ]`   `signature/admit_signature_selection`
* `[ ]`   `signature/admit_signature_composition`
* `[ ]`   `signature/factory`

* `[ ]`   `domain/handshake_key_commitment`

* `[ ]`   `pairing/bn254_arkworks`
* `[ ]`   `pairing/bn254_halo2curves`
* `[ ]`   `pairing/bls12_381_arkworks`
* `[ ]`   `pairing/bls12_381_halo2curves`
* `[ ]`   `pairing/lookup_pairing_declaration`
* `[ ]`   `pairing/admit_pairing_selection`
* `[ ]`   `pairing/admit_pairing_composition`
* `[ ]`   `pairing/factory`

* `[ ]`   `hash-to-scalar/domain_tag`
* `[ ]`   `hash-to-scalar/keccak256`
* `[ ]`   `hash-to-scalar/lookup_hash_to_scalar_declaration`
* `[ ]`   `hash-to-scalar/admit_hash_to_scalar_selection`
* `[ ]`   `hash-to-scalar/factory`

* `[ ]`   `kem/c12_mp`
* `[ ]`   `kem/bb1_depth_one`
* `[ ]`   `kem/lookup_kem_declaration`
* `[ ]`   `kem/admit_kem_selection`
* `[ ]`   `kem/admit_kem_composition`
* `[ ]`   `kem/factory`

* `[ ]`   `workflows/sidecar/derivation_context`
* `[ ]`   `workflows/sidecar/wrap`
* `[ ]`   `workflows/sidecar/unwrap`

* `[ ]`   `envelope/possession_statement`
* `[ ]`   `envelope/mlwe_envelope`
* `[ ]`   `envelope/pairing_elgamal`
* `[ ]`   `envelope/ml_kem_pairwise`
* `[ ]`   `envelope/lookup_envelope_declaration`
* `[ ]`   `envelope/admit_envelope_selection`
* `[ ]`   `envelope/admit_envelope_composition`
* `[ ]`   `envelope/factory`

* `[ ]`   `chain-forms/evm`
* `[ ]`   `chain-forms/pq`
* `[ ]`   `chain-forms/lookup_chain_forms_declaration`
* `[ ]`   `chain-forms/admit_chain_forms_selection`
* `[ ]`   `chain-forms/admit_chain_forms_composition`
* `[ ]`   `chain-forms/factory`

* `[ ]`   `proof/mint_statement`
* `[ ]`   `proof/transfer_statement`
* `[ ]`   `proof/lnp22_ve`
* `[ ]`   `proof/schnorr_fs/challenge`
* `[ ]`   `proof/schnorr_fs`
* `[ ]`   `proof/lookup_proof_declaration`
* `[ ]`   `proof/admit_proof_selection`
* `[ ]`   `proof/admit_proof_composition`
* `[ ]`   `proof/factory`

* `[ ]`   `chain/base/settings`
* `[ ]`   `chain/base`
* `[ ]`   `chain/pq/settings`
* `[ ]`   `chain/pq`
* `[ ]`   `chain/lookup_chain_declaration`
* `[ ]`   `chain/admit_chain_selection`
* `[ ]`   `chain/admit_chain_composition`
* `[ ]`   `chain/factory`

* `[ ]`   `harness-crypto/benchmark`
* `[ ]`   `harness-crypto/delivery/mint`
* `[ ]`   `harness-crypto/delivery/transfer`

* `[ ]`   `harness-crypto/generate/solidity/render`
* `[ ]`   `harness-crypto/generate/solidity/constants`
* `[ ]`   `harness-crypto/generate/solidity/group_vectors`
* `[ ]`   `harness-crypto/generate/solidity/rejection_vectors`
* `[ ]`   `harness-crypto/generate/solidity/mapping_vectors`
* `[ ]`   `harness-crypto/generate/solidity/possession_vectors`
* `[ ]`   `harness-crypto/generate/solidity/challenge_vectors`
* `[ ]`   `harness-crypto/generate/solidity/proof_vectors`
* `[ ]`   `harness-crypto/generate/solidity/settings`
* `[ ]`   `harness-crypto/generate/solidity`

* `[ ]`   `harness-crypto/generate/qrvm/settings`
* `[ ]`   `harness-crypto/generate/qrvm`

* `[ ]`   `harness-crypto/generate/lookup_generate_declaration`
* `[ ]`   `harness-crypto/generate/admit_generate_selection`
* `[ ]`   `harness-crypto/generate/admit_generate_composition`
* `[ ]`   `harness-crypto/generate/factory`

* `[ ]`   `harness-crypto/verifier/evm`
* `[ ]`   `harness-crypto/verifier/qrvm`
* `[ ]`   `harness-crypto/verifier/lookup_verifier_declaration`
* `[ ]`   `harness-crypto/verifier/admit_verifier_selection`
* `[ ]`   `harness-crypto/verifier/admit_verifier_composition`
* `[ ]`   `harness-crypto/verifier/factory`

* `[ ]`   `harness-crypto/measure`
* `[ ]`   `harness-crypto/report`

* `[ ]`   `harness-crypto/config/layers`
* `[ ]`   `harness-crypto/config/admit_selections`
* `[ ]`   `harness-crypto/config/admit_statements`
* `[ ]`   `harness-crypto/config/admit_generate`
* `[ ]`   `harness-crypto/config/admit_output`
* `[ ]`   `harness-crypto/config`

* `[ ]`   `harness-crypto/run/admit_contexts`
* `[ ]`   `harness-crypto/run/generate_consumer`
* `[ ]`   `harness-crypto/run/verifier_consumer`
* `[ ]`   `harness-crypto/run/delivery_proof_consumer`
* `[ ]`   `harness-crypto/run/key_agreement_consumer`
* `[ ]`   `harness-crypto/run/kem_consumer`
* `[ ]`   `harness-crypto/run/chain_consumer`
* `[ ]`   `harness-crypto/run/chain_forms_consumer`
* `[ ]`   `harness-crypto/run/encoding_consumer`
* `[ ]`   `harness-crypto/run/pairing_consumer`
* `[ ]`   `harness-crypto/run/collaborator_consumer`
* `[ ]`   `harness-crypto/run`

* `[ ]`   `harness-crypto/output`
* `[ ]`   `harness-crypto/main`

* `[ ]`   `contracts/evm/ParameterSets`
* `[ ]`   `contracts/evm/PairingLib`
* `[ ]`   `contracts/evm/DeliveryVerifier`
* `[ ]`   `contracts/evm/IdentityAccount`
* `[ ]`   `contracts/evm/Binding`
* `[ ]`   `contracts/evm/Registry`
* `[ ]`   `contracts/evm/deploy`

* `[ ]`   `transport/rqbit/settings` — Halt: This node must be authored
* `[ ]`   `transport/rqbit`
* `[ ]`   `transport/lookup_transport_declaration` — Halt: This node must be authored
* `[ ]`   `transport/admit_transport_selection` — Halt: This node must be authored
* `[ ]`   `transport/factory`

* `[ ]`   `discovery/admit_peers`
* `[ ]`   `discovery/local/settings` — Halt: This node must be authored
* `[ ]`   `discovery/local`
* `[ ]`   `discovery/locator_of`
* `[ ]`   `discovery/dht/settings` — Halt: This node must be authored
* `[ ]`   `discovery/dht`
* `[ ]`   `discovery/pex/settings` — Halt: This node must be authored
* `[ ]`   `discovery/pex`
* `[ ]`   `discovery/tracker/settings` — Halt: This node must be authored
* `[ ]`   `discovery/tracker`
* `[ ]`   `discovery/aggregate`
* `[ ]`   `discovery/lookup_discovery_declaration` — Halt: This node must be authored
* `[ ]`   `discovery/admit_discovery_selection` — Halt: This node must be authored
* `[ ]`   `discovery/admit_discovery_composition` — Halt: This node must be authored
* `[ ]`   `discovery/factory`

* `[ ]`   `storage/redb`
* `[ ]`   `storage/lookup_storage_declaration` — Halt: This node must be authored
* `[ ]`   `storage/admit_storage_selection` — Halt: This node must be authored
* `[ ]`   `storage/factory`

* `[ ]`   `seed-host/owned/settings` — Halt: This node must be authored
* `[ ]`   `seed-host/owned`
* `[ ]`   `seed-host/rqbit/settings` — Halt: This node must be authored
* `[ ]`   `seed-host/rqbit`
* `[ ]`   `seed-host/lookup_seed_host_declaration` — Halt: This node must be authored
* `[ ]`   `seed-host/admit_seed_host_selection` — Halt: This node must be authored
* `[ ]`   `seed-host/factory`

## Completion check

Each proof is a search of the specification layer, the planning layer, and the workplans, excluding this document, or a comparison between them. The scope is complete when every proof below passes.

* `[ ]`   **[Some Checkable Proof].** [Is explained how to check it and what to look for].
* `[ ]`   **[Continue Proof Enumeration].** [Describe every means required to prove the problem is solved as an individual line]. 

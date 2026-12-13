//! Immutable compatibility-statement and deployment hash-card boundary product forms over [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`crate::deployment_identity`], [`crate::piece_geometry`], [`crate::merkle_commitment`], [`crate::key_commitment`], [`crate::swarm_locators`], [`crate::credential_forms`], [`crate::envelope_and_pop_forms`], and [`crate::delivery_statements`].
//!
//! This shared-product folder sits in `protocol-products` with zero process-boundary dependencies and zero leaked algebraic, concrete, or vendor types, owning the immutable cryptographic compatibility-statement (`IC-05`), per-release admitted compatibility-statement set (`IC-09`), and authenticated deployment hash-card (`CR-06`, `LI-01`, `XA-01`) boundary types exchanged across cryptographic, ledger, swarm, sidecar-gate, application-stage, settings-catalogue, `plan-orchestrator/fold`, and composition-root packages.
//! Each boundary product pairs a closed bounded form descriptor computable strictly from declarations and plan parameters with a private canonical `32`-byte-word EVM ABI encoding produced via `EvmAbiCodec` from [`canonical_codec::evm_abi`] over `FieldFrameSchema` and `FieldFrame` from [`canonical_codec::field_frame`].
//! Each product binds suite, deployment, parameter-set, principal, settlement-tier, and `LI-01` content-terms products from [`crate::deployment_identity`], cipher counter-layout and piece-group alignment bounds from [`crate::piece_geometry`], Option C1 decoupled Merkle commitments from [`crate::merkle_commitment`], upstream attestation schemes and initial `ML-DSA-87` post-quantum authority commitments from [`crate::key_commitment`], transport-independent ciphertext and sidecar locators from [`crate::swarm_locators`], credential-form and identity-scope declarations from [`crate::credential_forms`], recipient envelope-algebra declarations from [`crate::envelope_and_pop_forms`], and delivery-statement version and verifier-form declarations from [`crate::delivery_statements`].
//! Every wrapper is constructed in production exclusively through its form encoder (`try_new`) and is read exclusively through its receipt-decoder conformance check (`decode_receipt`), failing closed before any credential is exercised or any side effect occurs.
//!
//! Requirements:
//! - `CR-06`
//! - `IC-05`
//! - `IC-09`
//! - `LI-01`
//! - `XA-01`
//!
//! Architectural surface and owned types:
//! - Width, count, freshness-window, attestation, and canonical `EvmAbiCodec` frame-ceiling constants:
//!   - Upstream constants reused: `BYTES64_IDENTIFIER_BYTES`, `EVM_PRINCIPAL_ID_BYTES`, and `MAX_CONTENT_TERMS_ENCODED_BYTES` from [`crate::deployment_identity`]; `PIECE_GEOMETRY_MAX_ENCODED_BYTES` from [`crate::piece_geometry`]; `MERKLE_ROOT_BYTE_LENGTH` from [`crate::merkle_commitment`]; `ML_DSA_87_SIGNATURE_BYTES` from [`crate::key_commitment`]; and `MAX_SWARM_LOCATOR_ENCODED_BYTES` from [`crate::swarm_locators`].
//!   - Cipher IV, target-group, collection-count, freshness, and attestation bounds: `AES_CTR_64_IV_BYTES` (`8`), `AES_CTR_96_IV_BYTES` (`12`), `BLS12_381_FP12_TARGET_GROUP_BYTES` (`576`), `BN254_FP12_TARGET_GROUP_BYTES` (`384`), `MAX_RELEASE_ADMITTED_SUITES` (`64`), `MAX_HASH_CARD_LIVE_PARAMETER_SETS` (`32`), `MAX_LOCATORS_PER_SWARM_OBJECT` (`8`), `MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`86_400_u32`), `MIN_ATTESTED_STATEMENT_BYTES` (`1`), `MAX_ATTESTED_STATEMENT_BYTES` (`4_096`), `MIN_UPSTREAM_SIGNATURE_BYTES` (`64`), `ML_DSA_65_SIGNATURE_BYTES` (`3_309`), and `MAX_UPSTREAM_SIGNATURE_BYTES` (`4_731`).
//!   - Statement and release-set `EvmAbiCodec` frame ceilings: `PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES` (`544`), `PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES` (`608`), `MIN_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES` (`640`), `MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES` (`704`), `MIN_RELEASE_STATEMENTS_BUNDLE_BYTES` (`704`), `MAX_RELEASE_STATEMENTS_BUNDLE_BYTES` (`49_152`), and `MAX_RELEASE_COMPATIBILITY_SET_ENCODED_BYTES` (`49_344`).
//!   - Hash-card sub-frame and outer `EvmAbiCodec` frame ceilings: `MIN_LOCATOR_SUBFRAME_ENCODED_BYTES` (`192`), `MAX_LOCATOR_SUBFRAME_ENCODED_BYTES` (`4_480`), `MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES` (`256`), `MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES` (`36_352`), `MIN_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES` (`384`), `MAX_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES` (`36_608`), `MIN_SIDECAR_SET_BUNDLE_ENCODED_BYTES` (`448`), `MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES` (`1_173_504`), `MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES` (`32`), `MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES` (`9_120`), and `MAX_DEPLOYMENT_HASH_CARD_ENCODED_BYTES` (`1_245_184`).
//! - Closed domain, suite-construction, collaborator, posture, attestation, and advisory identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm `Result<Self, CompatibilitySuiteError>` boundary-admission return alias:
//!   - `CompatibilitySuiteDomain` (`CompatibilitySuiteDomainAdmissionReturn`; `Domain`, `KemConstruction`, `EnvelopeConstruction`, `ProofConstruction`, `PayloadCipher`, `SuiteKdf`, `CanonicalCodec`, `ChainForms`, `HashToScalar`, `TargetGroupEncoding`, `AuthorityPosture`, `UpstreamAttestationPresence`, `AdvisoryBacklinkPresence`, `CompatibilityStatementForm`, `ReleaseCompatibilitySetForm`, `DeploymentHashCardForm`, `ExtentWireWidth`, wire codes `1_u8..=17_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set names as text.
//!   - `SuiteKemConstructionIdentifier` (`SuiteKemConstructionIdentifierAdmissionReturn`; `C12Mp`, `Bb1DepthOne`, `AlternativeDDualC12MpBb1`, spellings `"c12_mp"`, `"bb1_depth_one"`, `"dual_c12_bls12_381"`, wire codes `1_u8..=3_u8`) with `const fn admits_credential_form(self, credential_form: CredentialForm) -> bool`.
//!   - `SuiteEnvelopeConstructionIdentifier` (`SuiteEnvelopeConstructionIdentifierAdmissionReturn`; `MlweEnvelope`, `PairingElGamal`, `AlternativeDDualMlweElGamal`, spellings `"mlwe_envelope"`, `"pairing_elgamal"`, `"dual_mlwe_elgamal_bls12_381"`, wire codes `1_u8..=3_u8`) with `const fn admits_envelope_algebra(self, envelope_algebra: EnvelopeAlgebraIdentifier) -> bool` (refusing `Q17g` pairwise device-pairing algebras in deployment suites).
//!   - `SuiteProofConstructionIdentifier` (`SuiteProofConstructionIdentifierAdmissionReturn`; `Lnp22Ve`, `SchnorrFs`, `AlternativeDDualLnp22Schnorr`, spellings `"lnp22_ve"`, `"schnorr_fs"`, `"dual_lnp22_schnorr_bls12_381"`, wire codes `1_u8..=3_u8`) with `const fn admits_verifier_form(self, verifier_form: VerifierForm) -> bool`.
//!   - `SuitePayloadCipherIdentifier` (`SuitePayloadCipherIdentifierAdmissionReturn`; `Aes256Ctr`, spelling `"aes_256_ctr"`, wire code `1_u8`) and `SuiteKdfIdentifier` (`SuiteKdfIdentifierAdmissionReturn`; `Kmac256`, `Blake3Keyed`, spellings `"kmac256"`, `"blake3_keyed"`, wire codes `1_u8`, `2_u8`, exposing `const fn is_option_h1_post_quantum_capable(self) -> bool` and `const fn admits_capability_choice(self, capability_choice: AlgebraicCapabilityChoice) -> bool` confining `Blake3Keyed` strictly to classical pairing suites).
//!   - `SuiteCanonicalCodecIdentifier` (`SuiteCanonicalCodecIdentifierAdmissionReturn`; `FieldFrame`, `EvmAbi`, spellings `"field_frame"`, `"evm_abi"`, wire codes `1_u8`, `2_u8`, exposing `const fn to_piece_geometry_wire_encoding(self) -> PieceGeometryWireEncoding`, `const fn from_piece_geometry_wire_encoding(encoding: PieceGeometryWireEncoding) -> Self`, and `const fn to_swarm_codec_kind(self) -> SwarmCodecKind`) and `SuiteExtentWireWidthIdentifier` (`SuiteExtentWireWidthIdentifierAdmissionReturn`; `Uint64`, `Uint256`, spellings `"uint64"`, `"uint256"`, wire codes `1_u8`, `2_u8`, exposing `const fn to_extent_wire_width(self) -> ExtentWireWidth` and `const fn from_extent_wire_width(width: ExtentWireWidth) -> Self`).
//!   - `SuiteChainFormsIdentifier` (`SuiteChainFormsIdentifierAdmissionReturn`; `Evm`, `ChainPq`, spellings `"evm"`, `"pq"`, wire codes `1_u8`, `2_u8`) exposing `const fn principal_form(self) -> PrincipalIdFormDescriptor` (`EvmBytes20` vs `ProtocolBytes64`), `const fn entitlement_form(self) -> EntitlementIdFormDescriptor` (`EvmUint256` vs `ProtocolBytes64`), and `const fn admits_capability_choice(self, capability_choice: AlgebraicCapabilityChoice) -> bool` (refusing purely classical `Bls12_381`/`Bn254` suites on `ChainPq`).
//!   - Subset-only pairing collaborator value identifiers (present solely on pairing-collaborator statement forms, with zero `Option` fields or placeholder sentinels on pure-lattice statements): `SuiteHashToScalarIdentifier` (`SuiteHashToScalarIdentifierAdmissionReturn`; `Keccak256`, spelling `"keccak256"`, wire code `1_u8`) and `SuiteTargetGroupEncodingIdentifier` (`SuiteTargetGroupEncodingIdentifierAdmissionReturn`; `Bls12_381CfrgEip2537Fp12Be`, `Bn254Eip197Fp12Be`, spellings `"bls12_381_cfrg_eip2537_fp12_be"`, `"bn254_eip197_fp12_be"`, wire codes `1_u8`, `2_u8`, exposing `const fn capability_choice(self) -> AlgebraicCapabilityChoice` and `const fn encoded_element_bytes(self) -> usize`).
//!   - Hash-card posture and explicit-presence identifiers: `DeploymentAuthorityPosture` (`DeploymentAuthorityPostureAdmissionReturn`; `FirstFinderEscrow`, `ExplicitPublisher`, spellings `"first_finder_escrow"`, `"explicit_publisher"`, wire codes `1_u8`, `2_u8`), `UpstreamAttestationPresence` (`UpstreamAttestationPresenceAdmissionReturn`; `RecordedAbsence`, `SignedSourceStatement`, spellings `"recorded_absence"`, `"signed_source_statement"`, wire codes `1_u8`, `2_u8`), and `AdvisoryBacklinkPresence` (`AdvisoryBacklinkPresenceAdmissionReturn`; `Unanchored`, `Anchored`, spellings `"unanchored"`, `"anchored"`, wire codes `1_u8`, `2_u8`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), each computable strictly from declarations and plan parameters with zero runtime payload values and exposing `ALL`, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), `const fn wire_code(self) -> u8`, `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `Result<Self, CompatibilitySuiteError>` boundary-admission return alias, and `schema(self) -> CompatibilitySuiteSchemaReturn` (`Result<FieldFrameSchema, CompatibilitySuiteError>`) over [`canonical_codec::field_frame`]:
//!   - `CompatibilityStatementFormDescriptor` (`CompatibilityStatementFormDescriptorAdmissionReturn`; `PurePostQuantumLattice`, `HybridDualCombiner`, `ClassicalPairingLaunch`, spellings `"compatibility_statement_pure_pq_lattice"`, `"compatibility_statement_hybrid_dual_combiner"`, `"compatibility_statement_classical_pairing_launch"`, wire codes `1_u8..=3_u8`, exposing `const fn uses_lattice_algebra(self) -> bool`, `const fn uses_pairing_collaborators(self) -> bool`, and `const fn from_capability_choice(capability_choice: AlgebraicCapabilityChoice) -> Self`):
//!     - `PurePostQuantumLattice` `16`-field static `EvmAbiCodec` schema (`544` B): `[Uint8(statement_form), Bytes64(suite_id), Uint8(kem), Uint8(credential_form), Uint8(identity_scope), Uint8(capability_choice), Uint8(envelope), Uint8(envelope_algebra), Uint8(proof), Uint16(statement_version), Uint8(verifier_form), Uint8(payload_cipher), Uint8(kdf), Uint8(commitment_scheme), Uint8(canonical_codec), Uint8(chain_forms)]` with zero pairing or hash-to-scalar slots.
//!     - `HybridDualCombiner` and `ClassicalPairingLaunch` `18`-field static `EvmAbiCodec` schema (`608` B): the `16` fields above followed by `[Uint8(hash_to_scalar), Uint8(target_group_encoding)]`.
//!   - `ReleaseCompatibilitySetFormDescriptor` (`ReleaseCompatibilitySetFormDescriptorAdmissionReturn`; `DualStageRelease`, `PostQuantumOnlyRelease`, spellings `"release_compatibility_set_dual_stage"`, `"release_compatibility_set_pq_only"`, wire codes `1_u8`, `2_u8`, exposing `const fn requires_classical_and_pq_stage_coverage(self) -> bool` and `const fn admits_statement_form(self, statement_form: CompatibilityStatementFormDescriptor) -> bool`): `4`-field `EvmAbiCodec` schema `[Uint8(release_form), Bytes64(release_set_digest), Uint16(statement_count), Bytes(704..=49_152)(statements_bundle)]` (`49_344` B ceiling).
//!   - `DeploymentHashCardFormDescriptor` (`DeploymentHashCardFormDescriptorAdmissionReturn`; `FirstFinderEscrowPublic`, `ExplicitPublisherPublicRightsHolder`, `ExplicitPublisherPublicProjectPackage`, `ExplicitPublisherConfidential`, spellings `"deployment_hash_card_first_finder_escrow_public"`, `"deployment_hash_card_explicit_publisher_public_rights_holder"`, `"deployment_hash_card_explicit_publisher_public_project_package"`, `"deployment_hash_card_explicit_publisher_confidential"`, wire codes `1_u8..=4_u8`):
//!     - Posture, disclosure, and terms projections/resolution: `const fn authority_posture(self) -> DeploymentAuthorityPosture`, `const fn admits_disclosure_mode(self, mode: PlaintextRootDisclosureMode) -> bool`, `const fn admits_content_terms_form(self, terms_form: ContentTermsFormDescriptor) -> bool`, and `resolve(authority_posture: DeploymentAuthorityPosture, disclosure_mode: PlaintextRootDisclosureMode, content_terms_form: ContentTermsFormDescriptor) -> DeploymentHashCardFormResolveReturn`.
//!     - Outer `24`-field `EvmAbiCodec` schema (`1_245_184` B ceiling): `[Uint8(hash_card_form), Uint8(authority_posture), Bytes64(deployment_id), Uint8(statement_form), Bytes(544..=608)(statement_subframe), Uint8(counter_layout), Bytes(8..=12)(iv), Uint8(geometry_wire_encoding), Uint8(geometry_extent_width), Bytes(192..=192)(geometry_evm_subframe), Uint8(commitment_scheme), Bytes64(ciphertext_root), Uint8(plaintext_disclosure_mode), Bytes64(plaintext_root_or_zero), Uint32(tau_soft_seconds), Uint32(tau_wallet_seconds), Bool(is_priced), Uint8(min_settlement_tier), Uint8(principal_form), Bytes(20..=64)(registry_contract), Bytes(20..=64)(entitlement_contract), Bytes(20..=64)(authority_principal), Bytes64(authority_pq_anchor_commitment), Bytes(32..=1_236_992)(extensions_and_bindings_bundle)]`.
//!     - Trailing `6`-field `extensions_and_bindings_bundle` `EvmAbiCodec` schema: `[Uint8(content_terms_form), Bytes(content_terms_subframe), Bytes(32..=9_120)(upstream_attestation_subframe), Uint8(advisory_presence), Bytes64(advisory_root_or_zero), Bytes(512..=1_210_048)(locators_and_sidecars_bundle)]`, where `locators_and_sidecars_bundle` frames `[Uint16(ciphertext_locator_count), Bytes(256..=36_352)(ciphertext_locators_bundle), Uint16(live_sidecar_count), Bytes(448..=1_173_504)(live_sidecars_bundle)]`.
//! - Auxiliary value objects and hash-card sub-views (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`):
//!   - `PayloadCipherIv` (`Copy`, private inner layout and byte array, constructed exclusively via `PayloadCipherIv::try_new(params: PayloadCipherIvConstructorParams<'_>) -> PayloadCipherIvTryNewReturn` over `PayloadCipherIvConstructorParams<'a> { pub counter_layout: CounterLayout, pub bytes: &'a [u8] }` refusing wrong byte widths and all-zero IVs, exposing `const fn counter_layout(&self) -> CounterLayout` and `const fn as_bytes(&self) -> &[u8]`).
//!   - `SignedUpstreamAttestationView { pub source_key_id: [u8; BYTES64_IDENTIFIER_BYTES], pub attestation_scheme: SignatureSchemeId, pub attested_statement_bytes: Vec<u8>, pub signature_bytes: Vec<u8> }` and closed `HashCardUpstreamAttestationView` (`RecordedAbsence`, `SignedSourceStatement(SignedUpstreamAttestationView)`) with `const fn presence(&self) -> UpstreamAttestationPresence` (enforcing per-scheme `signature_bytes` widths: `64` on `Ed25519`, `64..=65` on `Secp256k1`, `64..=72` on `EcdsaP256`, `96..=104` on `EcdsaP384`, `3_309` on `MlDsa65`, `4_627` on `MlDsa87`, `3_405..=3_413` on `CompositeMlDsa65EcdsaP384Sha512`, and `4_723..=4_731` on `CompositeMlDsa87EcdsaP384Sha512`).
//!   - Closed `HashCardAdvisoryBacklinkView` (`Unanchored`, `Anchored { advisory_root: [u8; BYTES64_IDENTIFIER_BYTES] }`) with `const fn presence(&self) -> AdvisoryBacklinkPresence` and `const fn wire_root_bytes(&self) -> [u8; BYTES64_IDENTIFIER_BYTES]`, plus `HashCardSidecarBindingView { pub parameter_set_digest: ParameterSetDigest, pub sidecar_root: MerkleRoot, pub sidecar_locators: Vec<SwarmLocatorProduct> }`.
//! - Typed views and owned boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each wrapper keeping `form_descriptor` and canonical `EvmAbiCodec` `encoding: Vec<u8>` in private fields, exposing form encoder `try_new`, pre-decode descriptor reader `form_descriptor`, and receipt-decoder conformance check `decode_receipt`:
//!   - `CompatibilityStatementProduct`:
//!     - Context and per-form views: `CompatibilityStatementCommonContext` (binding `suite_id`, `kem_construction`, `credential_form`, `identity_scope`, `capability_choice`, `envelope_construction`, `envelope_algebra`, `proof_construction`, `statement_version`, `verifier_form`, `payload_cipher`, `kdf`, `commitment_scheme`, `canonical_codec`, and `chain_forms`), `PairingCollaboratorBindingView { pub hash_to_scalar: SuiteHashToScalarIdentifier, pub target_group_encoding: SuiteTargetGroupEncodingIdentifier }`, `PurePostQuantumCompatibilityStatementView`, and `PairingCompatibilityStatementView`.
//!     - Sum view and boundary params/returns: `CompatibilityStatementView` (`PurePostQuantumLattice`, `HybridDualCombiner`, `ClassicalPairingLaunch`, exposing `form_descriptor`, `common`, `suite_id`, `credential_form`, `identity_scope`, `capability_choice`, `envelope_algebra`, `statement_version`, `verifier_form`, `kdf`, `commitment_scheme`, `canonical_codec`, `chain_forms`, and `pairing_collaborators`), `CompatibilityStatementConstructorParams`, `CompatibilityStatementReceiptParams`, `CompatibilityStatementTryNewReturn`, and `CompatibilityStatementDecodeReceiptReturn`.
//!   - `ReleaseCompatibilitySetProduct`:
//!     - View: `ReleaseCompatibilitySetView { pub release_form: ReleaseCompatibilitySetFormDescriptor, pub release_set_digest: [u8; BYTES64_IDENTIFIER_BYTES], pub admitted_statements: Vec<CompatibilityStatementProduct> }` (with `admitted_statements` non-empty, duplicate-free, and strictly ascending by `suite_id` bytes).
//!     - Boundary and `IC-09` admission params/returns: `ReleaseCompatibilitySetConstructorParams`, `ReleaseCompatibilitySetReceiptParams`, `AdmitCompatibilityStatementParams<'a> { pub statement: &'a CompatibilityStatementProduct }`, `AdmitDeploymentHashCardParams<'a> { pub accepted_hash_card_form: DeploymentHashCardFormDescriptor, pub hash_card: &'a DeploymentHashCardProduct }`, `ReleaseCompatibilitySetTryNewReturn`, `ReleaseCompatibilitySetDecodeReceiptReturn`, `AdmitCompatibilityStatementReturn`, and `AdmitDeploymentHashCardReturn`.
//!   - `DeploymentHashCardProduct`:
//!     - View: `DeploymentHashCardView` (binding `hash_card_form`, `authority_posture`, `deployment_id`, `compatibility_statement`, `counter_layout`, `initialization_vector`, `piece_geometry`, `deployment_commitment_scheme`, `ciphertext_root`, `plaintext_commitment`, `tau_soft_seconds`, `tau_wallet_seconds`, `is_priced`, `min_settlement_tier`, `registry_contract`, `entitlement_contract`, `authority_principal`, `authority_pq_key_commitment`, `content_terms`, `upstream_attestation`, `advisory_backlink`, `ciphertext_locators`, and `live_sidecars`).
//!     - Boundary params/returns: `DeploymentHashCardConstructorParams`, `DeploymentHashCardReceiptParams<'a> { pub accepted_form: DeploymentHashCardFormDescriptor, pub admitted_release_set: Option<&'a ReleaseCompatibilitySetProduct> }`, `DeploymentHashCardTryNewReturn`, and `DeploymentHashCardDecodeReceiptReturn`.
//! - Uniquely owned thread-safe error `CompatibilitySuiteError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw untrusted payload bytes):
//!   - Callee-error and boundary-identifier variants: `CanonicalCodec(CanonicalCodecError)`, `DeploymentIdentity(DeploymentIdentityError)`, `PieceGeometry(PieceGeometryError)`, `MerkleCommitment(MerkleCommitmentError)`, `KeyCommitment(KeyCommitmentError)`, `SwarmLocators(SwarmLocatorsError)`, `CredentialForms(CredentialFormsError)`, `EnvelopeForms(EnvelopeFormsError)`, `DeliveryStatements(DeliveryStatementsError)`, `UnknownIdentifierName { domain: CompatibilitySuiteDomain, unrecognized_name: String }`, and `UnknownU8WireCode { domain: CompatibilitySuiteDomain, wire_code: u8 }`.
//!   - Compatibility-statement KEM and scope variants: `CompatibilityStatementFormMismatch { expected_form: CompatibilityStatementFormDescriptor, actual_form: CompatibilityStatementFormDescriptor }`, `IncompatibleKemForStatementForm { statement_form: CompatibilityStatementFormDescriptor, kem_construction: SuiteKemConstructionIdentifier, credential_form: CredentialForm }`, `IdentityScopeMismatch { expected_scope: IdentityScope, actual_scope: IdentityScope }`, and `CapabilityChoiceMismatch { expected_choice: AlgebraicCapabilityChoice, actual_choice: AlgebraicCapabilityChoice }`.
//!   - Compatibility-statement envelope and proof variants: `IncompatibleEnvelopeForCredentialForm { envelope_construction: SuiteEnvelopeConstructionIdentifier, envelope_algebra: EnvelopeAlgebraIdentifier, credential_form: CredentialForm }` and `IncompatibleProofForCredentialForm { proof_construction: SuiteProofConstructionIdentifier, verifier_form: VerifierForm, statement_version: DeliveryStatementVersion, credential_form: CredentialForm }`.
//!   - Compatibility-statement symmetric, chain-forms, and collaborator variants: `DisallowedKdfForCapabilityChoice { kdf: SuiteKdfIdentifier, capability_choice: AlgebraicCapabilityChoice }`, `DisallowedCommitmentSchemeForCapabilityChoice { commitment_scheme: CommitmentSchemeId, capability_choice: AlgebraicCapabilityChoice }`, `DisallowedChainFormsForCapabilityChoice { chain_forms: SuiteChainFormsIdentifier, capability_choice: AlgebraicCapabilityChoice }`, and `IncompatibleTargetGroupEncoding { target_group_encoding: SuiteTargetGroupEncodingIdentifier, capability_choice: AlgebraicCapabilityChoice }`.
//!   - Release compatibility-set (`IC-09`) framing and stage-coverage variants: `ReleaseCompatibilitySetFormMismatch { expected_form: ReleaseCompatibilitySetFormDescriptor, actual_form: ReleaseCompatibilitySetFormDescriptor }`, `ZeroReleaseSetDigest`, `ReleaseSuiteCountOutOfBounds { min_suites: usize, max_suites: usize, actual_suites: usize }`, `DuplicateSuiteIdInReleaseSet { suite_id: CompatibilitySuiteId }`, `UnsortedReleaseCompatibilitySet`, `ReleaseSetMissingRequiredStageCoverage { release_form: ReleaseCompatibilitySetFormDescriptor }`, and `ClassicalSuiteDisallowedInPostQuantumRelease { suite_id: CompatibilitySuiteId }`.
//!   - Release compatibility-set (`IC-09`) admission refusal variants: `StatementNotAdmittedByRelease { rejected_suite_id: CompatibilitySuiteId, statement_form: CompatibilityStatementFormDescriptor }` and `ReleaseSetSuiteIdCollision { rejected_suite_id: CompatibilitySuiteId, statement_form: CompatibilityStatementFormDescriptor }`.
//!   - Hash-card posture and escrow variants: `DeploymentHashCardFormMismatch { expected_form: DeploymentHashCardFormDescriptor, actual_form: DeploymentHashCardFormDescriptor }`, `AuthorityPostureMismatch { expected_posture: DeploymentAuthorityPosture, actual_posture: DeploymentAuthorityPosture }`, `FirstFinderEscrowRequiresAssetScope { actual_scope: IdentityScope }`, and `FirstFinderEscrowMustBeZeroPrice`.
//!   - Hash-card confidentiality, pricing, and `LI-01` variants: `DisclosureModeDisallowedForHashCardForm { form_descriptor: DeploymentHashCardFormDescriptor, actual_mode: PlaintextRootDisclosureMode }`, `ConfidentialDisclosureRequiresPostQuantumChainAndLattice { actual_mode: PlaintextRootDisclosureMode, chain_forms: SuiteChainFormsIdentifier, capability_choice: AlgebraicCapabilityChoice }`, `ClassicalBasePricedDeploymentRequiresProjectTerms { content_terms_form: ContentTermsFormDescriptor }`, and `ContentTermsFormDisallowedForHashCardForm { hash_card_form: DeploymentHashCardFormDescriptor, content_terms_form: ContentTermsFormDescriptor }`.
//!   - Hash-card geometry, Option C1, freshness, chain-width, and anchor variants: `CounterLayoutMismatch { expected_layout: CounterLayout, actual_layout: CounterLayout }`, `InvalidInitializationVectorLength { counter_layout: CounterLayout, expected_bytes: usize, actual_bytes: usize }`, `ZeroInitializationVector`, `CommitmentSchemeMismatch { statement_scheme: CommitmentSchemeId, actual_scheme: CommitmentSchemeId }`, `AttemptFreshnessWindowOutOfBounds { window_seconds: u32, max_seconds: u32 }`, `PrincipalFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `InvalidPrincipalByteWidth { form_descriptor: PrincipalIdFormDescriptor, actual_bytes: usize }`, and `NonInitialPqAnchorForm { actual_form: PqKeyCommitmentFormDescriptor }`.
//!   - Hash-card locator, sidecar, attestation, advisory, and sub-frame variants: `SwarmLocatorCountOutOfBounds { min_locators: usize, max_locators: usize, actual_locators: usize }`, `DuplicateSwarmLocator`, `CiphertextLocatorTargetMismatch`, `LiveSidecarCountOutOfBounds { min_sidecars: usize, max_sidecars: usize, actual_sidecars: usize }`, `DuplicateLiveParameterSetSidecar { parameter_set_digest: ParameterSetDigest }`, `SidecarLocatorTargetMismatch { parameter_set_digest: ParameterSetDigest }`, `ZeroUpstreamSourceKeyId`, `InvalidUpstreamAttestationPayload { byte_length: usize }`, `InvalidUpstreamSignatureLength { scheme_id: SignatureSchemeId, actual_bytes: usize }`, `ZeroUpstreamAttestationSignature`, `ZeroAnchoredAdvisoryRoot`, `NonZeroUnanchoredAdvisoryRoot`, and `NonCanonicalEmbeddedSubframe`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for every context/binding/view struct, `*ConstructorParams`, `*ReceiptParams` (`build_payload_cipher_iv_constructor_params`, `build_admit_compatibility_statement_params`, `build_admit_deployment_hash_card_params`, and `build_deployment_hash_card_receipt_params` taking handed borrows ahead of `overrides`), `RelatedReleaseAndHashCardPair`, and real value/product instances (`PayloadCipherIvOverrides` with `build_payload_cipher_iv`, `build_compatibility_statement_product`, `build_release_compatibility_set_product`, `build_deployment_hash_card_product`).
//!   - Multi-sample seeded `proptest` form builders covering every closed `*FormDescriptor` variant, exact parameter/payload boundary extreme (`PurePostQuantumLattice`, `HybridDualCombiner`, and `ClassicalPairingLaunch` across `Evm` and `ChainPq`; `16 KiB` classical and `4 MiB` post-quantum piece groups; `0`-byte and non-empty Option C1 `Public`/`Keyed`/`Absent` commitments; single-transport and multi-homed locators; `1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS` sidecars; `RightsHolderTerms` and `ProjectPackageTerms`; `RecordedAbsence` and `SignedSourceStatement`; `Unanchored` and `Anchored` advisory roots), and seeded interior ranges:
//!     - Statement, release-set, hash-card, and admitted-pair generators returning named `BoxedStrategy` aliases (`CompatibilityStatementProductStrategy`, `ReleaseCompatibilitySetProductStrategy`, `DeploymentHashCardProductStrategy`, `RelatedReleaseAndHashCardPairStrategy`): `arb_compatibility_statement_product_for_form`, `arb_compatibility_statement_product`, `arb_release_compatibility_set_product_for_form`, `arb_release_compatibility_set_product`, `arb_deployment_hash_card_product_for_form`, `arb_deployment_hash_card_product`, `arb_admitted_release_and_hash_card_pair_for_form`, and `arb_admitted_release_and_hash_card_pair`.
//!   - Shrinking malformed-encoding and unadmitted-suite `proptest` generators (`arb_malformed_compatibility_statement_product`, `arb_malformed_release_compatibility_set_product`, `arb_malformed_deployment_hash_card_product`, `arb_unadmitted_release_and_hash_card_pair`, returning those named `*Strategy` aliases) composing `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`] with cross-family composition, Option C1, geometry, locator/sidecar target, pricing/tier, `LI-01`, and `IC-09` release-admission corruptions wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_compatibility_suite_conformance(deps: &CompatibilitySuiteConformanceDeps, params: CompatibilitySuiteConformanceParams, payload: CompatibilitySuiteConformancePayload) -> CompatibilitySuiteConformanceReturn` (`CompatibilitySuiteConformanceFn`, `mock_run_compatibility_suite_conformance`) with persisted regression replay (`CompatibilitySuiteProductSample`, `CompatibilitySuiteRegressionCase`, closed `CompatibilitySuiteConformanceCheck` with `ALL` and `name`, `CompatibilitySuiteConformanceError` with variants `ValidSampleDecodeFailed`, `NonDeterministicReencode`, and `MalformedOrUnadmittedSampleAccepted`, and `Overrides` plus `build_*` builders for all conformance structs).
//!
//! Branches (`name` across `CompatibilitySuiteDomain`, `SuiteKemConstructionIdentifier`, `SuiteEnvelopeConstructionIdentifier`, `SuiteProofConstructionIdentifier`, `SuitePayloadCipherIdentifier`, `SuiteKdfIdentifier`, `SuiteCanonicalCodecIdentifier`, `SuiteExtentWireWidthIdentifier`, `SuiteChainFormsIdentifier`, `SuiteHashToScalarIdentifier`, `SuiteTargetGroupEncodingIdentifier`, `DeploymentAuthorityPosture`, `UpstreamAttestationPresence`, `AdvisoryBacklinkPresence`):
//! - `BRANCH-DOMAIN-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct static spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across owned closed identifiers):
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice. Decision: total spelling comparison locates the unique identifier variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice. Decision: spelling scan exhausts `ALL` without a match. Dependency: `<Identifier>::name`. Outcome: returns `Err(CompatibilitySuiteError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across owned closed identifiers):
//! - `BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code. Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: boundary wire-code check fails closed on unrecognized `u8` code. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(CompatibilitySuiteError::UnknownU8WireCode { domain, wire_code })`.
//!
//! Branches (`SuiteKemConstructionIdentifier::admits_credential_form`, `SuiteEnvelopeConstructionIdentifier::admits_envelope_algebra`, `SuiteProofConstructionIdentifier::admits_verifier_form`, `SuiteKdfIdentifier::*`, `SuiteCanonicalCodecIdentifier::*`, `SuiteExtentWireWidthIdentifier::*`, `SuiteChainFormsIdentifier::*`, `SuiteTargetGroupEncodingIdentifier::*`):
//! - `BRANCH-SUITE-CONSTRUCTION-COMPATIBILITY-ADMITTED`:
//!   Condition: `admits_credential_form`, `admits_envelope_algebra`, `admits_verifier_form`, or `admits_capability_choice` is evaluated on an aligned construction/capability pair (`(C12Mp, C12MpAsset)`, `(Bb1DepthOne, BonehBoyen*)`, `(AlternativeDDualC12MpBb1, AlternativeDDualEntitlement)`, `(MlweEnvelope, ModuleLwe)`, `(PairingElGamal, ElGamalBls12_381 | ElGamalBn254)`, `(AlternativeDDualMlweElGamal, DualModuleLweBls12_381)`, `(Lnp22Ve, Lnp22VeRegimeB | Lnp22VeRegimeA)`, `(SchnorrFs, SchnorrG2Direct | SchnorrBn254G2FirstMessage)`, `(AlternativeDDualLnp22Schnorr, AlternativeDConjunctiveRegimeB | AlternativeDConjunctiveRegimeA)`, `Kmac256` with any choice, `Blake3Keyed` with `Bls12_381 | Bn254`, `Evm` with any choice, or `ChainPq` with `ModuleLweCat5 | DualModuleLweBls12_381`).
//!   Decision: exhaustive `match` confirms construction, recipient-delivery algebra, Option H1 KDF, and post-quantum chain-forms compatibility (`IC-05`, `IC-09`, `CR-06`).
//!   Dependency: `AlgebraicCapabilityChoice::uses_lattice_algebra` from [`crate::credential_forms`] and `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra` from [`crate::envelope_and_pop_forms`].
//!   Outcome: returns `true`.
//! - `BRANCH-SUITE-CONSTRUCTION-COMPATIBILITY-REFUSED`:
//!   Condition: `admits_credential_form`, `admits_envelope_algebra`, `admits_verifier_form`, or `admits_capability_choice` is evaluated on a cross-algebra mismatch, a `Q17g` pairwise device-pairing `EnvelopeAlgebraIdentifier` (`MlKem1024Pairwise` or `MlKem1024P384Pairwise`), `Blake3Keyed` with a lattice-backed `AlgebraicCapabilityChoice`, or `ChainPq` with purely classical `Bls12_381` or `Bn254`.
//!   Decision: exhaustive `match` refuses cross-algebra mixing, pairwise-channel misuse in deployment suites, non-Option-H1 KDFs on post-quantum/hybrid suites, and classical-only suites on `Chain_PQ` (`IC-05`, `IC-09`, `CR-06`).
//!   Dependency: `AlgebraicCapabilityChoice::uses_lattice_algebra` and `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra`.
//!   Outcome: returns `false`.
//! - `BRANCH-SUITE-CODEC-CHAIN-AND-TARGET-GROUP-PROJECTIONS`:
//!   Condition: `is_option_h1_post_quantum_capable`, `to_piece_geometry_wire_encoding`, `from_piece_geometry_wire_encoding`, `to_extent_wire_width`, `from_extent_wire_width`, `to_swarm_codec_kind`, `principal_form`, `entitlement_form`, `capability_choice`, or `encoded_element_bytes` is queried on its owning identifier.
//!   Decision: exhaustive `match` projects Option H1 eligibility (`true` solely on `Kmac256`), wire-codec and extent-width equivalents (`PieceGeometryWireEncoding` and `ExtentWireWidth` from [`crate::piece_geometry`] and `SwarmCodecKind` from [`crate::swarm_locators`]), chain identity/entitlement form descriptors (`(EvmBytes20, EvmUint256)` on `Evm`; `(ProtocolBytes64, ProtocolBytes64)` on `ChainPq` from [`crate::deployment_identity`]), or `Fp12` target-group curve choice and exact byte width (`576` on `BLS12-381`; `384` on `BN254`).
//!   Dependency: none.
//!   Outcome: returns the exact projected closed identifier, form descriptor, `bool`, or `usize`.
//!
//! Branches (`PayloadCipherIv::try_new`, `PayloadCipherIv::counter_layout`, `PayloadCipherIv::as_bytes`, `HashCardUpstreamAttestationView::presence`, `HashCardAdvisoryBacklinkView::presence`, `HashCardAdvisoryBacklinkView::wire_root_bytes`):
//! - `BRANCH-CIPHER-IV-LENGTH-MISMATCH`: Condition: `PayloadCipherIv::try_new(params)` receives `params.bytes.len() != expected_bytes` (`AES_CTR_64_IV_BYTES` `8` for `CounterLayout::AesCtr64Iv64Block`; `AES_CTR_96_IV_BYTES` `12` for `CounterLayout::AesCtr96Iv32Block`). Decision: refuses wrong IV byte width for `counter_layout` ahead of zero-check or copy (`CR-06`, `XA-01`). Dependency: `CounterLayout::iv_bits` from [`crate::piece_geometry`]. Outcome: returns `Err(CompatibilitySuiteError::InvalidInitializationVectorLength { counter_layout, expected_bytes, actual_bytes: params.bytes.len() })`.
//! - `BRANCH-CIPHER-IV-ALL-ZERO-REFUSED`: Condition: `params.bytes.len()` matches `params.counter_layout` (`8` or `12`) and every byte in `params.bytes` is `0_u8`. Decision: rejects uninitialized all-zero deployment cipher IV (`CR-06`, `XA-01`). Dependency: none. Outcome: returns `Err(CompatibilitySuiteError::ZeroInitializationVector)`.
//! - `BRANCH-CIPHER-IV-AND-AUXILIARY-VIEW-PROJECTIONS`: Condition: `PayloadCipherIv::try_new` receives a non-zero `8`-byte or `12`-byte `params.bytes` slice matching `params.counter_layout`, or `PayloadCipherIv`, `HashCardUpstreamAttestationView`, or `HashCardAdvisoryBacklinkView` is queried for its layout, slice, presence tag, or `64`-byte wire root (`[0_u8; 64]` when `Unanchored`). Decision: constructs validated private-field `PayloadCipherIv` and projects closed tags or byte views without allocation. Dependency: none. Outcome: returns `Ok(PayloadCipherIv)` or the projected `CounterLayout`, `&[u8]`, `UpstreamAttestationPresence`, `AdvisoryBacklinkPresence`, or `[u8; BYTES64_IDENTIFIER_BYTES]`.
//!
//! Branches (`CompatibilityStatementFormDescriptor::*`, `ReleaseCompatibilitySetFormDescriptor::*`, `DeploymentHashCardFormDescriptor::*`, `CompatibilityStatementView::*`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS`:
//!   Condition: any closed variant of `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, `DeploymentHashCardFormDescriptor`, or `CompatibilityStatementView` is queried for `name`, `wire_code`, `uses_lattice_algebra`, `uses_pairing_collaborators`, `from_capability_choice`, `requires_classical_and_pq_stage_coverage`, `admits_statement_form`, `authority_posture`, `admits_disclosure_mode`, `admits_content_terms_form`, `form_descriptor`, `common`, `suite_id`, `credential_form`, `identity_scope`, `capability_choice`, `envelope_algebra`, `statement_version`, `verifier_form`, `kdf`, `commitment_scheme`, `canonical_codec`, `chain_forms`, or `pairing_collaborators`.
//!   Decision: exhaustive `match` returns the exact static spelling, nonzero `u8` wire code, projected closed identifier, borrowed context, or `Option<PairingCollaboratorBindingView>` (`None` on `PurePostQuantumLattice`; `Some(...)` on `HybridDualCombiner` and `ClassicalPairingLaunch`).
//!   Dependency: none.
//!   Outcome: returns the exact projected identifier, `bool`, `&CompatibilityStatementCommonContext`, `&CompatibilitySuiteId`, or `Option<PairingCollaboratorBindingView>`.
//! - `BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches a declared variant of `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, or `DeploymentHashCardFormDescriptor`. Decision: total spelling or wire-code match selects the owning descriptor variant. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Ok(descriptor)`.
//! - `BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN`: Condition: boundary `name` or `wire_code` matches no variant of the target `*FormDescriptor`. Decision: boundary admission fails closed on unrecognized descriptor text or `u8` wire code. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Err(CompatibilitySuiteError::UnknownIdentifierName { domain, unrecognized_name })` or `Err(CompatibilitySuiteError::UnknownU8WireCode { domain, wire_code })`.
//! - `BRANCH-HASH-CARD-FORM-RESOLVE-ADMITTED`: Condition: `DeploymentHashCardFormDescriptor::resolve(authority_posture, disclosure_mode, content_terms_form)` is called with `(FirstFinderEscrow, Public, RightsHolderTerms)`, `(ExplicitPublisher, Public, RightsHolderTerms)`, `(ExplicitPublisher, Public, ProjectPackageTerms)`, or `(ExplicitPublisher, Keyed | Absent, RightsHolderTerms | ProjectPackageTerms)`. Decision: exhaustive `match` selects the unique `DeploymentHashCardFormDescriptor` for the deployment's authority posture, Option C1 disclosure mode, and `LI-01` content-terms form. Dependency: none. Outcome: returns `Ok(DeploymentHashCardFormDescriptor)`.
//! - `BRANCH-HASH-CARD-FORM-RESOLVE-REFUSED`:
//!   Condition: `DeploymentHashCardFormDescriptor::resolve` is called with `DeploymentAuthorityPosture::FirstFinderEscrow` paired with confidential `Keyed` or `Absent` disclosure or with `ContentTermsFormDescriptor::ProjectPackageTerms`.
//!   Decision: refuses private confidential First Finder escrow deployments and project-package terms on escrowed third-party records (`LI-01`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm { form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic, actual_mode: disclosure_mode })` or `Err(CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm { hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic, content_terms_form })`.
//! - `BRANCH-FORM-DESCRIPTOR-SCHEMA`: Condition: any closed variant of `CompatibilityStatementFormDescriptor`, `ReleaseCompatibilitySetFormDescriptor`, or `DeploymentHashCardFormDescriptor` is queried via `schema(self)`. Decision: constructs the validated `FieldFrameSchema` defining that form's `32`-byte-word `EvmAbiCodec` field sequence and `max_encoded_bytes` ceiling. Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`]. Outcome: returns `Ok(FieldFrameSchema)`.
//!
//! Branches (`CompatibilityStatementProduct::try_new`):
//! - `BRANCH-STATEMENT-ENCODE-FORM-MISMATCH`: Condition: `params.form_descriptor != params.view.form_descriptor()`. Decision: refuses mismatched statement form descriptor and view variant ahead of cross-family composition checks. Dependency: `CompatibilityStatementView::form_descriptor`. Outcome: returns `Err(CompatibilitySuiteError::CompatibilityStatementFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.form_descriptor() })`.
//! - `BRANCH-STATEMENT-ENCODE-KEM-SCOPE-OR-CAPABILITY-REFUSAL`:
//!   Condition: descriptor matches `params.view`, and `CompatibilityStatementFormDescriptor::from_capability_choice(common.credential_form.capability_choice()) != params.form_descriptor`, `!common.kem_construction.admits_credential_form(common.credential_form)`, `common.identity_scope != common.credential_form.identity_scope()`, or `common.capability_choice != common.credential_form.capability_choice()`.
//!   Decision: refuses mismatched KEM construction, `CredentialForm`, `IdentityScope`, or `AlgebraicCapabilityChoice` ahead of envelope/proof checks (`IC-05`, `CR-06`).
//!   Dependency: `CompatibilityStatementFormDescriptor::from_capability_choice`, `SuiteKemConstructionIdentifier::admits_credential_form`, `CredentialForm::identity_scope`, and `CredentialForm::capability_choice` from [`crate::credential_forms`].
//!   Outcome: returns `Err(CompatibilitySuiteError::IncompatibleKemForStatementForm { ... })`, `Err(CompatibilitySuiteError::IdentityScopeMismatch { ... })`, or `Err(CompatibilitySuiteError::CapabilityChoiceMismatch { ... })`.
//! - `BRANCH-STATEMENT-ENCODE-ENVELOPE-OR-PROOF-REFUSAL`:
//!   Condition: KEM fields validate, and `!common.envelope_construction.admits_envelope_algebra(common.envelope_algebra)`, `!common.envelope_algebra.admits_credential_form(common.credential_form)`, `!common.proof_construction.admits_verifier_form(common.verifier_form)`, `!common.verifier_form.admits_credential_form(common.credential_form)`, or `common.statement_version != common.verifier_form.statement_version()`.
//!   Decision: refuses incompatible `(kem, envelope, proof)` algebras, `Q17g` pairwise algebras, or mismatched `(VerifierForm, DeliveryStatementVersion)` (`IC-05`, `CR-06`).
//!   Dependency: `SuiteEnvelopeConstructionIdentifier::admits_envelope_algebra`, `EnvelopeAlgebraIdentifier::admits_credential_form` from [`crate::envelope_and_pop_forms`], `SuiteProofConstructionIdentifier::admits_verifier_form`, `VerifierForm::admits_credential_form`, and `VerifierForm::statement_version` from [`crate::delivery_statements`].
//!   Outcome: returns `Err(CompatibilitySuiteError::IncompatibleEnvelopeForCredentialForm { ... })` or `Err(CompatibilitySuiteError::IncompatibleProofForCredentialForm { ... })`.
//! - `BRANCH-STATEMENT-ENCODE-SYMMETRIC-CHAIN-OR-COLLABORATOR-REFUSAL`:
//!   Condition: `(kem, envelope, proof)` fields validate, and `!common.kdf.admits_capability_choice(common.capability_choice)`, `common.capability_choice.uses_lattice_algebra() && common.commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1`, `!common.chain_forms.admits_capability_choice(common.capability_choice)`, or (on `HybridDualCombiner` and `ClassicalPairingLaunch`) `pairing_collaborators.target_group_encoding` disagrees with the pairing curve (`Bls12_381CfrgEip2537Fp12Be` on `HybridDualCombiner` and `Bls12_381`; `Bn254Eip197Fp12Be` on `Bn254`).
//!   Decision: enforces Option H1 `KMAC256` and `CT-MERKLE-512-4K-V1` on lattice/hybrid suites, refuses classical-only suites on `ChainPq`, and enforces exact curve target-group encoding agreement (`IC-05`, `IC-09`, `CR-06`).
//!   Dependency: `SuiteKdfIdentifier::admits_capability_choice`, `AlgebraicCapabilityChoice::uses_lattice_algebra`, `SuiteChainFormsIdentifier::admits_capability_choice`, and `SuiteTargetGroupEncodingIdentifier::capability_choice`.
//!   Outcome: returns `Err(CompatibilitySuiteError::DisallowedKdfForCapabilityChoice { ... })`, `Err(CompatibilitySuiteError::DisallowedCommitmentSchemeForCapabilityChoice { ... })`, `Err(CompatibilitySuiteError::DisallowedChainFormsForCapabilityChoice { ... })`, or `Err(CompatibilitySuiteError::IncompatibleTargetGroupEncoding { ... })`.
//! - `BRANCH-STATEMENT-ENCODE-VALID`:
//!   Condition: form descriptor, `CompatibilitySuiteId`, and all cross-family KEM, envelope, proof, Option H1 KDF/commitment-scheme, chain-forms, and pairing-collaborator rules hold.
//!   Decision: extracts `suite_id` bytes via `CompatibilitySuiteId::decode_receipt` from [`crate::deployment_identity`] and serializes the `16`-field (`544` B) or `18`-field (`608` B) static `EvmAbiCodec` frame under `params.form_descriptor.schema()`.
//!   Dependency: `CompatibilitySuiteId::decode_receipt` from [`crate::deployment_identity`], `FieldFrame::try_new` from [`canonical_codec::field_frame`], and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Ok(CompatibilityStatementProduct)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`CompatibilityStatementProduct::decode_receipt`):
//! - `BRANCH-STATEMENT-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses unaccepted compatibility-statement form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(CompatibilitySuiteError::CompatibilityStatementFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-STATEMENT-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (truncation, over-limit, non-canonical static word padding, or trailing bytes). Decision: delegates canonical `32`-byte-word EVM ABI validation to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(CompatibilitySuiteError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-STATEMENT-DECODE-WIRE-CODE-OR-HEADER-REFUSAL`:
//!   Condition: `self.encoding` decodes via `EvmAbiCodec::decode_frame`, and any wire code (`statement_form`, `kem`, `credential_form`, `identity_scope`, `capability_choice`, `envelope`, `envelope_algebra`, `proof`, `statement_version`, `verifier_form`, `payload_cipher`, `kdf`, `commitment_scheme`, `canonical_codec`, `chain_forms`, `hash_to_scalar`, or `target_group_encoding`) fails `try_from_wire_code`, or decoded `statement_form != params.accepted_form`.
//!   Decision: fails closed on unrecognized `u8`/`u16` wire codes or descriptor-contradicting statement headers (`XA-01`, `IC-05`).
//!   Dependency: owned `try_from_wire_code` constructors plus `CredentialForm::try_from_wire_code`, `IdentityScope::try_from_wire_code`, and `AlgebraicCapabilityChoice::try_from_wire_code` from [`crate::credential_forms`]; `EnvelopeAlgebraIdentifier::try_from_wire_code` from [`crate::envelope_and_pop_forms`]; `DeliveryStatementVersion::try_from_wire_code` and `VerifierForm::try_from_wire_code` from [`crate::delivery_statements`]; and `CommitmentSchemeId::try_from_wire_code` from [`crate::merkle_commitment`].
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`UnknownU8WireCode`, `CredentialForms`, `EnvelopeForms`, `DeliveryStatements`, `MerkleCommitment`, or `CompatibilityStatementFormMismatch`).
//! - `BRANCH-STATEMENT-DECODE-SUITE-ID-OR-COMPOSITION-REFUSAL`:
//!   Condition: wire codes decode cleanly with matching `statement_form`, and `CompatibilitySuiteId::try_new` rejects an all-zero `suite_id` or cross-family KEM, scope, capability, envelope, proof, Option H1 KDF/commitment-scheme, chain-forms, or target-group-encoding invariants fail.
//!   Decision: enforces identical cross-family `IC-05` composition rules on receipt decode before admitting any statement view.
//!   Dependency: `CompatibilitySuiteId::try_new` from [`crate::deployment_identity`] and suite compatibility predicates.
//!   Outcome: returns `Err(CompatibilitySuiteError)` carrying `DeploymentIdentity` or the specific violated composition variant.
//! - `BRANCH-STATEMENT-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and all wire, non-zero `suite_id`, and cross-family composition checks succeed. Decision: constructs the matching `CompatibilityStatementView` variant exposing strictly the fields `params.accepted_form` declares. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` and `CompatibilitySuiteId::try_new`. Outcome: returns `Ok(CompatibilityStatementView)`.
//!
//! Branches (`ReleaseCompatibilitySetProduct::try_new`, `ReleaseCompatibilitySetProduct::decode_receipt`, `ReleaseCompatibilitySetProduct::admit_statement`, `ReleaseCompatibilitySetProduct::admit_hash_card`):
//! - `BRANCH-RELEASE-SET-ENCODE-FORM-OR-ZERO-DIGEST-REFUSAL`: Condition: `params.form_descriptor != params.view.release_form` or `params.view.release_set_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]`. Decision: refuses mismatched release-set form descriptor or all-zero `bytes64` release-set digest ahead of entry serialization (`IC-09`, `XA-01`). Dependency: none. Outcome: returns `Err(CompatibilitySuiteError::ReleaseCompatibilitySetFormMismatch { expected_form: params.form_descriptor, actual_form: params.view.release_form })` or `Err(CompatibilitySuiteError::ZeroReleaseSetDigest)`.
//! - `BRANCH-RELEASE-SET-ENCODE-COUNT-ORDER-OR-STAGE-COVERAGE-REFUSAL`:
//!   Condition: form and digest validate, and `admitted_statements.len()` lies outside `1..=MAX_RELEASE_ADMITTED_SUITES`, any entry fails `CompatibilityStatementProduct::decode_receipt`, adjacent `suite_id` byte arrays satisfy `prev == curr` or `prev > curr`, `!params.form_descriptor.admits_statement_form(entry.form_descriptor())`, or `params.form_descriptor == DualStageRelease` lacks either an admitted `ClassicalPairingLaunch` (`Evm`) statement or an admitted post-quantum `ChainPq` statement.
//!   Decision: enforces non-empty bounded suite counts, canonical ascending `suite_id` uniqueness, post-quantum-only cutover filtering on `PostQuantumOnlyRelease`, and dual-stage (`Base` `Evm` + `Chain_PQ` `ChainPq`) coverage on `DualStageRelease` (`IC-09`).
//!   Dependency: `CompatibilityStatementProduct::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`, and `ReleaseCompatibilitySetFormDescriptor::requires_classical_and_pq_stage_coverage`.
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`ReleaseSuiteCountOutOfBounds`, entry error, `DuplicateSuiteIdInReleaseSet`, `UnsortedReleaseCompatibilitySet`, `ClassicalSuiteDisallowedInPostQuantumRelease`, or `ReleaseSetMissingRequiredStageCoverage`).
//! - `BRANCH-RELEASE-SET-ENCODE-VALID`:
//!   Condition: form, non-zero `release_set_digest`, `1..=MAX_RELEASE_ADMITTED_SUITES` valid statements in strictly ascending `suite_id` order, and release stage-coverage rules all hold.
//!   Decision: encodes each statement entry as a canonical `2`-field `EvmAbiCodec` sub-frame `[Uint8(statement_form), Bytes(statement_bytes)]`, packs the `statement_count`-field bundle via `EvmAbiCodec::encode_frame`, and encodes the outer `4`-field `EvmAbiCodec` frame under `params.form_descriptor.schema()`.
//!   Dependency: `CompatibilityStatementProduct::decode_receipt`, `FieldFrameSchema::try_new`, `FieldFrame::try_new`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec`.
//!   Outcome: returns `Ok(ReleaseCompatibilitySetProduct)` holding private `form_descriptor` and `encoding`.
//! - `BRANCH-RELEASE-SET-DECODE-FORM-OR-CODEC-REFUSAL`: Condition: `self.form_descriptor != params.accepted_form` or `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`. Decision: refuses mismatched release-set descriptor ahead of wire decode or propagates `CanonicalCodecError` unchanged. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`. Outcome: returns `Err(CompatibilitySuiteError::ReleaseCompatibilitySetFormMismatch { ... })` or `Err(CompatibilitySuiteError::CanonicalCodec(error))`.
//! - `BRANCH-RELEASE-SET-DECODE-INVARIANT-OR-SUBFRAME-REFUSAL`:
//!   Condition: outer frame decodes, and wire `release_form` code is unknown or mismatches `params.accepted_form`, `release_set_digest` is all-zero, `statement_count` lies outside `1..=MAX_RELEASE_ADMITTED_SUITES`, bundle or entry sub-frames fail `EvmAbiCodec::decode_frame` or canonical re-encoding byte equality, any reconstructed statement fails `CompatibilityStatementProduct::try_new`, `suite_id` ascending uniqueness fails, or stage-coverage rules fail.
//!   Decision: enforces canonical sub-frame encoding, strictly ascending `suite_id` uniqueness, and release stage coverage (`IC-09`, `XA-01`).
//!   Dependency: `ReleaseCompatibilitySetFormDescriptor::try_from_wire_code`, `CompatibilityStatementFormDescriptor::try_from_wire_code`, `ICanonicalWordCodec::decode_frame`, `ICanonicalWordCodec::encode_frame`, and `CompatibilityStatementProduct::try_new`.
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`UnknownU8WireCode`, `ReleaseCompatibilitySetFormMismatch`, `ZeroReleaseSetDigest`, `ReleaseSuiteCountOutOfBounds`, `CanonicalCodec`, `NonCanonicalEmbeddedSubframe`, `DuplicateSuiteIdInReleaseSet`, `UnsortedReleaseCompatibilitySet`, `ClassicalSuiteDisallowedInPostQuantumRelease`, or `ReleaseSetMissingRequiredStageCoverage`).
//! - `BRANCH-RELEASE-SET-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` and all outer/sub-frame wire, ascending `suite_id`, and stage-coverage checks pass. Decision: constructs `ReleaseCompatibilitySetView` over the validated statements. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` and `CompatibilityStatementProduct::try_new`. Outcome: returns `Ok(ReleaseCompatibilitySetView)`.
//! - `BRANCH-RELEASE-ADMIT-STATEMENT-OR-HASH-CARD-REFUSED`:
//!   Condition: `admit_statement(&self, params)` or `admit_hash_card(&self, params)` decodes `self` and `params.statement` (or `params.hash_card` under `params.accepted_hash_card_form`), and either receipt decoding fails, no admitted statement in `self` carries the candidate's `suite_id`, or an admitted statement carries that `suite_id` with any differing form descriptor, member identifier, or value identifier.
//!   Decision: fails closed naming the rejected compatibility statement (`rejected_suite_id` and `statement_form`) before any side effect (`IC-09`).
//!   Dependency: `ReleaseCompatibilitySetProduct::decode_receipt`, `CompatibilityStatementProduct::decode_receipt`, and `DeploymentHashCardProduct::decode_receipt`.
//!   Outcome: propagates any receipt-decode `CompatibilitySuiteError`, or returns `Err(CompatibilitySuiteError::StatementNotAdmittedByRelease { rejected_suite_id, statement_form })` or `Err(CompatibilitySuiteError::ReleaseSetSuiteIdCollision { rejected_suite_id, statement_form })`.
//! - `BRANCH-RELEASE-ADMIT-STATEMENT-OR-HASH-CARD-ADMITTED`:
//!   Condition: `self` and `params.statement` (or `params.hash_card`) pass receipt conformance and the candidate statement equals an admitted statement in `self` across `suite_id` and every composed member and value identifier.
//!   Decision: admits the verified compatibility statement or deployment hash-card view (`IC-09`).
//!   Dependency: `ReleaseCompatibilitySetProduct::decode_receipt`, `CompatibilityStatementProduct::decode_receipt`, and `DeploymentHashCardProduct::decode_receipt`.
//!   Outcome: returns `Ok(CompatibilityStatementView)` or `Ok(DeploymentHashCardView)`.
//!
//! Branches (`DeploymentHashCardProduct::try_new`):
//! - `BRANCH-HASH-CARD-ENCODE-FORM-OR-POSTURE-MISMATCH`:
//!   Condition: `params.form_descriptor != params.view.hash_card_form`, `params.view.authority_posture != params.form_descriptor.authority_posture()`, `!params.form_descriptor.admits_disclosure_mode(params.view.plaintext_commitment.disclosure_mode())`, or `!params.form_descriptor.admits_content_terms_form(params.view.content_terms.form_descriptor())`.
//!   Decision: refuses mismatched hash-card form descriptor, authority posture, Option C1 disclosure mode, or `LI-01` content-terms form ahead of payload serialization (`CR-06`, `LI-01`, `XA-01`).
//!   Dependency: `DeploymentHashCardFormDescriptor::authority_posture`, `DeploymentHashCardFormDescriptor::admits_disclosure_mode`, `DeploymentHashCardFormDescriptor::admits_content_terms_form`, `PlaintextRootCommitment::disclosure_mode` from [`crate::merkle_commitment`], and `ContentTermsProduct::form_descriptor` from [`crate::deployment_identity`].
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`DeploymentHashCardFormMismatch`, `AuthorityPostureMismatch`, `DisclosureModeDisallowedForHashCardForm`, or `ContentTermsFormDisallowedForHashCardForm`).
//! - `BRANCH-HASH-CARD-ENCODE-ESCROW-CONFIDENTIALITY-OR-PRICING-REFUSAL`:
//!   Condition: form and posture match, and `compatibility_statement.decode_receipt` fails, `FirstFinderEscrowPublic` carries `statement_view.identity_scope() != IdentityScope::AssetScope` or `is_priced == true`, confidential `Keyed`/`Absent` disclosure carries `statement_view.chain_forms() != SuiteChainFormsIdentifier::ChainPq` or `!statement_view.capability_choice().uses_lattice_algebra()`, classical pairing (`!uses_lattice_algebra()`) with `is_priced == true` carries `content_terms.form_descriptor() != ContentTermsFormDescriptor::ProjectPackageTerms`, or `min_settlement_tier.validate_for_deployment_pricing(is_priced)` fails.
//!   Decision: enforces `AssetScope` and `$0.00` free escrow on First Finder deployments, post-quantum `ChainPq` + lattice confidentiality on `Keyed`/`Absent` deployments, `ProjectPackageTerms`-only dogfood pricing on classical `Base`, and `Soft`+ minimum settlement tiers on priced deployments (`CR-06`, `IC-05`, `LI-01`).
//!   Dependency: `CompatibilityStatementProduct::decode_receipt`, `AlgebraicCapabilityChoice::uses_lattice_algebra`, and `SettlementTierIdentifier::validate_for_deployment_pricing` from [`crate::deployment_identity`].
//!   Outcome: propagates `CompatibilitySuiteError`, or returns `Err(CompatibilitySuiteError)` (`FirstFinderEscrowRequiresAssetScope`, `FirstFinderEscrowMustBeZeroPrice`, `ConfidentialDisclosureRequiresPostQuantumChainAndLattice`, `ClassicalBasePricedDeploymentRequiresProjectTerms`, or `DeploymentIdentity`).
//! - `BRANCH-HASH-CARD-ENCODE-GEOMETRY-OPTION-C1-OR-FRESHNESS-REFUSAL`:
//!   Condition: statement and pricing validate, and `piece_geometry.decode_receipt` fails, `initialization_vector.counter_layout() != counter_layout`, `piece_geometry.form().counter_layout() != counter_layout`, `deployment_commitment_scheme != statement_view.commitment_scheme()`, `ciphertext_root.scheme_id() != deployment_commitment_scheme`, `PlaintextRootCommitment::try_new` rejects `(disclosure_mode, deployment_commitment_scheme, wire_root_bytes)`, or `tau_soft_seconds` or `tau_wallet_seconds` lies outside `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`.
//!   Decision: enforces counter-layout/IV/geometry alignment, Option C1 universal `CT-MERKLE-512-4K-V1` `Public` `asset_root` vs per-deployment `deployment_commitment_scheme` decoupling, and bounded non-zero `τ_soft`/`τ_wallet` windows (`CR-06`, `XA-01`).
//!   Dependency: `PieceGeometryProduct::decode_receipt` and `PieceGeometryProduct::form` from [`crate::piece_geometry`], `PayloadCipherIv::counter_layout`, and `MerkleRoot::scheme_id` plus `PlaintextRootCommitment::try_new` from [`crate::merkle_commitment`].
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`PieceGeometry`, `CounterLayoutMismatch`, `CommitmentSchemeMismatch`, `MerkleCommitment`, or `AttemptFreshnessWindowOutOfBounds`).
//! - `BRANCH-HASH-CARD-ENCODE-CHAIN-ANCHOR-TERMS-OR-ATTESTATION-REFUSAL`:
//!   Condition: geometry and commitments validate, and `deployment_id`, `registry_contract`, `entitlement_contract`, `authority_principal`, `authority_pq_key_commitment`, or `content_terms` fails `decode_receipt`, any principal's `form_descriptor()` differs from `statement_view.chain_forms().principal_form()`, `authority_pq_key_commitment.form_descriptor() != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`, `SignedSourceStatement` carries all-zero `source_key_id`, empty/oversized/all-zero `attested_statement_bytes`, out-of-bounds or all-zero `signature_bytes`, or `Anchored` advisory carries `[0_u8; 64]`.
//!   Decision: enforces uniform chain principal widths, compact initial `ML-DSA-87` authority anchor commitment, `LI-01` content-terms conformance, upstream release-attestation hygiene, and non-zero anchored advisory backlink roots (`LI-01`, `XA-01`).
//!   Dependency: `DeploymentId::decode_receipt`, `PrincipalId::decode_receipt`, `PrincipalId::form_descriptor`, and `ContentTermsProduct::decode_receipt` from [`crate::deployment_identity`]; and `PqKeyCommitment::decode_receipt` plus `PqKeyCommitment::form_descriptor` from [`crate::key_commitment`].
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`DeploymentIdentity`, `KeyCommitment`, `PrincipalFormMismatch`, `NonInitialPqAnchorForm`, `ZeroUpstreamSourceKeyId`, `InvalidUpstreamAttestationPayload`, `InvalidUpstreamSignatureLength`, `ZeroUpstreamAttestationSignature`, or `ZeroAnchoredAdvisoryRoot`).
//! - `BRANCH-HASH-CARD-ENCODE-LOCATOR-OR-SIDECAR-REFUSAL`:
//!   Condition: authority, terms, and attestation validate, and `ciphertext_locators.len()` lies outside `1..=MAX_LOCATORS_PER_SWARM_OBJECT`, any ciphertext locator fails `SwarmLocatorProduct::decode_receipt`, duplicates an earlier locator, or does not bind `DeploymentCiphertext { deployment_id, object_root: ciphertext_root }` under `deployment_commitment_scheme`; or `live_sidecars.len()` lies outside `1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS`, duplicates a `parameter_set_digest`, has `sidecar_root.scheme_id() != deployment_commitment_scheme`, or has `sidecar_locators` outside `1..=MAX_LOCATORS_PER_SWARM_OBJECT`, duplicated, or not binding `DeploymentSidecar { deployment_id, parameter_set_digest, object_root: sidecar_root }`.
//!   Decision: enforces non-empty duplicate-free transport-independent ciphertext locators and complete per-live-parameter-set sidecar root and locator bindings before serialization (`CR-06`, `XA-01`).
//!   Dependency: `ParameterSetDigest::decode_receipt` from [`crate::deployment_identity`], `MerkleRoot::scheme_id` from [`crate::merkle_commitment`], and `SwarmLocatorProduct::decode_receipt` plus `SwarmLocatorProduct::form` from [`crate::swarm_locators`].
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`SwarmLocatorCountOutOfBounds`, `SwarmLocators`, `DuplicateSwarmLocator`, `CiphertextLocatorTargetMismatch`, `LiveSidecarCountOutOfBounds`, `DeploymentIdentity`, `DuplicateLiveParameterSetSidecar`, `CommitmentSchemeMismatch`, or `SidecarLocatorTargetMismatch`).
//! - `BRANCH-HASH-CARD-ENCODE-VALID`:
//!   Condition: form descriptor, posture, compatibility statement, counter-layout/IV/geometry bounds, Option C1 commitments, `τ_soft`/`τ_wallet`/tier rules, chain principals, `InitialMlDsa87Anchor` commitment, `LI-01` `ContentTermsProduct`, upstream attestation, advisory root, ciphertext locators, and per-live-set sidecars all hold.
//!   Decision: serializes canonical `EvmAbiCodec` sub-frames for the statement, piece geometry, content terms, upstream attestation, ciphertext-locator bundle, and live-sidecar bundle, and encodes the `24`-field outer `EvmAbiCodec` frame under `params.form_descriptor.schema()`.
//!   Dependency: upstream `decode_receipt` validators, `FieldFrameSchema::try_new`, `FieldFrame::try_new`, and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Ok(DeploymentHashCardProduct)` holding private `form_descriptor` and `encoding`.
//!
//! Branches (`DeploymentHashCardProduct::decode_receipt`):
//! - `BRANCH-HASH-CARD-DECODE-FORM-MISMATCH`: Condition: `self.form_descriptor != params.accepted_form`. Decision: refuses unaccepted hash-card form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(CompatibilitySuiteError::DeploymentHashCardFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-HASH-CARD-DECODE-CODEC-REFUSAL`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`. Decision: delegates canonical `32`-byte-word EVM ABI validation to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(CompatibilitySuiteError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-HASH-CARD-DECODE-HEADER-SUBFRAME-OR-INVARIANT-REFUSAL`:
//!   Condition: outer `EvmAbiCodec::decode_frame` succeeds, and any wire code is unrecognized or contradicts `params.accepted_form`, principal slices violate exact `20`-byte (`EvmBytes20`) or `64`-byte (`ProtocolBytes64`) widths (`InvalidPrincipalByteWidth`), `Unanchored` advisory carries non-zero bytes (`NonZeroUnanchoredAdvisoryRoot`) or `Anchored` carries `[0_u8; 64]`, any embedded sub-frame or bundle fails `EvmAbiCodec::decode_frame` or canonical re-encoding byte equality (`NonCanonicalEmbeddedSubframe`), or any reconstructed product or posture/pricing/tier/Option C1/geometry/freshness/locator/sidecar/`LI-01`/attestation rule fails.
//!   Decision: enforces canonical sub-frame byte equality and full pre-decapsulation manifest, compatibility-statement, Option C1, sidecar, locator, and `LI-01` conformance (`CR-06`, `IC-05`, `LI-01`, `XA-01`).
//!   Dependency: `ICanonicalWordCodec::decode_frame` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec`, `CompatibilityStatementProduct::try_new`, `PayloadCipherIv::try_new`, and upstream `try_new` / `encode` constructors across [`crate::deployment_identity`], [`crate::piece_geometry`], [`crate::merkle_commitment`], [`crate::key_commitment`], and [`crate::swarm_locators`].
//!   Outcome: returns `Err(CompatibilitySuiteError)` naming the specific violated wire, sub-frame, or domain invariant.
//! - `BRANCH-HASH-CARD-DECODE-RELEASE-ADMISSION-REFUSAL`:
//!   Condition: standalone hash-card receipt conformance succeeds, `params.admitted_release_set` is `Some(release_set)`, and `release_set.admit_statement` refuses the hash-card's `compatibility_statement`.
//!   Decision: fails closed naming the rejected compatibility statement before any credential, chain, or swarm side effect (`IC-09`).
//!   Dependency: `ReleaseCompatibilitySetProduct::admit_statement`.
//!   Outcome: returns `Err(CompatibilitySuiteError)` (`StatementNotAdmittedByRelease`, `ReleaseSetSuiteIdCollision`, or `release_set`'s receipt-decode error).
//! - `BRANCH-HASH-CARD-DECODE-VALID`:
//!   Condition: `self.form_descriptor == params.accepted_form`, standalone hash-card receipt conformance succeeds, and any supplied `params.admitted_release_set` admits `compatibility_statement`.
//!   Decision: constructs `DeploymentHashCardView` exposing strictly the validated fields of `params.accepted_form`.
//!   Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`, upstream `try_new` / `encode` constructors, and `ReleaseCompatibilitySetProduct::admit_statement` (when `admitted_release_set` is `Some`).
//!   Outcome: returns `Ok(DeploymentHashCardView)`.
//!
//! Branches (`CompatibilityStatementProduct::form_descriptor`, `ReleaseCompatibilitySetProduct::form_descriptor`, `DeploymentHashCardProduct::form_descriptor`):
//! - `BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR`: Condition: any owned product wrapper is borrowed by shared reference for pre-decode family `acceptance` or receipt checking. Decision: reads private `form_descriptor` by value without exposing private `encoding` bytes. Dependency: none. Outcome: returns the wrapper's closed `*FormDescriptor`.
//!
//! Branches (`CompatibilitySuiteError::fmt` for `std::fmt::Display` and `CompatibilitySuiteError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE-DIAGNOSTIC`:
//!   Condition: any `CompatibilitySuiteError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`<Identifier>::name`), wire codes, counts, window bounds, rejected `CompatibilitySuiteId` hex/summary (`IC-09`), or inner callee error messages with zero raw untrusted payload bytes, and surfaces `Some(inner)` for the nine callee-error variants (`CanonicalCodec`, `DeploymentIdentity`, `PieceGeometry`, `MerkleCommitment`, `KeyCommitment`, `SwarmLocators`, `CredentialForms`, `EnvelopeForms`, `DeliveryStatements`) and `None` for direct variants.
//!   Dependency: `<Identifier>::name` and inner error `Display` implementations.
//!   Outcome: returns diagnostic `std::fmt::Result` or `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`arb_*`, `arb_malformed_*`, `arb_admitted_*`, `arb_unadmitted_*`, and `run_compatibility_suite_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-VALID-FORM-AND-RELEASE-ADMISSION-BUILDERS`:
//!   Condition: caller requests a `proptest` strategy for any closed `CompatibilityStatementFormDescriptor` (`1..=3`), `ReleaseCompatibilitySetFormDescriptor` (`1..=2`), `DeploymentHashCardFormDescriptor` (`1..=4`), all variants, or admitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs.
//!   Decision: composes deterministic boundary-extreme and seeded interior strategies (covering `PurePostQuantumLattice`, `HybridDualCombiner`, and `ClassicalPairingLaunch` across `Evm` and `ChainPq`, `16 KiB` classical and `4 MiB` post-quantum piece groups, `0`-byte and non-empty Option C1 `Public`/`Keyed`/`Absent` commitments, single-transport and multi-homed locators, `1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS` live sidecars, `RightsHolderTerms` and `ProjectPackageTerms`, `RecordedAbsence` and `SignedSourceStatement`, and `Unanchored` and `Anchored` advisory roots) encoded exclusively through `try_new`.
//!   Dependency: `CompatibilityStatementProduct::try_new`, `ReleaseCompatibilitySetProduct::try_new`, and `DeploymentHashCardProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` whose emitted instances and `(release_set, hash_card)` pairs all pass `decode_receipt` and `admit_hash_card`.
//! - `BRANCH-PROPTEST-MALFORMED-AND-UNADMITTED-GENERATORS`:
//!   Condition: caller requests a shrinking malformed-encoding `proptest` strategy for any statement, release-set, or hash-card form descriptor, or an unadmitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pair strategy.
//!   Decision: composes `arb_malformed_evm_abi_bytes` wire corruptions from [`canonical_codec::evm_abi`] with domain-invariant and cross-product corruptions wrapped under valid form descriptors, including unknown or mismatched wire codes, cross-algebra KEM/envelope/proof/target-group mismatches, `Q17g` pairwise algebras, `Blake3Keyed`/`Blake3Bao1k` on lattice/hybrid suites, classical suites on `ChainPq` or `PostQuantumOnlyRelease`, unsorted or duplicate release `suite_id`s, and missing `DualStageRelease` stage coverage.
//!   Also injects priced or `EntitlementScope` First Finder escrow, confidential disclosure on `Evm` or classical suites, priced classical `Base` without `ProjectPackageTerms`, IV/geometry/Option C1 mismatches, `0` or over-ceiling `τ_soft`/`τ_wallet`, interior `21..=63`-byte principal slices, non-`InitialMlDsa87Anchor` commitments, mismatched or duplicate ciphertext/sidecar locators, non-canonical sub-frames, and hash-card statements absent from or colliding with `ReleaseCompatibilitySetProduct`.
//!   Dependency: `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed instances or unadmitted pairs refused by `decode_receipt` and `admit_hash_card`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION`:
//!   Condition: persisted regression replay or seeded `proptest` execution in `run_compatibility_suite_conformance` encounters a valid-form sample or admitted `(release_set, hash_card)` pair rejected by `decode_receipt`, a non-deterministic re-encoding, or a malformed-encoding or unadmitted-release sample accepted by `decode_receipt`.
//!   Decision: replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of new seeded cases, shrinking and persisting the minimal failing case inside `protocol-products` before returning a typed conformance error naming the violated `CompatibilitySuiteConformanceCheck`.
//!   Dependency: `CompatibilityStatementProduct::try_new`, `CompatibilityStatementProduct::decode_receipt`, `ReleaseCompatibilitySetProduct::try_new`, `ReleaseCompatibilitySetProduct::decode_receipt`, `ReleaseCompatibilitySetProduct::admit_hash_card`, `DeploymentHashCardProduct::try_new`, `DeploymentHashCardProduct::decode_receipt`, `arb_*`, and `arb_malformed_*`.
//!   Outcome: returns `Err(CompatibilitySuiteConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS`:
//!   Condition: every replayed regression fixture, boundary fixture, seeded `proptest` sample, and admitted `(release_set, hash_card)` pair across all `3` `CompatibilityStatementFormDescriptor` variants, both `ReleaseCompatibilitySetFormDescriptor` variants, and all `4` `DeploymentHashCardFormDescriptor` variants passes `decode_receipt` round-trip and `IC-09` release-admission conformance, and every shrinking malformed-encoding and unadmitted-release sample fails `decode_receipt`.
//!   Decision: records total verified cases across all statement, release-set, hash-card, and `IC-09` admission checks.
//!   Dependency: `CompatibilityStatementProduct::try_new`, `CompatibilityStatementProduct::decode_receipt`, `ReleaseCompatibilitySetProduct::try_new`, `ReleaseCompatibilitySetProduct::decode_receipt`, `ReleaseCompatibilitySetProduct::admit_hash_card`, `DeploymentHashCardProduct::try_new`, `DeploymentHashCardProduct::decode_receipt`, `arb_*`, and `arb_malformed_*`.
//!   Outcome: returns `Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified })`.

mod descriptors_and_views;
mod error_fmt;
mod hash_card_attestation_and_terms;
mod hash_card_bundles;
mod hash_card_extensions;
mod hash_card_subframes;
mod identifiers;
mod identifiers_chain_and_posture;
mod interface;
mod interface_error;
mod interface_hash_card;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_hash_card;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_hash_card;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_hash_card;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_pairs;
#[cfg(any(test, feature = "test-support"))]
mod mock_release_and_conformance;
mod products_hash_card;
mod products_release_set;
mod products_statement_and_release;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_descriptors_and_iv;
#[cfg(test)]
mod test_diagnostics_and_conformance;
#[cfg(test)]
mod test_hash_card;
#[cfg(test)]
mod test_hash_card_bindings;
#[cfg(test)]
mod test_hash_card_decode;
#[cfg(test)]
mod test_release_set;
#[cfg(test)]
mod test_statement_and_release;
mod views;

pub use self::interface::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, AdvisoryBacklinkPresence,
    AdvisoryBacklinkPresenceAdmissionReturn, BLS12_381_FP12_TARGET_GROUP_BYTES,
    BN254_FP12_TARGET_GROUP_BYTES, CompatibilityStatementFormDescriptor,
    CompatibilityStatementFormDescriptorAdmissionReturn, CompatibilitySuiteDomain,
    CompatibilitySuiteDomainAdmissionReturn, CompatibilitySuiteSchemaReturn,
    DeploymentAuthorityPosture, DeploymentAuthorityPostureAdmissionReturn,
    DeploymentHashCardFormDescriptor, DeploymentHashCardFormDescriptorAdmissionReturn,
    DeploymentHashCardFormResolveReturn, MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
    MAX_ATTESTED_STATEMENT_BYTES, MAX_DEPLOYMENT_HASH_CARD_ENCODED_BYTES,
    MAX_HASH_CARD_LIVE_PARAMETER_SETS, MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
    MAX_LOCATOR_SUBFRAME_ENCODED_BYTES, MAX_LOCATORS_PER_SWARM_OBJECT, MAX_RELEASE_ADMITTED_SUITES,
    MAX_RELEASE_COMPATIBILITY_SET_ENCODED_BYTES, MAX_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES,
    MAX_RELEASE_STATEMENTS_BUNDLE_BYTES, MAX_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES,
    MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES, MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
    MAX_UPSTREAM_SIGNATURE_BYTES, MIN_ATTESTED_STATEMENT_BYTES,
    MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES, MIN_LOCATOR_SUBFRAME_ENCODED_BYTES,
    MIN_RELEASE_STATEMENT_ENTRY_ENCODED_BYTES, MIN_RELEASE_STATEMENTS_BUNDLE_BYTES,
    MIN_SIDECAR_BINDING_SUBFRAME_ENCODED_BYTES, MIN_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
    MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES, MIN_UPSTREAM_SIGNATURE_BYTES,
    ML_DSA_65_SIGNATURE_BYTES, PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetFormDescriptorAdmissionReturn, SuiteCanonicalCodecIdentifier,
    SuiteCanonicalCodecIdentifierAdmissionReturn, SuiteChainFormsIdentifier,
    SuiteChainFormsIdentifierAdmissionReturn, SuiteEnvelopeConstructionIdentifier,
    SuiteEnvelopeConstructionIdentifierAdmissionReturn, SuiteExtentWireWidthIdentifier,
    SuiteExtentWireWidthIdentifierAdmissionReturn, SuiteHashToScalarIdentifier,
    SuiteHashToScalarIdentifierAdmissionReturn, SuiteKdfIdentifier,
    SuiteKdfIdentifierAdmissionReturn, SuiteKemConstructionIdentifier,
    SuiteKemConstructionIdentifierAdmissionReturn, SuitePayloadCipherIdentifier,
    SuitePayloadCipherIdentifierAdmissionReturn, SuiteProofConstructionIdentifier,
    SuiteProofConstructionIdentifierAdmissionReturn, SuiteTargetGroupEncodingIdentifier,
    SuiteTargetGroupEncodingIdentifierAdmissionReturn, UpstreamAttestationPresence,
    UpstreamAttestationPresenceAdmissionReturn,
};
pub use self::interface_error::CompatibilitySuiteError;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_error::{
    CompatibilityStatementProductStrategy, CompatibilitySuiteConformanceCheck,
    CompatibilitySuiteConformanceDeps, CompatibilitySuiteConformanceError,
    CompatibilitySuiteConformanceFn, CompatibilitySuiteConformanceParams,
    CompatibilitySuiteConformancePayload, CompatibilitySuiteConformanceReturn,
    CompatibilitySuiteConformanceSuccessReturn, CompatibilitySuiteProductSample,
    CompatibilitySuiteRegressionCase, DeploymentHashCardProductStrategy,
    RelatedReleaseAndHashCardPair, RelatedReleaseAndHashCardPairStrategy,
    ReleaseCompatibilitySetProductStrategy,
};
pub use self::interface_hash_card::{
    DeploymentHashCardConstructorParams, DeploymentHashCardDecodeReceiptReturn,
    DeploymentHashCardProduct, DeploymentHashCardReceiptParams, DeploymentHashCardTryNewReturn,
    DeploymentHashCardView,
};
pub use self::interface_products::{
    AdmitCompatibilityStatementParams, AdmitCompatibilityStatementReturn,
    AdmitDeploymentHashCardParams, AdmitDeploymentHashCardReturn,
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementDecodeReceiptReturn, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, CompatibilityStatementTryNewReturn,
    CompatibilityStatementView, HashCardAdvisoryBacklinkView, HashCardSidecarBindingView,
    HashCardUpstreamAttestationView, PairingCollaboratorBindingView,
    PairingCompatibilityStatementView, PayloadCipherIv, PayloadCipherIvConstructorParams,
    PayloadCipherIvTryNewReturn, PurePostQuantumCompatibilityStatementView,
    ReleaseCompatibilitySetConstructorParams, ReleaseCompatibilitySetDecodeReceiptReturn,
    ReleaseCompatibilitySetProduct, ReleaseCompatibilitySetReceiptParams,
    ReleaseCompatibilitySetTryNewReturn, ReleaseCompatibilitySetView,
    SignedUpstreamAttestationView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementReceiptParamsOverrides, PairingCollaboratorBindingViewOverrides,
    PairingCompatibilityStatementViewOverrides, PayloadCipherIvConstructorParamsOverrides,
    PayloadCipherIvOverrides, PurePostQuantumCompatibilityStatementViewOverrides,
    build_compatibility_statement_common_context, build_compatibility_statement_constructor_params,
    build_compatibility_statement_product, build_compatibility_statement_receipt_params,
    build_pairing_collaborator_binding_view, build_pairing_compatibility_statement_view,
    build_payload_cipher_iv, build_payload_cipher_iv_constructor_params,
    build_pure_post_quantum_compatibility_statement_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::run_compatibility_suite_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_hash_card::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardReceiptParamsOverrides,
    DeploymentHashCardViewOverrides, HashCardSidecarBindingViewOverrides,
    SignedUpstreamAttestationViewOverrides, build_deployment_hash_card_constructor_params,
    build_deployment_hash_card_product, build_deployment_hash_card_receipt_params,
    build_deployment_hash_card_view, build_hash_card_sidecar_binding_view,
    build_signed_upstream_attestation_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_compatibility_statement_product, arb_malformed_release_compatibility_set_product,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_hash_card::{
    arb_malformed_deployment_hash_card_product, arb_unadmitted_release_and_hash_card_pair,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_compatibility_statement_product, arb_compatibility_statement_product_for_form,
    arb_release_compatibility_set_product, arb_release_compatibility_set_product_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_hash_card::{
    arb_deployment_hash_card_product, arb_deployment_hash_card_product_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_pairs::{
    arb_admitted_release_and_hash_card_pair, arb_admitted_release_and_hash_card_pair_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_release_and_conformance::{
    AdmitCompatibilityStatementParamsOverrides, AdmitDeploymentHashCardParamsOverrides,
    CompatibilitySuiteConformanceDepsOverrides, CompatibilitySuiteConformanceParamsOverrides,
    CompatibilitySuiteConformancePayloadOverrides,
    CompatibilitySuiteConformanceSuccessReturnOverrides, CompatibilitySuiteRegressionCaseOverrides,
    RelatedReleaseAndHashCardPairOverrides, ReleaseCompatibilitySetConstructorParamsOverrides,
    ReleaseCompatibilitySetReceiptParamsOverrides, ReleaseCompatibilitySetViewOverrides,
    build_admit_compatibility_statement_params, build_admit_deployment_hash_card_params,
    build_compatibility_suite_conformance_deps, build_compatibility_suite_conformance_params,
    build_compatibility_suite_conformance_payload,
    build_compatibility_suite_conformance_success_return,
    build_compatibility_suite_regression_case, build_related_release_and_hash_card_pair,
    build_release_compatibility_set_constructor_params, build_release_compatibility_set_product,
    build_release_compatibility_set_receipt_params, build_release_compatibility_set_view,
    mock_run_compatibility_suite_conformance,
};

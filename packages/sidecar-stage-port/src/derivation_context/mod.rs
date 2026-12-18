//! Domain-separated nonce-unique `DerivationContext` over 64-byte Merkle roots, registry-assigned `bytes64` deployment, compatibility-suite, and parameter-set identifiers, `GroupIndex`, and `PieceGeometry` across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`], [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`].
//!
//! This leaf family-port folder sits at the bottom of `sidecar-stage-port` with zero sibling, concrete, adapter, or process-boundary dependencies.
//! It owns `DerivationContext`, closed `DerivationContextForm` descriptors computable strictly from declarations and stage plan parameters, disjoint `128`-bit `(IV || block_counter)` nonce-uniqueness invariants, injective `1`-byte-versioned canonical derivation transcripts, and the concrete-independent four-slot transcript digest and extendable-output derivation entrypoint `derive_context_material`.
//! Every context binds 64-byte commitments from [`protocol_products::merkle_commitment`], registry-assigned `bytes64` deployment, compatibility-suite, and parameter-set identities from [`protocol_products::deployment_identity`], piece-group index and checked-overflow counter-extent geometry from [`protocol_products::piece_geometry`], and credential, wrapping-suite, authority-posture, and initialization-vector forms from [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//! Confidential, move-only single-use, and execution-fingerprint custody flows through [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], while concrete-independent raw `bytes64` digest and extendable-output (`XOF`) transcript evaluation dispatches through [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], and [`hashing_port::call`] with zero `SHAKE256` or concrete sponge pinning on the port.
//!
//! Requirements:
//! - `CR-05`
//! - `CR-11`
//! - `FF-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Width, transcript-ceiling, and domain-customization constants:
//!   - `DERIVATION_TRANSCRIPT_VERSION_TAG_BYTES` (`1`, leading `u8` `DerivationTranscriptVersion` discriminant prepended ahead of every canonical `DerivationContext` transcript without multi-byte endian ambiguity).
//!   - `AES_CTR_COUNTER_BLOCK_BYTES` (`16`, `128`-bit AES-256-CTR counter block width matching `AES_CTR_BLOCK_BYTES` from [`protocol_products::piece_geometry`], formed by disjoint bit-field concatenation of `PayloadCipherIv` bytes in the high bits and big-endian block counter bytes in the low bits without whole-block integer addition or carry into the IV field).
//!   - `MAX_DERIVATION_TRANSCRIPT_BYTES` (`512`, exact canonical transcript byte ceiling bounding `70`-byte `PublisherHierarchyRoot`, `134`-byte `AssetSetup`, `407`/`411`-byte `DeploymentGroupKey`, and `408`/`412`/`472`/`476`-byte `ParameterSetGroup` transcripts strictly below `MAX_HASHING_PUBLIC_INPUT_BYTES` from [`hashing_port::declaration`] and `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `MAX_CONTEXT_DIGEST_CALLER_BYTES` (`32_768`, `32 KiB` caller-context ceiling on `DerivationContext::keyed_digest` so the framed `[version_tag] + u32le(caller_len) + caller_context + u32le(transcript_len) + canonical_transcript_bytes` slice fits strictly within `MAX_DIGEST_CONTEXT_BYTE_LENGTH` (`65_536`) from [`boundary_wrappers::secret_wrapper`] and `MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH` (`65_535`) from [`boundary_wrappers::single_use_wrapper`] under checked integer arithmetic).
//!   - `DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.sidecar-stage.derivation-context.v1"`, non-empty `48`-byte `NIST SP 800-185` customization string within `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` (`256`) isolating `DerivationContext` keyed digests and execution input fingerprints).
//! - Closed version, tier, role, disjointness, and invariant-field identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` and `wire_code`/`wire_tag` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `u8` `wire_code` or `wire_tag` reserving `0_u8` so zero-initialized memory never aliases a valid discriminant):
//!   - `DerivationTranscriptVersion` (`V1`; `ALL`, `name` `"v1"`, `wire_tag` `1_u8`) identifying the additive canonical transcript framing version absorbed by `KMAC256`, `BLAKE3`, `InputFingerprint`, and `hashing-port` (`CR-11`).
//!   - `DerivationScopeTier` (`PublisherHierarchyRoot`, `AssetSetup`, `DeploymentGroupKey`, `ParameterSetGroup`; `ALL`, `name` `"publisher_hierarchy_root"` / `"asset_setup"` / `"deployment_group_key"` / `"parameter_set_group"`, `wire_code` `1_u8..=4_u8`) classifying the exact structural inputs each derivation role binds without placeholder sentinels or unused `Option` slots.
//!   - `DerivationRole` (`PublisherRoot`, `AssetSeed`, `IssuanceSecretSeed`, `ParameterSetPublicCoins`, `PublisherCapsuleCoins`, `PublisherPieceGroupKey`, `KemEncapsulation`, `SidecarKeyWrap`, `DualKemCombine`; `ALL`, `name`, `wire_code` `1_u8..=9_u8`):
//!     - Exposes `const fn domain_customization_tag(self) -> &'static [u8]` returning frozen protocol customization tags (`b"ct.publisher-root.v1"`, `b"ct.asset-seed.v1"`, `b"ct.publisher-issuance-secret.v1"`, `b"ct.publisher-parameter-set-public.v1"`, `b"ct.publisher-capsule-coins.v1"`, `b"ct.publisher-piece-group-key.v1"`, `b"ct.kem.encaps.v1"`, `b"ct.sidecar-wrap.v1"`, and `b"ct.dual-kem.v1"`, each non-empty and within `MAX_HASHING_DOMAIN_TAG_BYTES` (`256`) from [`hashing_port::declaration`]).
//!     - Exposes `const fn scope_tier(self) -> DerivationScopeTier`, `const fn requires_explicit_publisher_posture(self) -> bool` (`true` on `PublisherRoot`..=`PublisherPieceGroupKey` so First Finder escrow never runs a deterministic publisher hierarchy, `CR-05`, `FF-04`), `const fn requires_alternative_d_dual_form(self) -> bool` (`true` solely on `DualKemCombine`, `CR-11`), and `const fn binds_group_counter_span(self) -> bool` (`true` on `PublisherCapsuleCoins`, `PublisherPieceGroupKey`, `KemEncapsulation`, `SidecarKeyWrap`, and `DualKemCombine`).
//!   - `NonceDisjointnessClassification` (`DistinctDeployments`, `DisjointGroupCounterSpans`, `SeparatedRoleOrParameterSet`; `ALL`, `name`, `wire_code` `1_u8..=3_u8`) reporting why two validated `DerivationContext` instances preserve `(IV, counter)` and capsule-coin uniqueness.
//!   - `DeploymentInvariantField` (`CompatibilitySuite`, `AuthorityPosture`, `CredentialForm`, `CounterLayout`, `InitializationVector`, `Geometry`, `CommitmentScheme`, `CiphertextRoot`, `PlaintextCommitment`; `ALL`, `name`, `wire_code` `1_u8..=9_u8`) typing exact field attribution on per-deployment nonce-invariant or hash-card alignment conflicts without holding field names as text.
//! - Closed bounded form descriptor `DerivationContextForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, computable strictly from declarations and stage plan parameters with zero runtime payload values):
//!   - Variants:
//!     - `PublisherHierarchyRoot { credential_form: CredentialForm, suite_kdf: SuiteKdfIdentifier }`
//!     - `AssetSetup { role: DerivationRole, credential_form: CredentialForm, suite_kdf: SuiteKdfIdentifier }`
//!     - `DeploymentGroupKey { credential_form: CredentialForm, suite_kdf: SuiteKdfIdentifier, counter_layout: CounterLayout, deployment_commitment_scheme: CommitmentSchemeId, plaintext_disclosure_mode: PlaintextRootDisclosureMode }`
//!     - `ParameterSetGroup { role: DerivationRole, authority_posture: DeploymentAuthorityPosture, credential_form: CredentialForm, wrap_suite: SidecarWrapSuiteIdentifier, counter_layout: CounterLayout, deployment_commitment_scheme: CommitmentSchemeId, plaintext_disclosure_mode: PlaintextRootDisclosureMode }`
//!   - Projections and validation (`DerivationContextFormValidateReturn = Result<DerivationContextForm, DerivationContextError>`, `SidecarEntryFormProjectionReturn = Result<Option<SidecarEntryFormDescriptor>, DerivationContextError>`):
//!     - Exposes `const fn scope_tier(self) -> DerivationScopeTier`, `const fn role(self) -> DerivationRole`, `const fn authority_posture(self) -> DeploymentAuthorityPosture`, `const fn credential_form(self) -> CredentialForm`, `const fn capability_choice(self) -> AlgebraicCapabilityChoice`, `const fn identity_scope(self) -> IdentityScope`, `const fn suite_kdf(self) -> SuiteKdfIdentifier`, `const fn wrap_suite(self) -> Option<SidecarWrapSuiteIdentifier>`, `const fn counter_layout(self) -> Option<CounterLayout>`, `const fn deployment_commitment_scheme(self) -> Option<CommitmentSchemeId>`, and `const fn plaintext_disclosure_mode(self) -> Option<PlaintextRootDisclosureMode>`.
//!     - Exposes `const fn required_hashing_security_tier(self) -> HashingSecurityTier` (`PostQuantumCategory5` whenever `capability_choice().uses_lattice_algebra()` or `suite_kdf().is_option_h1_post_quantum_capable()`, and `Classical128` strictly on classical pairing suites paired with `Blake3Keyed` / `Blake3KeyedClassical`), `const fn piece_group_key_form(self) -> Option<PieceGroupKeyFormDescriptor>`, `const fn wrapped_piece_group_key_form(self) -> Option<WrappedPieceGroupKeyFormDescriptor>`, `sidecar_entry_form(self) -> SidecarEntryFormProjectionReturn`, and `validate(self) -> DerivationContextFormValidateReturn`.
//! - Disjoint `128`-bit counter-block value object, scope inputs/views, and `DerivationContext`:
//!   - `AesCtrCounterBlock128` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `counter_layout: CounterLayout`, `block_index: u64`, and `bytes: [u8; AES_CTR_COUNTER_BLOCK_BYTES]`, constructed exclusively via `AesCtrCounterBlock128::try_new(params: AesCtrCounterBlock128ConstructorParams) -> CounterBlock128Return` (`Result<AesCtrCounterBlock128, DerivationContextError>` over `AesCtrCounterBlock128ConstructorParams { pub initialization_vector: PayloadCipherIv, pub block_index: u64 }`), concatenating `8`-byte IV ‖ `8`-byte big-endian `u64` counter under `CounterLayout::SixtyFourIvSixtyFour` and `12`-byte IV ‖ `4`-byte big-endian `u32` counter (`u32::try_from(block_index)`) under `CounterLayout::NinetySixIvThirtyTwo` with zero carry across the IV/counter field boundary, and exposing `counter_layout`, `block_index`, and `as_bytes`.
//!   - `DerivationScopeParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, exposing `scope_tier(&self) -> DerivationScopeTier`) supplying already-owned boundary products from [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::compatibility_suite`] across all four `DerivationScopeTier` variants:
//!     - `PublisherHierarchyRoot { compatibility_suite_id: CompatibilitySuiteId }`
//!     - `AssetSetup { compatibility_suite_id: CompatibilitySuiteId, asset_root: MerkleRoot }`
//!     - `DeploymentGroupKey { compatibility_suite_id: CompatibilitySuiteId, asset_root: MerkleRoot, deployment_id: DeploymentId, ciphertext_root: MerkleRoot, plaintext_commitment: PlaintextRootCommitment, initialization_vector: PayloadCipherIv, piece_geometry: PieceGeometryProduct, accepted_geometry_form: PieceGeometryForm, group_index: GroupIndexProduct, accepted_group_index_form: GroupIndexForm }`
//!     - `ParameterSetGroup { compatibility_suite_id: CompatibilitySuiteId, parameter_set_digest: ParameterSetDigest, publisher_asset_root: Option<MerkleRoot>, deployment_id: DeploymentId, ciphertext_root: MerkleRoot, plaintext_commitment: PlaintextRootCommitment, initialization_vector: PayloadCipherIv, piece_geometry: PieceGeometryProduct, accepted_geometry_form: PieceGeometryForm, group_index: GroupIndexProduct, accepted_group_index_form: GroupIndexForm }`
//!   - `DerivationScopeView` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding the receipt-decoded `64`-byte identifier views, Option C1 commitments, validated `PieceGeometry`, `GroupIndex`, `GroupSpan`, and initial/terminal `AesCtrCounterBlock128` bounds across `PublisherHierarchyRoot`, `AssetSetup`, `DeploymentGroupKey`, and `ParameterSetGroup`, exposing `const fn scope_tier(&self) -> DerivationScopeTier`.
//!   - `DerivationContext` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding private `form: DerivationContextForm`, private `scope_view: DerivationScopeView`, and private `1`-byte `DerivationTranscriptVersion::V1`-prefixed injective `canonical_transcript: Vec<u8>` bounded by `MAX_DERIVATION_TRANSCRIPT_BYTES`, constructed exclusively via `DerivationContext::try_new(params: DerivationContextConstructorParams) -> DerivationContextTryNewReturn` (`Result<DerivationContext, DerivationContextError>` over `DerivationContextConstructorParams { pub form: DerivationContextForm, pub scope: DerivationScopeParams }`):
//!     - Read-only projections: `form`, `role`, `scope_tier`, `authority_posture`, `scope_view`, `compatibility_suite_id`, `deployment_id`, `parameter_set_digest`, `piece_geometry`, `group_index`, `group_span`, `initialization_vector`, `initial_counter_block`, `terminal_counter_block`, and `canonical_transcript_bytes(&self) -> &[u8]`.
//!     - Secret-safe fingerprinting: `keyed_digest(&self, params: ContextKeyedDigestParams<'_>) -> ContextKeyedDigestReturn` (`Result<KeyedDigest, DerivationContextError>` over `ContextKeyedDigestParams<'a> { pub secret: &'a SecretWrapper, pub digest_key: &'a [u8], pub caller_context: &'a [u8] }`, delegating to `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]) and `input_fingerprint(&self, params: ContextInputFingerprintParams<'_>) -> ContextInputFingerprintReturn` (`Result<InputFingerprint, DerivationContextError>` over `ContextInputFingerprintParams<'a> { pub digest_key: &'a [u8], pub secret_digests: &'a [KeyedDigest] }`, delegating to `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`]).
//!     - Nonce-uniqueness, hash-card, and single-use binding checks:
//!       - `verify_nonce_disjointness(&self, other: &DerivationContext) -> VerifyNonceDisjointnessReturn` (`Result<NonceDisjointnessClassification, DerivationContextError>`) refusing per-file/split-IV or deployment-parameter drift under a shared `DeploymentId` and refusing duplicate `(DeploymentId, GroupIndex, Option<ParameterSetDigest>, DerivationRole)` derivation slots.
//!       - `verify_hash_card_alignment(&self, params: VerifyHashCardAlignmentParams<'_>) -> VerifyHashCardAlignmentReturn` (`Result<DeploymentHashCardAlignmentReceipt, DerivationContextError>` over `VerifyHashCardAlignmentParams<'a> { pub accepted_hash_card_form: DeploymentHashCardFormDescriptor, pub hash_card: &'a DeploymentHashCardProduct, pub admitted_release_set: Option<&'a ReleaseCompatibilitySetProduct> }`, returning `DeploymentHashCardAlignmentReceipt { pub deployment_id: DeploymentId, pub compatibility_suite_id: CompatibilitySuiteId, pub live_sidecar_count: usize }`).
//!       - `verify_single_use_deployment_binding(&self, params: VerifySingleUseDeploymentBindingParams<'_>) -> VerifySingleUseDeploymentBindingReturn` (`Result<SingleUseDeploymentBindingReceipt, DerivationContextError>` over `VerifySingleUseDeploymentBindingParams<'a> { pub single_use_deployment_id: &'a SingleUseDeploymentId, pub single_use_initialization_vector: Option<&'a SingleUseWrapper> }`, borrow-inspecting registry-assigned `SingleUseDeploymentId` from [`protocol_products::deployment_identity`] and optional `PublicSingleUseMaterialKind::PayloadCipherIv` `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] without consuming single-use custody and returning `SingleUseDeploymentBindingReceipt { pub deployment_id_form: SingleUseFormDescriptor, pub initialization_vector_form: Option<SingleUseFormDescriptor> }`).
//! - Uniquely owned secret-free thread-safe error `DerivationContextError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error variants surfaced intact via `std::error::Error::source`: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `IdempotencyPrimitives(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, `PieceGeometry(PieceGeometryError)`, `MerkleCommitment(MerkleCommitmentError)`, `CredentialForms(CredentialFormsError)`, `CapsuleAndKeyForms(CapsuleAndKeyFormsError)`, and `CompatibilitySuite(CompatibilitySuiteError)`.
//!   - Tier and authority-posture variants: `FormScopeMismatch { expected_tier: DerivationScopeTier, actual_tier: DerivationScopeTier }`, `InvalidRoleForScopeTier { role: DerivationRole, tier: DerivationScopeTier }`, `PublisherLineageForbiddenUnderEscrow { role: DerivationRole, posture: DeploymentAuthorityPosture }`, `FirstFinderEscrowRequiresAssetScope { actual_scope: IdentityScope }`, and `FirstFinderEscrowRequiresPublicDisclosure { actual_mode: PlaintextRootDisclosureMode }`.
//!   - Algebraic-capability and Option H1 suite/form variants: `ConfidentialDisclosureRequiresLatticeCapability { disclosure_mode: PlaintextRootDisclosureMode, capability_choice: AlgebraicCapabilityChoice }`, `DisallowedSuiteKdfForCapability { suite_kdf: SuiteKdfIdentifier, capability_choice: AlgebraicCapabilityChoice }`, `DisallowedWrapSuiteForCredentialForm { wrap_suite: SidecarWrapSuiteIdentifier, credential_form: CredentialForm }`, `DisallowedCommitmentSchemeForCapability { scheme_id: CommitmentSchemeId, capability_choice: AlgebraicCapabilityChoice }`, and `DualKemRoleRequiresAlternativeDForm { actual_form: CredentialForm }`.
//!   - Option C1 root-scheme and publisher-asset-root variants: `PublisherAssetRootRequiresCtMerkle512 { actual_scheme_id: CommitmentSchemeId }`, `MissingPublisherAssetRootForCapsuleCoins`, `UnexpectedPublisherAssetRoot { role: DerivationRole }`, `CiphertextRootSchemeMismatch { expected_scheme_id: CommitmentSchemeId, actual_scheme_id: CommitmentSchemeId }`, and `AssetRootDisagreesWithPublicPlaintextCommitment`.
//!   - Geometry, transcript-framing, and `(IV, counter)` nonce-uniqueness variants: `CounterLayoutMismatch { expected_layout: CounterLayout, iv_layout: CounterLayout, geometry_layout: CounterLayout }`, `CounterBlockExceedsThirtyTwoBitLayout { block_index: u64 }`, `CallerContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `TranscriptLengthOverflow`, `NonDeploymentScopedContext { tier: DerivationScopeTier }`, `DeploymentNonceInvariantConflict { conflict_field: DeploymentInvariantField }`, `OverlappingGroupCounterSpans { left_group: GroupIndex, right_group: GroupIndex }`, and `DuplicateDerivationSlot { role: DerivationRole, group_index: Option<GroupIndex> }`.
//!   - Hash-card alignment and single-use deployment-binding variants: `HashCardDeploymentIdMismatch`, `HashCardBindingMismatch { mismatch_field: DeploymentInvariantField }`, `HashCardMissingParameterSetSidecar { parameter_set_digest: ParameterSetDigest }`, `SingleUseDeploymentIdMismatch`, `SingleUseIvMaterialKindMismatch { actual_kind: Option<PublicSingleUseMaterialKind> }`, and `SingleUseInitializationVectorMismatch`.
//! - Concrete-independent four-slot transcript digest and extendable-output derivation entrypoint `derive_context_material`:
//!   - Collaborators and parameters:
//!     - `DeriveContextMaterialDeps { pub hashing: HashingCallDeps }` (`Clone`, `Debug`, `Send + Sync + 'static`, omitting production `Default` and holding strictly `HashingCallDeps` from [`hashing_port::call`] over `HashingIdentifier` from [`hashing_port::declaration`] and `SharedHashingPort` / `IHashingPort` from [`hashing_port::port`] so `deps` holds only what `derive_context_material` calls).
//!     - `DerivationTranscriptRequest` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `PublicDigest64`, `PublicXofStream { output_byte_length: u32 }`, `SecretDigest64 { output_secret_form: SecretFormDescriptor }`, and `SecretXofMaterial { output_secret_form: SecretFormDescriptor }`, exposing `const fn requires_confidential_source(self) -> bool` and `const fn target_secret_form(self) -> Option<SecretFormDescriptor>`.
//!     - `DeriveContextMaterialParams { pub hashing_identifier: HashingIdentifier, pub expected_context_form: DerivationContextForm, pub request: DerivationTranscriptRequest }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - Move-only payload and confidential source custody:
//!     - `DerivationHashingSource` (move-only, omitting `Clone` and `Copy`, secret-free form-descriptor-only `Debug` and `Display`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) enumerating `TranscriptOnly`, `ConfidentialSeed(SecretWrapper)`, and `SingleUseInput(SingleUseWrapper)`, exposing `into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper>`.
//!     - `DeriveContextMaterialPayload { pub idempotency_key: StageIdempotencyKey, pub context: DerivationContext, pub source: DerivationHashingSource }` (move-only, omitting `Clone` and `Copy`, secret-free `Debug` and `Display`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), pairing issue-time `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] with `DerivationContext` and `DerivationHashingSource` and exposing `into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper>`.
//!   - Two-arm return flavors, error recovery, and signature aliases:
//!     - `DeriveContextMaterialSuccessReturn` (secret-free `Debug` and `Display`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` delegating `ConfidentialMaterial` to constant-time `SecretWrapper::eq`) enumerating `PublicDigest([u8; BYTES64_DIGEST_BYTE_LENGTH])`, `PublicStream(Vec<u8>)`, and `ConfidentialMaterial(SecretWrapper)`.
//!     - `DeriveContextMaterialFailureReason` (`Debug`, `Display`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!       - Context, confidentiality-policy, custody-class, and width-bound variants: `ContextValidation(DerivationContextError)`, `ContextFormMismatch { expected_form: DerivationContextForm, actual_form: DerivationContextForm }`, `PublicTranscriptCannotDeriveSecret` (`FF-04`, `CR-05`), `ConfidentialSourceRequiresSecretRequest`, `CustodyProtectedSecretOutputForbidden { material_kind: SecretMaterialKind }` (`CR-05`), `SecretDigestWidthMismatch { expected_bytes: usize, actual_bytes: usize }`, and `XofOutputLengthOutOfBounds { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`.
//!       - Hashing member-selection, security-tier, acceptance, declaration, and call variants: `UnselectedHashingMember { identifier: HashingIdentifier }`, `SecurityTierBelowContextRequirement { required_tier: HashingSecurityTier, member_tier: HashingSecurityTier }`, `HashingAcceptance(HashingCompositionRefusal)` from [`hashing_port::acceptance`], `HashingDeclaration(HashingDeclarationError)` from [`hashing_port::declaration`], and `HashingCall(HashingError)` from [`hashing_port::error`].
//!     - `DeriveContextMaterialError` (move-only, omitting `Clone` and `Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes) holding private `reason: Box<DeriveContextMaterialFailureReason>` and private `unconsumed_single_use_inputs: Vec<SingleUseWrapper>`, constructed via total `DeriveContextMaterialError::new(params: DeriveContextMaterialErrorConstructorParams) -> DeriveContextMaterialError` (total so pre-effect refusals move unconsumed `SingleUseWrapper`s directly into private error custody without fallible error-of-error recursion or panicking unwraps, comparing `unconsumed_single_use_inputs` by length and `SingleUseWrapper::form_descriptor` metadata in production and via constant-time `SingleUseWrapper::eq` under `#[cfg(any(test, feature = "test-support"))]`).
//!     - `DeriveContextMaterialError` exposes `reason(&self) -> &DeriveContextMaterialFailureReason`, `into_reason(self) -> DeriveContextMaterialFailureReason`, `hashing_disposition(&self) -> Option<HashingDisposition>`, `hashing_refusal_detail(&self) -> Option<&HashingRefusalDetail>`, `std::error::Error::source` preserving opaque member-source downcasting across `HashingError`, `unconsumed_single_use_inputs(&self) -> &[SingleUseWrapper]` (delegating `HashingCall(err)` to `HashingError::unconsumed_single_use_inputs`), and consuming `into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper>` (delegating `HashingCall(err)` to `HashingError::into_unconsumed_single_use_inputs`).
//!     - `DeriveContextMaterialErrorReturn = DeriveContextMaterialError`, `DeriveContextMaterialReturn = Result<DeriveContextMaterialSuccessReturn, DeriveContextMaterialErrorReturn>`, `DeriveContextMaterialFn = fn(&DeriveContextMaterialDeps, DeriveContextMaterialParams, DeriveContextMaterialPayload) -> DeriveContextMaterialReturn`, and `derive_context_material(deps: &DeriveContextMaterialDeps, params: DeriveContextMaterialParams, payload: DeriveContextMaterialPayload) -> DeriveContextMaterialReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`AesCtrCounterBlock128ConstructorParams`, `AesCtrCounterBlock128`, `DerivationContextConstructorParams`, `DerivationContext`, `ContextKeyedDigestParams` taking handed `secret`, `digest_key`, and `caller_context`, `ContextInputFingerprintParams` taking handed `digest_key` and `secret_digests`, `VerifyHashCardAlignmentParams` taking handed `hash_card` and `admitted_release_set`, `DeploymentHashCardAlignmentReceipt`, `VerifySingleUseDeploymentBindingParams` taking handed `single_use_deployment_id` and `single_use_initialization_vector`, `SingleUseDeploymentBindingReceipt`, `RelatedDisjointDerivationContextPair`, `DeriveContextMaterialDeps`, `DeriveContextMaterialParams`, `DeriveContextMaterialPayload`, `DeriveContextMaterialErrorConstructorParams`, and `DeriveContextMaterialError`), plus `mock_derive_context_material` implementing `DeriveContextMaterialFn`.
//!   - Multi-sample deterministic seeded `proptest` generators returning named `BoxedStrategy` aliases (`DerivationContextFormStrategy`, `DerivationContextStrategy`, `RelatedDisjointDerivationContextPairStrategy`: `arb_derivation_context_form`, `arb_derivation_context_for_form`, `arb_derivation_context`, and `arb_disjoint_derivation_context_pair`) covering every closed `DerivationContextForm`, `DerivationRole`, `DeploymentAuthorityPosture`, `CredentialForm` (`C12MpCat5Asset`..=`C12MpCat3Asset`), `SidecarWrapSuiteIdentifier`, `CounterLayout` (`SixtyFourIvSixtyFour` up to `u64::MAX` block counter and `NinetySixIvThirtyTwo` up to `u32::MAX` block counter), `CommitmentSchemeId`, and `PlaintextRootDisclosureMode`.
//!
//! Branches (`DerivationTranscriptVersion`, `DerivationScopeTier`, `DerivationRole`, `NonceDisjointnessClassification`, `DeploymentInvariantField`, `DerivationContextForm`, `DerivationTranscriptRequest`, and `DeriveContextMaterialParams` canonical `Ord`, `ALL`, `wire_code`, and `wire_tag` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `DerivationTranscriptVersion`, `DerivationScopeTier`, `DerivationRole`, `NonceDisjointnessClassification`, and `DeploymentInvariantField` is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized `DerivationContextForm`, `DerivationTranscriptRequest`, and `DeriveContextMaterialParams` instances are compared across declared variants and differing carried fields.
//!   Decision: derived `Ord` ranks every parameterless variant in strictly ascending `ALL` and `wire_code`/`wire_tag` order (`1_u8..=N_u8`, reserving `0_u8`) and orders parameterized closed-set enums and structs by declared variant discriminant then carried field order.
//!   Dependency: `Ord::cmp`, `DerivationTranscriptVersion::wire_tag`, `DerivationScopeTier::wire_code`, `DerivationRole::wire_code`, `NonceDisjointnessClassification::wire_code`, and `DeploymentInvariantField::wire_code`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice and wire sequence strictly ascending, `BTreeSet` iteration matching `ALL`, and parameterized variants strictly ordered across variants and fields.
//!
//! Branches (`DerivationTranscriptVersion`, `DerivationScopeTier`, `DerivationRole`, `NonceDisjointnessClassification`, and `DeploymentInvariantField` metadata accessors):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-DISCRIMINANT`: Condition: `self` is any closed variant of `DerivationTranscriptVersion`, `DerivationScopeTier`, `DerivationRole`, `NonceDisjointnessClassification`, or `DeploymentInvariantField` queried for `name`, `wire_tag`, or `wire_code`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` discriminant (`1_u8..=N_u8`, reserving `0_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling or nonzero `u8` discriminant.
//! - `BRANCH-ROLE-CUSTOMIZATION-AND-TIER-CLASSIFICATION`: Condition: `self` is any of the nine closed `DerivationRole` variants queried via `domain_customization_tag`, `scope_tier`, `requires_explicit_publisher_posture`, `requires_alternative_d_dual_form`, or `binds_group_counter_span`.
//!   Decision: exhaustive `match` maps each role onto its frozen non-empty customization tag (`b"ct.publisher-root.v1"` through `b"ct.dual-kem.v1"`), its owning `DerivationScopeTier`, `true` on `requires_explicit_publisher_posture` solely for `PublisherRoot`..=`PublisherPieceGroupKey`, `true` on `requires_alternative_d_dual_form` solely for `DualKemCombine`, and `true` on `binds_group_counter_span` solely for `PublisherCapsuleCoins`, `PublisherPieceGroupKey`, `KemEncapsulation`, `SidecarKeyWrap`, and `DualKemCombine`.
//!   Dependency: none.
//!   Outcome: returns the frozen `&'static [u8]` customization tag, `DerivationScopeTier`, or `bool` classification.
//!
//! Branches (`DerivationContextForm` projections and `sidecar_entry_form`):
//! - `BRANCH-FORM-METADATA-AND-SECURITY-TIER-PROJECTIONS`: Condition: any `DerivationContextForm` variant is queried for `scope_tier`, `role`, `authority_posture`, `credential_form`, `capability_choice`, `identity_scope`, `suite_kdf`, `wrap_suite`, `counter_layout`, `deployment_commitment_scheme`, `plaintext_disclosure_mode`, `required_hashing_security_tier`, `piece_group_key_form`, or `wrapped_piece_group_key_form`.
//!   Decision: exhaustive `match` projects each closed descriptor field, maps `SidecarWrapSuiteIdentifier::{Kmac256OptionH1, Blake3KeyedClassical}` onto `SuiteKdfIdentifier::{Kmac256, Blake3Keyed}`, selects `HashingSecurityTier::PostQuantumCategory5` whenever `capability_choice().uses_lattice_algebra()` or `suite_kdf().is_option_h1_post_quantum_capable()` (and `Classical128` strictly on classical pairing suites with `Blake3Keyed`), and resolves `PieceGroupKeyFormDescriptor` and `WrappedPieceGroupKeyFormDescriptor` on group-scoped tiers.
//!   Dependency: `CredentialForm::capability_choice` and `CredentialForm::identity_scope` from [`protocol_products::credential_forms`], `AlgebraicCapabilityChoice::uses_lattice_algebra`, `SuiteKdfIdentifier::is_option_h1_post_quantum_capable` from [`protocol_products::compatibility_suite`], and `PieceGroupKeyFormDescriptor::from_counter_layout` plus `WrappedPieceGroupKeyFormDescriptor::resolve` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns the projected closed identifier, `Option` descriptor, or `HashingSecurityTier`.
//! - `BRANCH-FORM-SIDECAR-ENTRY-PROJECTION-ADMITTED`: Condition: `self.sidecar_entry_form()` is called on `PublisherHierarchyRoot`, `AssetSetup`, or `DeploymentGroupKey` (yielding `None`), or on `ParameterSetGroup { credential_form, wrap_suite, .. }` where `SidecarEntryFormDescriptor::resolve(credential_form, wrap_suite)` succeeds.
//!   Decision: returns `Ok(None)` on non-parameter-set tiers and delegates `ParameterSetGroup` to `SidecarEntryFormDescriptor::resolve`.
//!   Dependency: `SidecarEntryFormDescriptor::resolve` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(None)` or `Ok(Some(SidecarEntryFormDescriptor))`.
//! - `BRANCH-FORM-SIDECAR-ENTRY-PROJECTION-REFUSED`: Condition: `self.sidecar_entry_form()` is called on `ParameterSetGroup { credential_form, wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical, .. }` where `credential_form` uses lattice algebra (`C12MpCat5Asset`, `C12MpCat3Asset`, or `AlternativeDDualEntitlement`).
//!   Decision: delegates to `SidecarEntryFormDescriptor::resolve` and surfaces the `CapsuleAndKeyFormsError` refusal intact.
//!   Dependency: `SidecarEntryFormDescriptor::resolve` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(DerivationContextError::CapsuleAndKeyForms(error))`.
//!
//! Branches (`DerivationContextForm::validate`):
//! - `BRANCH-FORM-VALIDATE-ROLE-TIER-MISMATCH`: Condition: `self` is `AssetSetup { role, .. }` where `role.scope_tier() != DerivationScopeTier::AssetSetup` or `ParameterSetGroup { role, .. }` where `role.scope_tier() != DerivationScopeTier::ParameterSetGroup`.
//!   Decision: compares `role.scope_tier()` against `self.scope_tier()` ahead of posture and suite checks.
//!   Dependency: `DerivationRole::scope_tier`.
//!   Outcome: returns `Err(DerivationContextError::InvalidRoleForScopeTier { role, tier: self.scope_tier() })`.
//! - `BRANCH-FORM-VALIDATE-ESCROW-LINEAGE-SCOPE-OR-DISCLOSURE-REFUSAL`: Condition: `role.scope_tier() == self.scope_tier()`, `self.authority_posture() == DeploymentAuthorityPosture::FirstFinderEscrow`, and either `self.role().requires_explicit_publisher_posture()` (`PublisherCapsuleCoins`), `self.identity_scope() != IdentityScope::Asset`, or `self.plaintext_disclosure_mode() != Some(PlaintextRootDisclosureMode::Public)`.
//!   Decision: enforces that First Finder escrow never runs a deterministic publisher derivation hierarchy (`CR-05`, `FF-04`), uses asset-scoped credential KEMs, and discloses a `Public` universal `CT-MERKLE-512-4K-V1` `asset_root`.
//!   Dependency: `DerivationRole::requires_explicit_publisher_posture` and `CredentialForm::identity_scope` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(DerivationContextError::PublisherLineageForbiddenUnderEscrow { role, posture })`, `Err(DerivationContextError::FirstFinderEscrowRequiresAssetScope { actual_scope })`, or `Err(DerivationContextError::FirstFinderEscrowRequiresPublicDisclosure { actual_mode })`.
//! - `BRANCH-FORM-VALIDATE-CONFIDENTIAL-OR-OPTION-H1-CAPABILITY-REFUSAL`: Condition: tier and escrow rules hold, and either `plaintext_disclosure_mode` is `Some(Keyed | Absent)` with `!self.capability_choice().uses_lattice_algebra()`, `!self.suite_kdf().admits_capability_choice(self.capability_choice())`, `wrap_suite` is `Some(ws)` with `!ws.admits_credential_form(self.credential_form())`, or `deployment_commitment_scheme` is `Some(CommitmentSchemeId::Blake3Bao1k)` with `self.capability_choice().uses_lattice_algebra()`.
//!   Decision: enforces post-quantum lattice capability on confidential disclosure modes and enforces Option H1 (`KMAC256` + `CT-MERKLE-512-4K-V1`) across all lattice and hybrid suites while restricting `Blake3Keyed` / `Blake3KeyedClassical` / `Blake3Bao1k` strictly to classical pairing launch suites (`CR-11`).
//!   Dependency: `AlgebraicCapabilityChoice::uses_lattice_algebra` from [`protocol_products::credential_forms`], `SuiteKdfIdentifier::admits_capability_choice` from [`protocol_products::compatibility_suite`], and `SidecarWrapSuiteIdentifier::admits_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(DerivationContextError::ConfidentialDisclosureRequiresLatticeCapability { .. })`, `Err(DerivationContextError::DisallowedSuiteKdfForCapability { .. })`, `Err(DerivationContextError::DisallowedWrapSuiteForCredentialForm { .. })`, or `Err(DerivationContextError::DisallowedCommitmentSchemeForCapability { .. })`.
//! - `BRANCH-FORM-VALIDATE-DUAL-KEM-CREDENTIAL-FORM-REFUSAL`: Condition: tier, posture, disclosure, and Option H1 capability rules hold, `self.role().requires_alternative_d_dual_form()` (`DualKemCombine`), and `self.credential_form() != CredentialForm::AlternativeDDualEntitlement`.
//!   Decision: restricts `ct.dual-kem.v1` dual-PRF combining strictly to `CredentialForm::AlternativeDDualEntitlement` (`CR-11`).
//!   Dependency: `DerivationRole::requires_alternative_d_dual_form`.
//!   Outcome: returns `Err(DerivationContextError::DualKemRoleRequiresAlternativeDForm { actual_form: self.credential_form() })`.
//! - `BRANCH-FORM-VALIDATE-ADMITTED`: Condition: `self` satisfies role-to-tier alignment, First Finder escrow vs explicit publisher posture rules, Option H1 KDF/wrap-suite/commitment-scheme capability bounds, and `DualKemCombine` form matching.
//!   Decision: admits the closed `DerivationContextForm` descriptor.
//!   Dependency: `DerivationRole::scope_tier`, `SuiteKdfIdentifier::admits_capability_choice`, and `SidecarWrapSuiteIdentifier::admits_credential_form`.
//!   Outcome: returns `Ok(self)`.
//!
//! Branches (`AesCtrCounterBlock128::try_new`, `counter_layout`, `block_index`, and `as_bytes`):
//! - `BRANCH-COUNTER-BLOCK-THIRTY-TWO-BIT-OVERFLOW`: Condition: `params.initialization_vector.counter_layout() == CounterLayout::NinetySixIvThirtyTwo` and `u32::try_from(params.block_index)` fails (`params.block_index > u64::from(u32::MAX)`).
//!   Decision: refuses block indices exceeding `32`-bit counter capacity rather than wrapping or carrying into the `96`-bit IV field.
//!   Dependency: `PayloadCipherIv::counter_layout` from [`protocol_products::compatibility_suite`] and `u32::try_from`.
//!   Outcome: returns `Err(DerivationContextError::CounterBlockExceedsThirtyTwoBitLayout { block_index: params.block_index })`.
//! - `BRANCH-COUNTER-BLOCK-VALID-AND-PROJECTIONS`: Condition: `params.initialization_vector.counter_layout()` is `CounterLayout::SixtyFourIvSixtyFour` (`8`-byte IV ‖ `u64` big-endian counter) or `CounterLayout::NinetySixIvThirtyTwo` with `params.block_index <= u64::from(u32::MAX)` (`12`-byte IV ‖ `u32` big-endian counter), or `&AesCtrCounterBlock128` is queried for `counter_layout`, `block_index`, or `as_bytes`.
//!   Decision: writes IV bytes into the high field and big-endian counter bytes into the low field by disjoint slice copy without whole-128-bit integer addition (`CR-05`, `FF-04`), or reads stored fields without allocation.
//!   Dependency: `PayloadCipherIv::counter_layout`, `PayloadCipherIv::as_bytes`, and `u32::try_from`.
//!   Outcome: returns `Ok(AesCtrCounterBlock128)` or the projected `CounterLayout`, `u64`, or `&[u8; AES_CTR_COUNTER_BLOCK_BYTES]`.
//!
//! Branches (`DerivationContext::try_new`):
//! - `BRANCH-CONTEXT-TRY-NEW-FORM-OR-TIER-REFUSAL`: Condition: `params.form.validate()` returns `Err(error)`, or `params.scope`'s `DerivationScopeTier` differs from `params.form.scope_tier()`.
//!   Decision: validates `params.form` first and refuses mismatched `(form, scope)` tiers ahead of boundary product receipt decoding.
//!   Dependency: `DerivationContextForm::validate` and `DerivationContextForm::scope_tier`.
//!   Outcome: propagates `Err(error)` or returns `Err(DerivationContextError::FormScopeMismatch { expected_tier: params.form.scope_tier(), actual_tier })`.
//! - `BRANCH-CONTEXT-TRY-NEW-PRODUCT-RECEIPT-REFUSAL`: Condition: `params.form` and tier align, and receipt decoding fails on `compatibility_suite_id`, `deployment_id`, `parameter_set_digest`, `piece_geometry` (under `accepted_geometry_form`), or `group_index` (under `accepted_group_index_form`).
//!   Decision: validates every boundary product through its owning receipt decoder (`CR-05`, `FF-04`).
//!   Dependency: `CompatibilitySuiteId::decode_receipt`, `DeploymentId::decode_receipt`, and `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], and `PieceGeometryProduct::decode_receipt` plus `GroupIndexProduct::decode_receipt` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(DerivationContextError::DeploymentIdentity(error))` or `Err(DerivationContextError::PieceGeometry(error))`.
//! - `BRANCH-CONTEXT-TRY-NEW-OPTION-C1-OR-ROOT-SCHEME-REFUSAL`: Condition: boundary product receipts decode, and either `asset_root` (`AssetSetup`, `DeploymentGroupKey`, or `Some(asset_root)` on `ParameterSetGroup`) has `scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1`, `ParameterSetGroup` under `DerivationRole::PublisherCapsuleCoins` passes `publisher_asset_root: None` or under another `ParameterSetGroup` role passes `publisher_asset_root: Some(_)`, `ciphertext_root.scheme_id() != deployment_commitment_scheme`, `plaintext_commitment.disclosure_mode() != plaintext_disclosure_mode`, `PlaintextRootCommitment::try_new` rejects `(plaintext_disclosure_mode, deployment_commitment_scheme, wire_root_bytes)`, or a present `asset_root` differs from `plaintext_commitment.root()` under `PlaintextRootDisclosureMode::Public`.
//!   Decision: enforces universal `64`-byte `CT-MERKLE-512-4K-V1` `asset_root` binding on publisher derivations and `Public` disclosure alongside decoupled per-deployment `deployment_commitment_scheme` `ciphertext_root` conformance (Option C1, `CR-05`, `CR-11`, `FF-04`).
//!   Dependency: `MerkleRoot::scheme_id`, `PlaintextRootCommitment::disclosure_mode`, `PlaintextRootCommitment::root`, `PlaintextRootCommitment::wire_root_bytes`, and `PlaintextRootCommitment::try_new` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(DerivationContextError)` (`PublisherAssetRootRequiresCtMerkle512`, `MissingPublisherAssetRootForCapsuleCoins`, `UnexpectedPublisherAssetRoot`, `CiphertextRootSchemeMismatch`, `MerkleCommitment`, or `AssetRootDisagreesWithPublicPlaintextCommitment`).
//! - `BRANCH-CONTEXT-TRY-NEW-COUNTER-LAYOUT-OR-GROUP-SPAN-REFUSAL`: Condition: on `DeploymentGroupKey` or `ParameterSetGroup`, either `initialization_vector.counter_layout() != counter_layout`, `decoded_geometry.counter_layout() != counter_layout`, `decoded_geometry.resolve_group(ResolveGroupSpanParams { group_index })` fails (including `0`-byte `group_count == 0` extents and out-of-range `group_index >= group_count`), or `AesCtrCounterBlock128::try_new` rejects `starting_block_index` or `ending_block_index`.
//!   Decision: enforces uniform `CounterLayout` across form, IV, and geometry and resolves non-empty checked-overflow `GroupSpan` and disjoint `128`-bit initial/terminal `(IV || block_counter)` bounds (`CR-05`, `FF-04`).
//!   Dependency: `PayloadCipherIv::counter_layout` from [`protocol_products::compatibility_suite`], `PieceGeometry::counter_layout` and `PieceGeometry::resolve_group` from [`protocol_products::piece_geometry`], and `AesCtrCounterBlock128::try_new`.
//!   Outcome: returns `Err(DerivationContextError::CounterLayoutMismatch { .. })`, `Err(DerivationContextError::PieceGeometry(error))`, or `Err(DerivationContextError::CounterBlockExceedsThirtyTwoBitLayout { .. })`.
//! - `BRANCH-CONTEXT-TRY-NEW-VALID`: Condition: `params.form` and `params.scope` pass form validation, receipt decoding, Option C1 root-scheme checks, counter-layout alignment, and in-range `GroupSpan` / `AesCtrCounterBlock128` construction across any of the four `DerivationScopeTier` variants.
//!   Decision: encodes the injective `DerivationTranscriptVersion::V1`-headed canonical transcript bounded within `MAX_DERIVATION_TRANSCRIPT_BYTES` using checked `usize::checked_add` and `u8::try_from` length framing and stores private `form`, `scope_view`, and `canonical_transcript`.
//!   Dependency: `DerivationTranscriptVersion::wire_tag`, `DerivationScopeTier::wire_code`, `DerivationRole::wire_code`, `AesCtrCounterBlock128::try_new`, `usize::checked_add`, and `u8::try_from`.
//!   Outcome: returns `Ok(DerivationContext)`.
//!
//! Branches (`DerivationContext` and `DerivationScopeView` read-only projections and `canonical_transcript_bytes`):
//! - `BRANCH-CONTEXT-INSPECT-PROJECTIONS`: Condition: `&DerivationContext` (across `PublisherHierarchyRoot`, `AssetSetup`, `DeploymentGroupKey`, or `ParameterSetGroup`) is queried for `form`, `role`, `scope_tier`, `authority_posture`, `scope_view` (`DerivationScopeView::scope_tier`), `compatibility_suite_id`, `deployment_id`, `parameter_set_digest`, `piece_geometry`, `group_index`, `group_span`, `initialization_vector`, `initial_counter_block`, `terminal_counter_block`, or `canonical_transcript_bytes`.
//!   Decision: borrows or copies the validated private fields in place without heap allocation, returning `Some(...)` on tiers carrying deployment, parameter-set, or group-counter fields and `None` on tiers where those fields are absent.
//!   Dependency: `DerivationContextForm::role`, `DerivationContextForm::scope_tier`, and `DerivationContextForm::authority_posture`.
//!   Outcome: returns the exact projected closed identifier, borrowed reference, `Option` value, or non-empty `&[u8]` canonical `V1` transcript slice.
//!
//! Branches (`DerivationContext::keyed_digest` and `DerivationContext::input_fingerprint`):
//! - `BRANCH-CONTEXT-KEYED-DIGEST-CALLER-BOUNDS-REFUSAL`: Condition: `params.caller_context.len() > MAX_CONTEXT_DIGEST_CALLER_BYTES` (`32_768`), or checked transcript sizing / `u32::try_from` fails.
//!   Decision: rejects oversized caller context ahead of sponge framing.
//!   Dependency: `usize::checked_add` and `u32::try_from`.
//!   Outcome: returns `Err(DerivationContextError::CallerContextExceedsMaximum { actual_bytes: params.caller_context.len(), max_bytes: MAX_CONTEXT_DIGEST_CALLER_BYTES })` or `Err(DerivationContextError::TranscriptLengthOverflow)`.
//! - `BRANCH-CONTEXT-KEYED-DIGEST-DELEGATION`: Condition: `params.caller_context.len() <= MAX_CONTEXT_DIGEST_CALLER_BYTES`.
//!   Decision: frames `[DerivationTranscriptVersion::V1.wire_tag(), self.scope_tier().wire_code(), self.role().wire_code()]`, `u32::try_from(params.caller_context.len()).to_le_bytes()`, `params.caller_context`, `u32::try_from(self.canonical_transcript.len()).to_le_bytes()`, and `&self.canonical_transcript` via checked arithmetic and delegates to `params.secret.keyed_digest` under `DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION`.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `usize::checked_add`, and `u32::try_from`.
//!   Outcome: returns `Ok(KeyedDigest)` or `Err(DerivationContextError::SecretWrapper(error))` unchanged.
//! - `BRANCH-CONTEXT-INPUT-FINGERPRINT-DELEGATION`: Condition: `self.input_fingerprint(params)` is invoked over `params.digest_key` and `params.secret_digests`.
//!   Decision: delegates `&self.canonical_transcript` and `params.secret_digests` to `InputFingerprint::from_components` under `DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION` without exposing raw secret bytes.
//!   Dependency: `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)` or `Err(DerivationContextError::IdempotencyPrimitives(error))` unchanged.
//!
//! Branches (`DerivationContext::verify_nonce_disjointness`):
//! - `BRANCH-NONCE-DISJOINTNESS-NON-DEPLOYMENT-TIER-REFUSAL`: Condition: `self.scope_tier()` or `other.scope_tier()` is `PublisherHierarchyRoot` or `AssetSetup`.
//!   Decision: refuses deployment `(IV, counter)` disjointness comparison on contexts carrying zero deployment IV or block-counter span.
//!   Dependency: `DerivationContext::scope_tier`.
//!   Outcome: returns `Err(DerivationContextError::NonDeploymentScopedContext { tier })`.
//! - `BRANCH-NONCE-DISJOINTNESS-DISTINCT-DEPLOYMENTS`: Condition: both `self` and `other` are deployment-scoped (`DeploymentGroupKey` or `ParameterSetGroup`) and their decoded `64`-byte `deployment_id` values differ.
//!   Decision: classifies distinct registry-assigned `deployment_id` allocations as key-isolated deployments (`FF-04`, `CR-05`).
//!   Dependency: none.
//!   Outcome: returns `Ok(NonceDisjointnessClassification::DistinctDeployments)`.
//! - `BRANCH-NONCE-DISJOINTNESS-SAME-DEPLOYMENT-INVARIANT-CONFLICT`: Condition: `self` and `other` share the same `64`-byte `deployment_id`, and any deployment-fixed property differs (`compatibility_suite_id`, `authority_posture`, `credential_form`, `counter_layout`, `initialization_vector`, `piece_geometry`, `deployment_commitment_scheme`, `ciphertext_root`, or `plaintext_commitment`).
//!   Decision: fails closed naming the first conflicting `DeploymentInvariantField`, preventing per-file IVs, derived second IVs, or altered geometry/commitments under one `deployment_id` (`CR-05`, `FF-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(DerivationContextError::DeploymentNonceInvariantConflict { conflict_field })`.
//! - `BRANCH-NONCE-DISJOINTNESS-DISJOINT-GROUPS`: Condition: `self` and `other` share the same `deployment_id` and identical deployment-fixed properties, and `self.group_index() != other.group_index()`.
//!   Decision: checks non-overlapping `GroupSpan` block-counter windows (`self_end < other_start || other_end < self_start`), returning `OverlappingGroupCounterSpans` if violated and `DisjointGroupCounterSpans` when strictly non-overlapping.
//!   Dependency: none.
//!   Outcome: returns `Ok(NonceDisjointnessClassification::DisjointGroupCounterSpans)` (or `Err(DerivationContextError::OverlappingGroupCounterSpans { .. })` on overlapping counter windows).
//! - `BRANCH-NONCE-DISJOINTNESS-DUPLICATE-OR-SEPARATED-SLOT`: Condition: `self` and `other` share the same `deployment_id`, identical deployment-fixed properties, and the same `group_index`.
//!   Decision: refuses identical `(role, parameter_set_digest)` slots with `DuplicateDerivationSlot` so capsule randomness or piece-group key slots are never duplicated, and classifies distinct roles or distinct coexisting `ParameterSetDigest`s as `SeparatedRoleOrParameterSet` (`CR-05`, `CR-11`).
//!   Dependency: none.
//!   Outcome: returns `Ok(NonceDisjointnessClassification::SeparatedRoleOrParameterSet)` or `Err(DerivationContextError::DuplicateDerivationSlot { role: self.role(), group_index: self.group_index() })`.
//!
//! Branches (`DerivationContext::verify_hash_card_alignment` and `DerivationContext::verify_single_use_deployment_binding`):
//! - `BRANCH-HASH-CARD-ALIGNMENT-REFUSAL`: Condition: `self` is non-deployment-scoped, `params.hash_card.decode_receipt` fails (including `admitted_release_set` rejection when supplied), any deployment-fixed field on `self` disagrees with the decoded `DeploymentHashCardView`, or `self` is `ParameterSetGroup` whose `parameter_set_digest` is absent from `live_sidecars`.
//!   Decision: decodes `params.hash_card` and checks every deployment-fixed field plus live parameter-set sidecar membership before any sidecar or credential operation (`FF-04`).
//!   Dependency: `DeploymentHashCardProduct::decode_receipt` and `CompatibilityStatementProduct::decode_receipt` from [`protocol_products::compatibility_suite`], and `PieceGeometryProduct::decode_receipt` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(DerivationContextError)` (`NonDeploymentScopedContext`, `CompatibilitySuite`, `DeploymentIdentity`, `PieceGeometry`, `HashCardDeploymentIdMismatch`, `HashCardBindingMismatch`, or `HashCardMissingParameterSetSidecar`).
//! - `BRANCH-HASH-CARD-ALIGNMENT-VALID`: Condition: `self` is deployment-scoped, `params.hash_card` passes receipt decoding (and optional release-set admission), every deployment-fixed field matches `DeploymentHashCardView`, and any `ParameterSetGroup` `parameter_set_digest` is present in `live_sidecars`.
//!   Decision: emits `DeploymentHashCardAlignmentReceipt` confirming exact hash-card alignment.
//!   Dependency: `DeploymentHashCardProduct::decode_receipt` and `CompatibilityStatementProduct::decode_receipt` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Ok(DeploymentHashCardAlignmentReceipt)`.
//! - `BRANCH-SINGLE-USE-BINDING-REFUSAL`: Condition: `self` is non-deployment-scoped, borrow-decoding `params.single_use_deployment_id` fails or disagrees with `self`'s `deployment_id`, or `params.single_use_initialization_vector` is `Some(iv_wrapper)` whose `public_material_kind()` is not `Some(PublicSingleUseMaterialKind::PayloadCipherIv)`, whose `inspect_for_receipt` fails, or whose `PayloadCipherIv::try_new` fails or disagrees with `self.initialization_vector()`.
//!   Decision: borrow-inspects both single-use handles without calling `commit` so single-use custody stays unconsumed on refusal (`FF-04`, `CR-05`).
//!   Dependency: `SingleUseDeploymentId::decode_receipt` from [`protocol_products::deployment_identity`], `SingleUseWrapper::form_descriptor` and `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], and `PayloadCipherIv::try_new` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(DerivationContextError)` (`NonDeploymentScopedContext`, `DeploymentIdentity`, `SingleUseDeploymentIdMismatch`, `SingleUseIvMaterialKindMismatch`, `SingleUseWrapper`, `CompatibilitySuite`, or `SingleUseInitializationVectorMismatch`).
//! - `BRANCH-SINGLE-USE-BINDING-VALID`: Condition: `self` is deployment-scoped, borrow-decoded `params.single_use_deployment_id` matches `self`'s `deployment_id` bit-for-bit, and any supplied `params.single_use_initialization_vector` carries `PublicSingleUseMaterialKind::PayloadCipherIv` and borrow-decodes to `self.initialization_vector()`.
//!   Decision: records both single-use form descriptors without consuming either wrapper.
//!   Dependency: `SingleUseDeploymentId::decode_receipt`, `SingleUseDeploymentId::single_use_form_descriptor`, `SingleUseWrapper::inspect_for_receipt`, and `PayloadCipherIv::try_new`.
//!   Outcome: returns `Ok(SingleUseDeploymentBindingReceipt)`.
//!
//! Branches (`DerivationTranscriptRequest`, `DerivationHashingSource`, `DeriveContextMaterialPayload`, `DeriveContextMaterialSuccessReturn`, and `DeriveContextMaterialError` projections, secret-free diagnostics, and single-use recovery):
//! - `BRANCH-REQUEST-AND-SOURCE-CUSTODY-PROJECTIONS`: Condition: `DerivationTranscriptRequest` is queried via `requires_confidential_source` or `target_secret_form`, or `DerivationHashingSource` / `DeriveContextMaterialPayload` is consumed via `into_unconsumed_single_use_wrappers`.
//!   Decision: exhaustive `match` classifies `SecretDigest64` and `SecretXofMaterial` as requiring a confidential source (`Some(output_secret_form)`) and `PublicDigest64` / `PublicXofStream` as public (`None`), and extracts `vec![wrapper]` on `SingleUseInput(wrapper)` or `Vec::new()` on `TranscriptOnly` and `ConfidentialSeed`.
//!   Dependency: none.
//!   Outcome: returns the projected `bool`, `Option<SecretFormDescriptor>`, or `Vec<SingleUseWrapper>`.
//! - `BRANCH-DERIVE-ERROR-NEW-INSPECTION-AND-RECOVERY`: Condition: `DeriveContextMaterialError::new` constructs an error, `&DeriveContextMaterialError` is inspected via `reason`, `hashing_disposition`, `hashing_refusal_detail`, `std::error::Error::source`, or `unconsumed_single_use_inputs`, `DeriveContextMaterialError` is consumed via `into_reason` or `into_unconsumed_single_use_inputs`, or `DerivationHashingSource`, `DeriveContextMaterialPayload`, `DeriveContextMaterialSuccessReturn`, or `DeriveContextMaterialError` is formatted via `Debug` or `Display`.
//!   Decision: stores or extracts `reason` and moved `Vec<SingleUseWrapper>` (delegating `unconsumed_single_use_inputs` and `into_unconsumed_single_use_inputs` on `HashingCall(err)` directly to `HashingError` so `!Clone` `SingleUseWrapper` custody remains intact alongside `HashingError`), projects `HashingDisposition` and `HashingRefusalDetail` from [`hashing_port::error`] on `HashingCall`, delegates `Error::source` to the carried inner error preserving opaque member-source downcasting, and formats closed form descriptors alone without reading or emitting raw secret bytes.
//!   Dependency: `HashingError::disposition`, `HashingError::refusal_detail`, `HashingError::unconsumed_single_use_inputs`, `HashingError::into_unconsumed_single_use_inputs`, `SecretWrapper::fmt`, and `SingleUseWrapper::fmt`.
//!   Outcome: returns the constructed `DeriveContextMaterialError`, borrowed or moved fields, inner error source, or secret-free `std::fmt::Result`.
//!
//! Branches (`derive_context_material`):
//! - `BRANCH-DERIVE-CONTEXT-FORM-OR-SOURCE-POLICY-REFUSAL`: Condition: `params.expected_context_form.validate()` fails, `payload.context.form() != params.expected_context_form`, `params.request.requires_confidential_source()` with `payload.source` equal to `DerivationHashingSource::TranscriptOnly`, `!params.request.requires_confidential_source()` with `payload.source` equal to `ConfidentialSeed` or `SingleUseInput`, `output_secret_form.custody_class() == SecretCustodyClass::CustodyProtected`, `SecretDigest64` declares `declared_byte_length() != BYTES64_DIGEST_BYTE_LENGTH`, or `PublicXofStream` / `SecretXofMaterial` requests an output byte length outside `1..=MAX_HASHING_XOF_OUTPUT_BYTES` / `1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`.
//!   Decision: refuses form mismatches, derivation of any secret from public transcript material alone (`FF-04`, `CR-05`), public emission from confidential sources, persistent `CustodyProtected` classification on derived material (`CR-05`), or out-of-bounds digest/XOF widths before touching `IHashingPort`, moving any `SingleUseWrapper` from `payload` into `DeriveContextMaterialError`.
//!   Dependency: `DerivationContextForm::validate`, `DerivationContext::form`, `SecretFormDescriptor::custody_class` and `SecretFormDescriptor::declared_byte_length` from [`boundary_wrappers::secret_wrapper`], `DeriveContextMaterialPayload::into_unconsumed_single_use_wrappers`, and `DeriveContextMaterialError::new`.
//!   Outcome: returns `Err(DeriveContextMaterialError)` carrying `ContextValidation`, `ContextFormMismatch`, `PublicTranscriptCannotDeriveSecret`, `ConfidentialSourceRequiresSecretRequest`, `CustodyProtectedSecretOutputForbidden`, `SecretDigestWidthMismatch`, or `XofOutputLengthOutOfBounds` with all unconsumed `SingleUseWrapper` inputs preserved by move.
//! - `BRANCH-DERIVE-MEMBER-SELECTION-TIER-OR-ACCEPTANCE-REFUSAL`: Condition: policy and width checks pass, and `deps.hashing.members.get(&params.hashing_identifier)` returns `None` (or a member whose `declaration.identifier() != params.hashing_identifier`), `params.expected_context_form.required_hashing_security_tier() == HashingSecurityTier::PostQuantumCategory5` while `member.declaration.security_tier() != HashingSecurityTier::PostQuantumCategory5`, `HashingDomainTag::try_new` rejects the customization tag, or pre-encode `accept_hashing_forms` returns `Err(composition_refusal)`.
//!   Decision: verifies member registration, Option H1 Category 5 security-tier floor (`CR-11`), and `accept_hashing_forms` form admission ahead of moving any `SingleUseWrapper` into `HashingSingleUseInputProduct`, preserving `payload`'s unconsumed `SingleUseWrapper` inputs by move on refusal.
//!   Dependency: `HashingMemberDeclaration::identifier`, `HashingMemberDeclaration::security_tier`, and `HashingDomainTag::try_new` from [`hashing_port::declaration`], `accept_hashing_forms` from [`hashing_port::acceptance`], and `DeriveContextMaterialError::new`.
//!   Outcome: returns `Err(DeriveContextMaterialError)` (`UnselectedHashingMember`, `SecurityTierBelowContextRequirement`, `HashingDeclaration`, or `HashingAcceptance`) with all unconsumed `SingleUseWrapper` inputs preserved by move.
//! - `BRANCH-DERIVE-INPUT-ENCODE-OR-HASHING-CALL-REFUSAL`: Condition: member selection, security tier, and `accept_hashing_forms` succeed, and either `HashingByteInputProduct::try_new`, `HashingSecretInputProduct::try_new`, or `HashingSingleUseInputProduct::try_new` fails (recovering `into_unconsumed_input` from `HashingSingleUseEncodeError`), or `call_hashing` over `HashingPortPayload { idempotency_key: payload.idempotency_key, envelope: HashingInvocationEnvelope::Fresh(hashing_input) }` returns `Err(hashing_error)`.
//!   Decision: encodes the `DerivationTranscriptVersion::V1` canonical transcript under `HashingByteInputRole::DomainMessage` (`public_prefix` when paired with a confidential source, or `HashingDigestSourceInput::PublicBytes` when `TranscriptOnly`), dispatches through `call_hashing`, and wraps `HashingDeclarationError` or intact `HashingError` inside `DeriveContextMaterialError` with unconsumed `SingleUseWrapper` custody preserved.
//!   Dependency: `HashingByteInputProduct::try_new`, `HashingSecretInputProduct::try_new`, and `HashingSingleUseInputProduct::try_new` from [`hashing_port::declaration`], `HashingInvocationEnvelope` and `HashingPortPayload` from [`hashing_port::port`], `call_hashing` from [`hashing_port::call`], and `DeriveContextMaterialError::new`.
//!   Outcome: returns `Err(DeriveContextMaterialError)` carrying `HashingDeclaration` or `HashingCall(hashing_error)` with opaque member-source downcasting and unconsumed `SingleUseWrapper` inputs preserved by move.
//! - `BRANCH-DERIVE-OUTPUT-DECODE-AND-SUCCESS`: Condition: `call_hashing` returns `Ok(hashing_output)` matching the requested `DigestBytes64` or `ExpandXof` operation.
//!   Decision: decodes the returned `HashingBytes64DigestProduct`, `HashingXofOutputProduct`, or `HashingSecretXofOutputProduct` through its owning `decode_receipt` conformance check in [`hashing_port::declaration`] (refusing mismatched output arms or malformed frames fail-closed via `HashingDeclaration`) and returns the verified `64`-byte digest, public `XOF` byte stream, or `MemoryOnly` `SecretWrapper`.
//!   Dependency: `call_hashing` from [`hashing_port::call`] and `HashingBytes64DigestProduct::decode_receipt`, `HashingXofOutputProduct::decode_receipt`, and `HashingSecretXofOutputProduct::decode_receipt` from [`hashing_port::declaration`].
//!   Outcome: returns `Ok(DeriveContextMaterialSuccessReturn::PublicDigest(digest_bytes))`, `Ok(DeriveContextMaterialSuccessReturn::PublicStream(output_bytes))`, or `Ok(DeriveContextMaterialSuccessReturn::ConfidentialMaterial(output_secret))` (or `Err(DeriveContextMaterialError)` carrying `HashingDeclaration` if output receipt conformance fails).

mod context;
mod context_projections;
mod context_verifiers;
mod derive_material;
mod error_and_diagnostics;
mod error_fmt;
mod form_and_counter;
mod identifiers_and_form;
mod interface;
mod interface_context;
mod interface_derive;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_derive;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_forms;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_pairs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bindings_and_proptest;
#[cfg(test)]
mod test_context;
#[cfg(test)]
mod test_context_transcript_and_digest;
#[cfg(test)]
mod test_derive_harness;
#[cfg(test)]
mod test_derive_material;
#[cfg(test)]
mod test_derive_material_outputs;
#[cfg(test)]
mod test_form_and_counter;
#[cfg(test)]
mod test_nonce_disjointness;
#[cfg(test)]
mod test_proptest;
mod transcript;

pub use self::interface::{
    AES_CTR_COUNTER_BLOCK_BYTES, AesCtrCounterBlock128, AesCtrCounterBlock128ConstructorParams,
    ContextInputFingerprintParams, ContextInputFingerprintReturn, ContextKeyedDigestParams,
    ContextKeyedDigestReturn, CounterBlock128Return, DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION,
    DERIVATION_TRANSCRIPT_VERSION_TAG_BYTES, DeploymentHashCardAlignmentReceipt,
    DeploymentInvariantField, DerivationContext, DerivationContextConstructorParams,
    DerivationContextError, DerivationContextForm, DerivationContextFormValidateReturn,
    DerivationContextTryNewReturn, DerivationHashingSource, DerivationRole, DerivationScopeParams,
    DerivationScopeTier, DerivationScopeView, DerivationTranscriptRequest,
    DerivationTranscriptVersion, DeriveContextMaterialDeps, DeriveContextMaterialError,
    DeriveContextMaterialErrorConstructorParams, DeriveContextMaterialErrorReturn,
    DeriveContextMaterialFailureReason, DeriveContextMaterialFn, DeriveContextMaterialParams,
    DeriveContextMaterialPayload, DeriveContextMaterialReturn, DeriveContextMaterialSuccessReturn,
    MAX_CONTEXT_DIGEST_CALLER_BYTES, MAX_DERIVATION_TRANSCRIPT_BYTES,
    NonceDisjointnessClassification, SidecarEntryFormProjectionReturn,
    SingleUseDeploymentBindingReceipt, VerifyHashCardAlignmentParams,
    VerifyHashCardAlignmentReturn, VerifyNonceDisjointnessReturn,
    VerifySingleUseDeploymentBindingParams, VerifySingleUseDeploymentBindingReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    DerivationContextFormStrategy, DerivationContextStrategy, RelatedDisjointDerivationContextPair,
    RelatedDisjointDerivationContextPairStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AesCtrCounterBlock128ConstructorParamsOverrides, AesCtrCounterBlock128Overrides,
    ContextInputFingerprintParamsOverrides, ContextKeyedDigestParamsOverrides,
    DeploymentHashCardAlignmentReceiptOverrides, DerivationContextConstructorParamsOverrides,
    DerivationContextOverrides, DeriveContextMaterialDepsOverrides,
    DeriveContextMaterialErrorConstructorParamsOverrides, DeriveContextMaterialErrorOverrides,
    DeriveContextMaterialParamsOverrides, DeriveContextMaterialPayloadOverrides,
    RelatedDisjointDerivationContextPairOverrides, SingleUseDeploymentBindingReceiptOverrides,
    VerifyHashCardAlignmentParamsOverrides, VerifySingleUseDeploymentBindingParamsOverrides,
    arb_derivation_context, arb_derivation_context_for_form, arb_derivation_context_form,
    arb_disjoint_derivation_context_pair, build_aes_ctr_counter_block_128,
    build_aes_ctr_counter_block_128_constructor_params, build_context_input_fingerprint_params,
    build_context_keyed_digest_params, build_deployment_hash_card_alignment_receipt,
    build_derivation_context, build_derivation_context_constructor_params,
    build_derive_context_material_deps, build_derive_context_material_error,
    build_derive_context_material_error_constructor_params, build_derive_context_material_params,
    build_derive_context_material_payload, build_related_disjoint_derivation_context_pair,
    build_single_use_deployment_binding_receipt, build_verify_hash_card_alignment_params,
    build_verify_single_use_deployment_binding_params, mock_derive_context_material,
};

/// Evaluates a validated [`DerivationContext`] transcript into a `64`-byte digest or fixed-length `XOF` byte stream through `hashing-port` while enforcing confidentiality, Option H1 security-tier floors, `MemoryOnly` secret output custody, and move-only single-use pre-effect recovery.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, FF-04, BRANCH-DERIVE-CONTEXT-FORM-OR-SOURCE-POLICY-REFUSAL
/// // Contract: derive_context_material refuses secret derivation from TranscriptOnly before touching IHashingPort.
/// // Arrange: empty DeriveContextMaterialDeps, a validated PublisherHierarchyRoot DerivationContext, and a SecretDigest64 request over TranscriptOnly.
/// // Act: invoke derive_context_material.
/// // Assert: returns Err(DeriveContextMaterialError) equal to the whole expected PublicTranscriptCannotDeriveSecret error.
/// use std::collections::BTreeMap;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use hashing_port::call::HashingCallDeps;
/// use hashing_port::declaration::HashingIdentifier;
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use sidecar_stage_port::derivation_context::{
///     DerivationContext, DerivationContextConstructorParams, DerivationContextForm,
///     DerivationHashingSource, DerivationScopeParams, DerivationTranscriptRequest,
///     DeriveContextMaterialDeps, DeriveContextMaterialError,
///     DeriveContextMaterialErrorConstructorParams, DeriveContextMaterialFailureReason,
///     DeriveContextMaterialParams, DeriveContextMaterialPayload, derive_context_material,
/// };
///
/// // Arrange
/// let deps = DeriveContextMaterialDeps {
///     hashing: HashingCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let form = DerivationContextForm::PublisherHierarchyRoot {
///     credential_form: CredentialForm::C12MpCat5Asset,
///     suite_kdf: SuiteKdfIdentifier::Kmac256,
/// };
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView {
///         bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let context = DerivationContext::try_new(DerivationContextConstructorParams {
///     form,
///     scope: DerivationScopeParams::PublisherHierarchyRoot {
///         compatibility_suite_id: suite_id,
///     },
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let params = DeriveContextMaterialParams {
///     hashing_identifier: HashingIdentifier::CtMerkle,
///     expected_context_form: form,
///     request: DerivationTranscriptRequest::SecretDigest64 {
///         output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
///             declared_byte_length: 64,
///         },
///     },
/// };
/// let payload = DeriveContextMaterialPayload {
///     idempotency_key,
///     context,
///     source: DerivationHashingSource::TranscriptOnly,
/// };
///
/// // Act
/// let refusal = derive_context_material(&deps, params, payload)
///     .expect_err("public transcript cannot derive secret material");
///
/// // Assert
/// assert_eq!(
///     refusal,
///     DeriveContextMaterialError::new(DeriveContextMaterialErrorConstructorParams {
///         reason: DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret,
///         unconsumed_single_use_inputs: Vec::new(),
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn derive_context_material(
    deps: &DeriveContextMaterialDeps,
    params: DeriveContextMaterialParams,
    payload: DeriveContextMaterialPayload,
) -> DeriveContextMaterialReturn {
    self::derive_material::execute_derive_context_material(deps, params, payload)
}

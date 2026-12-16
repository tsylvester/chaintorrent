//! Public byte-length bounds, canonical protocol domain customization labels, and closed unit-variant identifiers for [`super`].

pub use super::interface_forms_and_error::{
    ALL_KEY_INPUT_KINDS, BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS,
    BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES, BLAKE3_KEYED_ACCEPTED_OPERATION_MODES,
    BLAKE3_KEYED_CROSS_SLOT_RELATIONS, BoundedStreamWidth, BoundedStreamWidthConstructorParams,
    BoundedStreamWidthTryNewReturn, CustomDomainLabel, CustomDomainLabelConstructorParams,
    CustomDomainLabelTryNewReturn, KMAC256_ACCEPTED_CONTEXT_KINDS,
    KMAC256_ACCEPTED_DOMAIN_PROFILES, KMAC256_ACCEPTED_OPERATION_MODES,
    KMAC256_CROSS_SLOT_RELATIONS, KdfContextFormDescriptor, KdfContextFormValidationReturn,
    KdfCustomizationPolicy, KdfDeclarationError, KdfKeyInputFormDescriptor,
    KdfKeyInputFormValidationReturn, KdfMemberDeclaration, KdfMemberDeclarationConstructorParams,
    KdfMemberDeclarationTryNewReturn, KdfOutputFormDescriptor, KdfOutputFormValidationReturn,
    KdfOutputSlotInheritance, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams, KdfPlanParamsTryNewReturn, KdfSlotForms,
};

/// Inclusive minimum input-key byte length (`16`, `128`-bit floor).
pub const MIN_KDF_KEY_BYTES: usize = 16;

/// Inclusive maximum input-key byte length (`1_024`, aligning with `MAX_DIGEST_KEY_BYTE_LENGTH` in [`boundary_wrappers::secret_wrapper`]).
pub const MAX_KDF_KEY_BYTES: usize = 1_024;

/// Inclusive minimum domain-customization byte length (`1`, requiring explicit domain separation).
pub const MIN_KDF_CUSTOMIZATION_BYTES: usize = 1;

/// Inclusive maximum domain-customization byte length (`256`, aligning with `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` in [`boundary_wrappers::secret_wrapper`]).
pub const MAX_KDF_CUSTOMIZATION_BYTES: usize = 256;

/// Reserved protocol domain customization prefix (`"ct."`) forbidden on [`CustomDomainLabel`].
pub const RESERVED_PROTOCOL_DOMAIN_PREFIX: &str = "ct.";

/// Inclusive maximum public derivation-context byte length (`262_144`, `256 KiB`).
pub const MAX_KDF_CONTEXT_BYTES: usize = 262_144;

/// Canonical `256`-bit symmetric key output width in bytes (`32`).
pub const KDF_OUTPUT_256_BYTES: usize = 32;

/// Canonical `384`-bit Category 5 hybrid intermediate output width in bytes (`48`).
pub const KDF_OUTPUT_384_BYTES: usize = 48;

/// Canonical `512`-bit Option H1 seed and encapsulated-key output width in bytes (`64`).
pub const KDF_OUTPUT_512_BYTES: usize = 64;

/// Inclusive minimum derived key output width in bytes (`32`, refusing sub-`256`-bit key outputs).
pub const MIN_KDF_OUTPUT_BYTES: usize = 32;

/// Inclusive maximum single-call derived output width in bytes (`262_144`, `256 KiB`).
pub const MAX_KDF_OUTPUT_BYTES: usize = 262_144;

/// Canonical domain customization label for publisher root derivation (`"ct.publisher-root.v1"`).
pub const PUBLISHER_ROOT_CUSTOMIZATION: &str = "ct.publisher-root.v1";

/// Canonical domain customization label for asset seed derivation (`"ct.asset-seed.v1"`).
pub const ASSET_SEED_CUSTOMIZATION: &str = "ct.asset-seed.v1";

/// Canonical domain customization label for parameter-set issuance seed derivation (`"ct.parameter-set-issuance.v1"`).
pub const PARAMETER_SET_ISSUANCE_CUSTOMIZATION: &str = "ct.parameter-set-issuance.v1";

/// Canonical domain customization label for parameter-set public coins derivation (`"ct.parameter-set-public.v1"`).
pub const PARAMETER_SET_PUBLIC_CUSTOMIZATION: &str = "ct.parameter-set-public.v1";

/// Canonical domain customization label for piece-group capsule coins derivation (`"ct.capsule-coins.v1"`).
pub const CAPSULE_COINS_CUSTOMIZATION: &str = "ct.capsule-coins.v1";

/// Canonical domain customization label for publisher piece-group symmetric key derivation (`"ct.piece-group-key.v1"`).
pub const PIECE_GROUP_KEY_CUSTOMIZATION: &str = "ct.piece-group-key.v1";

/// Canonical domain customization label for `C12-MP` KEM encapsulated-key derivation (`"ct.kem.encaps.v1"`).
pub const KEM_ENCAPS_CUSTOMIZATION: &str = "ct.kem.encaps.v1";

/// Canonical domain customization label for `Alternative D` dual-KEM combiner (`"ct.dual-kem.v1"`).
pub const DUAL_KEM_COMBINER_CUSTOMIZATION: &str = "ct.dual-kem.v1";

/// Canonical domain customization label for header-sidecar wrapping mask derivation (`"ct.sidecar-wrap.v1"`).
pub const SIDECAR_WRAP_CUSTOMIZATION: &str = "ct.sidecar-wrap.v1";

/// Canonical domain customization label for plaintext root verification key derivation (`"plaintext-root-v1"`).
pub const PLAINTEXT_ROOT_KEY_CUSTOMIZATION: &str = "plaintext-root-v1";

/// Canonical domain customization label for holder custody subkey derivation (`"ct.holder-custody.v1"`).
pub const HOLDER_CUSTODY_CUSTOMIZATION: &str = "ct.holder-custody.v1";

/// Canonical domain customization label for pairing KEM hedge seed derivation (`"ct.kem-hedge.v1"`).
pub const PAIRING_KEM_HEDGE_CUSTOMIZATION: &str = "ct.kem-hedge.v1";

/// Canonical domain customization label for `Q17g` hybrid `ML-KEM-1024 + P-384` combiner (`"ct.q17g-hybrid-kem.v1"`).
pub const Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION: &str = "ct.q17g-hybrid-kem.v1";

/// Canonical domain customization label for `Q17g` envelope wrap-key derivation (`"ct.q17g-envelope-wrap.v1"`).
pub const Q17G_ENVELOPE_WRAP_CUSTOMIZATION: &str = "ct.q17g-envelope-wrap.v1";

/// Canonical domain customization label for envelope stream-mask derivation (`"ct.envelope-mask.v1"`).
pub const ENVELOPE_STREAM_MASK_CUSTOMIZATION: &str = "ct.envelope-mask.v1";

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfDeclarationDomain {
    /// Closed domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed KDF member identifier set (`"member"`, wire code `2_u8`).
    Member,
    /// Closed KDF operation-mode set (`"operation_mode"`, wire code `3_u8`).
    OperationMode,
    /// Closed KDF input-slot set (`"input_slot"`, wire code `4_u8`).
    InputSlot,
    /// Closed KDF domain-profile set (`"domain_profile"`, wire code `5_u8`).
    DomainProfile,
    /// Closed KDF output-width kind set (`"output_width_kind"`, wire code `6_u8`).
    OutputWidthKind,
    /// Closed KDF key-input kind set (`"key_input_kind"`, wire code `7_u8`).
    KeyInputKind,
    /// Closed KDF derivation-context kind set (`"context_kind"`, wire code `8_u8`).
    ContextKind,
    /// Closed KDF output kind set (`"output_kind"`, wire code `9_u8`).
    OutputKind,
    /// Closed KDF effect-finality declaration set (`"finality"`, wire code `10_u8`).
    Finality,
    /// Closed KDF crash-repetition behavior set (`"crash_repetition"`, wire code `11_u8`).
    CrashRepetition,
    /// Closed KDF cross-slot relation set (`"cross_slot_relation"`, wire code `12_u8`).
    CrossSlotRelation,
    /// Closed KDF output-to-input inherited-property set (`"inherited_property"`, wire code `13_u8`).
    InheritedProperty,
}

/// Two-arm boundary admission return type for [`KdfDeclarationDomain`].
pub type KdfDeclarationDomainAdmissionReturn = Result<KdfDeclarationDomain, KdfDeclarationError>;

/// Closed `kdf-port` member identifier (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-MEMBER-SUITE-AND-WRAP-PROJECTIONS, BRANCH-MEMBER-ADMITS-MODE-AND-CAPABILITY-KMAC256, BRANCH-MEMBER-CONFINE-CLASSICAL-BLAKE3
/// // Contract: KdfIdentifier projects bijectively onto SuiteKdfIdentifier and SidecarWrapSuiteIdentifier and confines Blake3Keyed strictly to classical single-key pairing forms.
/// // Arrange: KdfIdentifier::Kmac256 and KdfIdentifier::Blake3Keyed with post-quantum and classical capability and credential forms.
/// // Act: project suite/wrap identifiers and evaluate is_post_quantum_capable, admits_operation_mode, admits_capability_choice, and admits_credential_form.
/// // Assert: suite and wrap projections round-trip, Kmac256 is post-quantum capable and admits DualPrfCombine and ModuleLweCat5, and Blake3Keyed is classical-only, refuses DualPrfCombine, ModuleLweCat5, and C12MpCat5Asset, and admits BonehBoyenBls12_381Asset.
/// use kdf_port::declaration::{KdfIdentifier, KdfOperationMode};
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
/// use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
///
/// // Arrange
/// let kmac = KdfIdentifier::Kmac256;
/// let blake3 = KdfIdentifier::Blake3Keyed;
///
/// // Act
/// let kmac_suite = kmac.to_suite_kdf_identifier();
/// let blake3_wrap = blake3.to_sidecar_wrap_suite();
/// let kmac_dual = kmac.admits_operation_mode(KdfOperationMode::DualPrfCombine);
/// let kmac_pq = kmac.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5);
/// let blake3_dual = blake3.admits_operation_mode(KdfOperationMode::DualPrfCombine);
/// let blake3_pq = blake3.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5);
/// let blake3_pq_cred = blake3.admits_credential_form(CredentialForm::C12MpCat5Asset);
/// let blake3_classical = blake3.admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset);
///
/// // Assert
/// assert_eq!(kmac_suite, SuiteKdfIdentifier::Kmac256);
/// assert_eq!(KdfIdentifier::from_suite_kdf_identifier(kmac_suite), kmac);
/// assert_eq!(blake3_wrap, SidecarWrapSuiteIdentifier::Blake3KeyedClassical);
/// assert_eq!(KdfIdentifier::from_sidecar_wrap_suite(blake3_wrap), blake3);
/// assert!(kmac.is_post_quantum_capable());
/// assert!(!blake3.is_post_quantum_capable());
/// assert!(kmac_dual);
/// assert!(kmac_pq);
/// assert!(!blake3_dual);
/// assert!(!blake3_pq);
/// assert!(!blake3_pq_cred);
/// assert!(blake3_classical);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfIdentifier {
    /// `NIST SP 800-185` `KMAC256` Option H1 post-quantum and hybrid KDF (`"kmac256"`, wire code `1_u8`).
    Kmac256,
    /// Classical keyed `BLAKE3` derivation confined strictly to classical pairing suites (`"blake3_keyed"`, wire code `2_u8`).
    Blake3Keyed,
}

/// Two-arm boundary admission return type for [`KdfIdentifier`].
pub type KdfIdentifierAdmissionReturn = Result<KdfIdentifier, KdfDeclarationError>;

/// Closed `kdf-port` invocation mode distinguishing single-key derivation from dual-PRF combining.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfOperationMode {
    /// Domain-separated single-key derivation (`"domain_separated_derivation"`, wire code `1_u8`).
    DomainSeparatedDerivation,
    /// Dual-PRF key combining requiring both `PrimaryKey` and `SecondaryKey` (`"dual_prf_combine"`, wire code `2_u8`).
    DualPrfCombine,
}

/// Two-arm boundary admission return type for [`KdfOperationMode`].
pub type KdfOperationModeAdmissionReturn = Result<KdfOperationMode, KdfDeclarationError>;

/// Closed named input-slot identifier for `kdf-port` stage acceptance and slot provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfInputSlot {
    /// Mandatory primary secret or encapsulated-key input slot (`"primary_key"`, wire code `1_u8`).
    PrimaryKey,
    /// Secondary secret or encapsulated-key input slot required on [`KdfOperationMode::DualPrfCombine`] (`"secondary_key"`, wire code `2_u8`).
    SecondaryKey,
    /// Public or structured transcript context input slot (`"derivation_context"`, wire code `3_u8`).
    DerivationContext,
}

/// Two-arm boundary admission return type for [`KdfInputSlot`].
pub type KdfInputSlotAdmissionReturn = Result<KdfInputSlot, KdfDeclarationError>;

/// Closed protocol domain-separation profile governing mode, post-quantum requirement, customization label, and context/output form rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfDomainProfile {
    /// Publisher root seed derivation (`"publisher_root"`, wire code `1_u8`).
    PublisherRoot,
    /// Per-asset deterministic seed derivation (`"asset_seed"`, wire code `2_u8`).
    AssetSeed,
    /// Parameter-set issuance seed derivation (`"parameter_set_issuance_seed"`, wire code `3_u8`).
    ParameterSetIssuanceSeed,
    /// Parameter-set public coins derivation (`"parameter_set_public_coins"`, wire code `4_u8`).
    ParameterSetPublicCoins,
    /// Piece-group capsule coins derivation (`"piece_group_capsule_coins"`, wire code `5_u8`).
    PieceGroupCapsuleCoins,
    /// Publisher piece-group symmetric AES-256 key derivation (`"publisher_piece_group_key"`, wire code `6_u8`).
    PublisherPieceGroupKey,
    /// Post-quantum `C12-MP` KEM encapsulated-key derivation (`"kem_encapsulated_key"`, wire code `7_u8`).
    KemEncapsulatedKey,
    /// `Alternative D` dual-KEM combiner (`"alternative_d_dual_kem"`, wire code `8_u8`).
    AlternativeDDualKem,
    /// Header-sidecar wrapping mask derivation (`"sidecar_wrapping_mask"`, wire code `9_u8`).
    SidecarWrappingMask,
    /// Plaintext root verification key derivation (`"plaintext_root_verification_key"`, wire code `10_u8`).
    PlaintextRootVerificationKey,
    /// Post-quantum holder custody subkey derivation (`"holder_custody_subkey"`, wire code `11_u8`).
    HolderCustodySubkey,
    /// Post-quantum device-pairing KEM hedge seed derivation (`"pairing_kem_hedge_seed"`, wire code `12_u8`).
    PairingKemHedgeSeed,
    /// `Q17g` hybrid `ML-KEM-1024 + P-384` dual-PRF combiner (`"q17g_hybrid_kem"`, wire code `13_u8`).
    Q17gHybridKem,
    /// `Q17g` pairwise envelope wrap-key derivation (`"q17g_envelope_wrap_key"`, wire code `14_u8`).
    Q17gEnvelopeWrapKey,
    /// Post-quantum envelope stream-mask derivation (`"envelope_stream_mask"`, wire code `15_u8`).
    EnvelopeStreamMask,
    /// Explicit non-reserved custom single-key derivation profile (`"custom_derivation_label"`, wire code `16_u8`).
    CustomDerivationLabel,
    /// Explicit non-reserved custom post-quantum dual-PRF combiner profile (`"custom_dual_prf_label"`, wire code `17_u8`).
    CustomDualPrfLabel,
}

/// Two-arm boundary admission return type for [`KdfDomainProfile`].
pub type KdfDomainProfileAdmissionReturn = Result<KdfDomainProfile, KdfDeclarationError>;

/// Closed output-width kind classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfOutputWidthKind {
    /// Fixed `256`-bit (`32`-byte) output width (`"output_bits_256"`, wire code `1_u8`).
    Bits256,
    /// Fixed `384`-bit (`48`-byte) output width (`"output_bits_384"`, wire code `2_u8`).
    Bits384,
    /// Fixed `512`-bit (`64`-byte) output width (`"output_bits_512"`, wire code `3_u8`).
    Bits512,
    /// Bounded variable-width output stream (`"output_bounded_stream"`, wire code `4_u8`).
    BoundedStream,
}

/// Two-arm boundary admission return type for [`KdfOutputWidthKind`].
pub type KdfOutputWidthKindAdmissionReturn = Result<KdfOutputWidthKind, KdfDeclarationError>;

/// Closed key-input slot form-kind classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfKeyInputKind {
    /// Multi-use secret wrapper input (`"multi_use_secret"`, wire code `1_u8`).
    MultiUseSecret,
    /// Move-only single-use secret wrapper input (`"single_use_secret"`, wire code `2_u8`).
    SingleUseSecret,
    /// Multi-use encapsulated-key product input (`"multi_use_encapsulated_key"`, wire code `3_u8`).
    MultiUseEncapsulatedKey,
    /// Move-only single-use encapsulated-key product input (`"single_use_encapsulated_key"`, wire code `4_u8`).
    SingleUseEncapsulatedKey,
}

/// Two-arm boundary admission return type for [`KdfKeyInputKind`].
pub type KdfKeyInputKindAdmissionReturn = Result<KdfKeyInputKind, KdfDeclarationError>;

/// Closed derivation-context slot form-kind classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfContextKind {
    /// Bounded unstructured public transcript (`"bounded_public_transcript"`, wire code `1_u8`).
    BoundedPublicTranscript,
    /// Structured deployment and piece-group geometric transcript (`"deployment_piece_group"`, wire code `2_u8`).
    DeploymentPieceGroup,
    /// Structured header-sidecar parameter-set and piece-group transcript (`"sidecar_parameter_set_group"`, wire code `3_u8`).
    SidecarParameterSetGroup,
    /// Structured `Alternative D` dual-KEM capsule transcript (`"dual_kem_capsule_transcript"`, wire code `4_u8`).
    DualKemCapsuleTranscript,
    /// Non-empty pairwise session transcript (`"pairwise_session_transcript"`, wire code `5_u8`).
    PairwiseSessionTranscript,
}

/// Two-arm boundary admission return type for [`KdfContextKind`].
pub type KdfContextKindAdmissionReturn = Result<KdfContextKind, KdfDeclarationError>;

/// Closed KDF output product form-kind classifier (`"output_*"` spellings).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfOutputKind {
    /// Multi-use secret wrapper output (`"output_multi_use_secret"`, wire code `1_u8`).
    MultiUseSecret,
    /// Move-only single-use secret wrapper output (`"output_single_use_secret"`, wire code `2_u8`).
    SingleUseSecret,
    /// Multi-use piece-group key product output (`"output_multi_use_piece_group_key"`, wire code `3_u8`).
    MultiUsePieceGroupKey,
    /// Move-only single-use piece-group key product output (`"output_single_use_piece_group_key"`, wire code `4_u8`).
    SingleUsePieceGroupKey,
    /// Multi-use encapsulated-key product output (`"output_multi_use_encapsulated_key"`, wire code `5_u8`).
    MultiUseEncapsulatedKey,
    /// Move-only single-use encapsulated-key product output (`"output_single_use_encapsulated_key"`, wire code `6_u8`).
    SingleUseEncapsulatedKey,
}

/// Two-arm boundary admission return type for [`KdfOutputKind`].
pub type KdfOutputKindAdmissionReturn = Result<KdfOutputKind, KdfDeclarationError>;

/// Closed irreversible-effect finality mode declared by a `kdf-port` member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfFinalityDeclaration {
    /// Pure in-memory transform with zero irreversible side effects (`"no_irreversible_effect"`, wire code `1_u8`).
    NoIrreversibleEffect,
    /// Irreversible side effect with compensating undo action (`"compensable"`, wire code `2_u8`; forbidden on `kdf-port`).
    Compensable,
    /// Irreversible side effect resumable by idempotency key (`"resumable"`, wire code `3_u8`; forbidden on `kdf-port`).
    Resumable,
    /// Terminal irreversible side effect (`"terminal"`, wire code `4_u8`; forbidden on `kdf-port`).
    Terminal,
}

/// Two-arm boundary admission return type for [`KdfFinalityDeclaration`].
pub type KdfFinalityDeclarationAdmissionReturn =
    Result<KdfFinalityDeclaration, KdfDeclarationError>;

/// Closed crash-repetition behavior declared by a `kdf-port` member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfCrashRepetition {
    /// Pure stateless deterministic function of its inputs (`"stateless_deterministic"`, wire code `1_u8`).
    StatelessDeterministic,
    /// Keyed idempotent custody across restarts (`"keyed_idempotent_custody"`, wire code `2_u8`; forbidden on `kdf-port`).
    KeyedIdempotentCustody,
}

/// Two-arm boundary admission return type for [`KdfCrashRepetition`].
pub type KdfCrashRepetitionAdmissionReturn = Result<KdfCrashRepetition, KdfDeclarationError>;

/// Closed cross-slot invariance relation enforced across `kdf-port` input and output form descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfCrossSlotRelation {
    /// `Alternative D` dual-KEM requires distinct `Module-LWE` and `BLS12-381` halves matching its dual capsule transcript (`"dual_kem_lattice_and_bls12_381_halves"`, wire code `1_u8`).
    DualKemLatticeAndBls12_381Halves,
    /// `Q17g` hybrid KEM combiner pairs `ML-KEM-1024` (`32`-byte) and `P-384` (`48`-byte) halves over a pairwise transcript (`"q17g_hybrid_ml_kem_1024_and_p384_halves"`, wire code `2_u8`).
    Q17gHybridMlKem1024AndP384Halves,
    /// Piece-group derivation binds deployment identity and cipher counter layout to the output piece-group key (`"piece_group_deployment_and_layout_binding"`, wire code `3_u8`).
    PieceGroupDeploymentAndLayoutBinding,
    /// Header-sidecar wrapping requires agreement between wrap suite, credential form, and member post-quantum capability (`"sidecar_wrap_suite_and_credential_agreement"`, wire code `4_u8`).
    SidecarWrapSuiteAndCredentialAgreement,
    /// `KemEncapsulatedKey` requires `512`-bit width and `C12-MP` lattice encapsulated-key form compatibility (`"kem_encapsulated_lattice_width_and_form"`, wire code `5_u8`).
    KemEncapsulatedLatticeWidthAndForm,
    /// Classical `Blake3Keyed` excludes all post-quantum and hybrid key, context, and output forms (`"classical_blake3_excludes_post_quantum_forms"`, wire code `6_u8`).
    ClassicalBlake3ExcludesPostQuantumForms,
}

/// Two-arm boundary admission return type for [`KdfCrossSlotRelation`].
pub type KdfCrossSlotRelationAdmissionReturn = Result<KdfCrossSlotRelation, KdfDeclarationError>;

/// Closed slot property inherited by an output product form from a named input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfInheritedSlotProperty {
    /// Scoped single-use `Asset` or `Entitlement` identity scope inherited from `PrimaryKey` (`"single_use_identity_scope"`, wire code `1_u8`).
    SingleUseIdentityScope,
    /// Piece-group cipher counter layout and deployment/group identity inherited from `DerivationContext` (`"piece_group_counter_layout_and_identity"`, wire code `2_u8`).
    PieceGroupCounterLayoutAndIdentity,
    /// Parameter-set digest binding inherited from `DerivationContext` (`"parameter_set_digest_binding"`, wire code `3_u8`).
    ParameterSetDigestBinding,
    /// Dual-KEM entitlement scope and `DualModuleLweBls12_381` capability inherited across `PrimaryKey`, `SecondaryKey`, and `DerivationContext` (`"dual_kem_entitlement_scope_and_capability"`, wire code `4_u8`).
    DualKemEntitlementScopeAndCapability,
}

/// Two-arm boundary admission return type for [`KdfInheritedSlotProperty`].
pub type KdfInheritedSlotPropertyAdmissionReturn =
    Result<KdfInheritedSlotProperty, KdfDeclarationError>;

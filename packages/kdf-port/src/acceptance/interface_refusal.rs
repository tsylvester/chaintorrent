//! Uniquely owned secret-free thread-safe [`KdfCompositionRefusal`] surface for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{
    KdfContextKind, KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfInputSlot,
    KdfKeyInputFormDescriptor, KdfKeyInputKind, KdfOperationMode, KdfOutputKind,
    KdfOutputWidthDescriptor,
};

/// Uniquely owned secret-free thread-safe pre-run fold and receipt KDF composition refusal.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-DECRYPTED-CREDENTIAL-KEY-FORBIDDEN, BRANCH-REFUSAL-DISPLAY-AND-SOURCE-DIRECT
/// // Contract: KdfCompositionRefusal formats direct refusal variants with canonical snake-case identifier spellings and returns None from Error::source.
/// // Arrange: canonical Kmac256 PublisherRoot plan with PrimaryKey carrying SecretFormDescriptor::DecryptedCredential.
/// // Act: invoke accept_kdf, format the refusal via Display, and inspect std::error::Error::source.
/// // Assert: accept_kdf returns DecryptedCredentialKeyInputForbidden on PrimaryKey, Display includes "primary_key", and Error::source is None.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use kdf_port::acceptance::{
///     KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, KdfCompositionRefusal,
///     accept_kdf,
/// };
/// use kdf_port::declaration::{
///     KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor,
///     KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier, KdfInputSlot,
///     KdfKeyInputFormDescriptor, KdfOperationMode, KdfOutputFormDescriptor,
///     KdfOutputWidthDescriptor, KdfPlanParams, KdfPlanParamsConstructorParams, KdfSlotForms,
/// };
///
/// // Arrange
/// let declaration = KdfIdentifier::Kmac256.canonical_declaration()?;
/// let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::PublisherRoot,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits512,
///     target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
///         secret_form: SecretFormDescriptor::PublisherDerivationSeed {
///             declared_byte_length: KDF_OUTPUT_512_BYTES,
///         },
///     },
/// })?;
/// let payload = KdfAcceptancePayload {
///     slot_forms: KdfSlotForms {
///         primary_key: KdfKeyInputFormDescriptor::MultiUseSecret {
///             secret_form: SecretFormDescriptor::DecryptedCredential {
///                 declared_byte_length: KDF_OUTPUT_256_BYTES,
///             },
///         },
///         secondary_key: None,
///         derivation_context: KdfContextFormDescriptor::BoundedPublicTranscript,
///     },
/// };
///
/// // Act
/// let result = accept_kdf(
///     &KdfAcceptanceDeps,
///     KdfAcceptanceParams {
///         declaration,
///         plan_params,
///         suite_posture: None,
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(
///     result,
///     Err(KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden {
///         slot: KdfInputSlot::PrimaryKey,
///     })
/// );
/// if let Err(refusal) = result {
///     assert!(refusal.to_string().contains("primary_key"));
///     assert!(refusal.source().is_none());
/// }
/// Ok::<(), Box<dyn Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KdfCompositionRefusal {
    /// An input slot form descriptor violated a [`crate::declaration`] structural invariant.
    Declaration(KdfDeclarationError),
    /// Raw `SecretMaterialKind::DecryptedCredential` material was supplied on a symmetric KDF key slot.
    DecryptedCredentialKeyInputForbidden {
        /// Key input slot carrying the forbidden decrypted credential classification.
        slot: KdfInputSlot,
    },
    /// Selected `operation_mode` is outside the member's declared `accepted_operation_modes`.
    OperationModeNotAdmitted {
        /// Member identifier refusing the operation mode.
        member: KdfIdentifier,
        /// Unadmitted operation mode.
        operation_mode: KdfOperationMode,
    },
    /// Selected `domain_profile` is outside the member's declared `accepted_domain_profiles`.
    DomainProfileNotAdmitted {
        /// Member identifier refusing the domain profile.
        member: KdfIdentifier,
        /// Unadmitted domain profile.
        domain_profile: KdfDomainProfile,
    },
    /// Presence of `SecondaryKey` disagreed with `operation_mode.requires_secondary_key()`.
    SecondaryKeyPresenceMismatch {
        /// Selected operation mode governing secondary-key presence.
        operation_mode: KdfOperationMode,
        /// Whether `SecondaryKey` was supplied in `KdfSlotForms`.
        secondary_key_present: bool,
    },
    /// Key input slot kind lies outside the member's declared key-kind capability set for `slot`.
    KeyKindNotAdmitted {
        /// Member identifier refusing the key input kind.
        member: KdfIdentifier,
        /// Input slot whose key kind was refused.
        slot: KdfInputSlot,
        /// Unadmitted key input kind.
        key_kind: KdfKeyInputKind,
    },
    /// Derivation-context kind lies outside the member's declared `accepted_context_kinds`.
    ContextKindNotAdmitted {
        /// Member identifier refusing the derivation-context kind.
        member: KdfIdentifier,
        /// Unadmitted derivation-context kind.
        context_kind: KdfContextKind,
    },
    /// Effective customization byte length fell outside the member's declared customization byte bounds.
    CustomizationLengthOutOfMemberBounds {
        /// Member identifier enforcing customization byte bounds.
        member: KdfIdentifier,
        /// Effective customization byte length supplied.
        actual_bytes: usize,
        /// Member inclusive minimum customization byte length.
        min_bytes: usize,
        /// Member inclusive maximum customization byte length.
        max_bytes: usize,
    },
    /// Requested `output_width` fell outside the member's declared output byte bounds.
    OutputWidthOutOfMemberBounds {
        /// Member identifier enforcing output byte bounds.
        member: KdfIdentifier,
        /// Requested output width descriptor.
        output_width: KdfOutputWidthDescriptor,
        /// Member inclusive minimum output byte length.
        min_bytes: usize,
        /// Member inclusive maximum output byte length.
        max_bytes: usize,
    },
    /// Declared key input byte length fell outside the member's declared input-key byte bounds.
    KeyLengthOutOfMemberBounds {
        /// Member identifier enforcing input-key byte bounds.
        member: KdfIdentifier,
        /// Input slot whose key byte length fell out of bounds.
        slot: KdfInputSlot,
        /// Declared key byte length of the rejected slot form.
        actual_bytes: usize,
        /// Member inclusive minimum key byte length.
        min_bytes: usize,
        /// Member inclusive maximum key byte length.
        max_bytes: usize,
    },
    /// Context form's deterministic minimum encoded capacity exceeded the member's `max_context_bytes`.
    ContextFormExceedsMemberCeiling {
        /// Member identifier enforcing `max_context_bytes`.
        member: KdfIdentifier,
        /// Derivation-context kind whose deterministic capacity exceeded the ceiling.
        context_kind: KdfContextKind,
        /// Deterministic minimum encoded byte capacity required by `context_kind`.
        required_capacity_bytes: usize,
        /// Member maximum derivation-context byte ceiling.
        max_context_bytes: usize,
    },
    /// Derivation-context kind violated `domain_profile` context domain-separation rules.
    ProfileContextKindMismatch {
        /// Selected domain profile enforcing context kind discipline.
        domain_profile: KdfDomainProfile,
        /// Mandatory context kind declared by `domain_profile`, when fixed.
        expected_context_kind: Option<KdfContextKind>,
        /// Actual derivation-context kind supplied.
        actual_context_kind: KdfContextKind,
    },
    /// Target output kind is forbidden for `domain_profile`.
    OutputKindDisallowedForProfile {
        /// Selected domain profile restricting emitted output product kinds.
        domain_profile: KdfDomainProfile,
        /// Disallowed target output kind.
        output_kind: KdfOutputKind,
    },
    /// `SecretCustodyClass::CustodyProtected` output material was targeted on an ephemeral memory-only profile.
    CustodyProtectedOutputForbiddenForProfile {
        /// Ephemeral domain profile requiring `MemoryOnly` output custody.
        domain_profile: KdfDomainProfile,
        /// Rejected custody-protected secret material kind.
        material_kind: SecretMaterialKind,
    },
    /// `EncapsulatedKeyFormDescriptor` key input was supplied on a profile that forbids credential-KEM encapsulated keys.
    EncapsulatedKeyInputDisallowedForProfile {
        /// Domain profile refusing encapsulated-key input wrappers.
        domain_profile: KdfDomainProfile,
        /// Rejected encapsulated-key input kind.
        key_kind: KdfKeyInputKind,
    },
    /// Post-quantum lattice or hybrid `AlgebraicCapabilityChoice` appeared on a classical-only KDF member.
    ClassicalMemberPostQuantumCapabilityRefused {
        /// Classical KDF member identifier refusing post-quantum forms.
        member: KdfIdentifier,
        /// Rejected post-quantum or hybrid algebraic-capability choice.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// `SidecarParameterSetGroup` `wrap_suite` disagreed with `member.to_sidecar_wrap_suite()`.
    SidecarWrapSuiteMismatch {
        /// Selected KDF member identifier.
        member: KdfIdentifier,
        /// Sidecar wrap suite required by `member`.
        expected_wrap_suite: SidecarWrapSuiteIdentifier,
        /// Actual sidecar wrap suite carried by `DerivationContext`.
        actual_wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// `SidecarWrappingMask` `PrimaryKey` credential form disagreed with `SidecarParameterSetGroup` `credential_form`.
    SidecarCredentialFormMismatch {
        /// Credential form declared on `SidecarParameterSetGroup`.
        context_credential_form: CredentialForm,
        /// Credential form projected from `PrimaryKey` (`None` on raw secret wrappers).
        primary_key_credential_form: Option<CredentialForm>,
    },
    /// Emitted `PieceGroupKeyFormDescriptor` `counter_layout` disagreed with `DerivationContext` `counter_layout`.
    PieceGroupLayoutBindingViolation {
        /// Domain profile emitting a piece-group key product.
        domain_profile: KdfDomainProfile,
        /// Target piece-group key form descriptor.
        piece_group_key_form: PieceGroupKeyFormDescriptor,
        /// Counter layout projected from `DerivationContext`.
        context_counter_layout: Option<CounterLayout>,
    },
    /// `KemEncapsulatedKey` violated `C12-MP` Fujisaki–Okamoto `512`-bit primary-key custody, scope, width, or sidecar credential relation.
    KemEncapsulatedLatticeRelationViolation {
        /// Primary-key input kind supplied.
        primary_key_kind: KdfKeyInputKind,
        /// Declared byte length of `PrimaryKey`.
        primary_key_bytes: usize,
        /// Custody classification of `PrimaryKey`, when secret-backed.
        primary_key_custody_class: Option<SecretCustodyClass>,
        /// Single-use scope of `PrimaryKey`, when single-use.
        primary_key_scope: Option<SingleUseScope>,
        /// Target encapsulated-key form descriptor, when emitting an encapsulated-key product.
        output_encapsulated_key_form: Option<EncapsulatedKeyFormDescriptor>,
        /// Credential form projected from `DerivationContext`, when structured.
        context_credential_form: Option<CredentialForm>,
    },
    /// `AlternativeDDualKem` violated canonical `(C12-MP lattice half, Boneh-Boyen BLS12-381 entitlement half)` order or targeted `AssetScope`.
    DualKemHalvesRelationViolation {
        /// Primary-key input form descriptor supplied.
        primary_key: KdfKeyInputFormDescriptor,
        /// Secondary-key input form descriptor supplied.
        secondary_key: KdfKeyInputFormDescriptor,
        /// Dual-KEM capsule form descriptor carried by `DerivationContext`.
        capsule_form: CapsuleFormDescriptor,
        /// Single-use scope projected from `target_output_form`, when single-use.
        output_scope: Option<SingleUseScope>,
    },
    /// `Q17gHybridKem` violated canonical `(32 B ML-KEM-1024, 48 B P-384)` unscoped `MemoryOnly` secret halves.
    Q17gHybridHalvesRelationViolation {
        /// Primary-key input kind supplied.
        primary_key_kind: KdfKeyInputKind,
        /// Declared byte length of `PrimaryKey`.
        primary_key_bytes: usize,
        /// Secondary-key input kind supplied.
        secondary_key_kind: KdfKeyInputKind,
        /// Declared byte length of `SecondaryKey`.
        secondary_key_bytes: usize,
    },
    /// Scoped `SingleUseSecret` output disagreed with `PrimaryKey` single-use identity-scope provenance.
    SingleUseScopeInheritanceMismatch {
        /// Scoped output `SingleUseScope` (`AssetScope` or `EntitlementScope`) requiring inheritance.
        expected_output_scope: SingleUseScope,
        /// Scope projected from `PrimaryKey` (`None` when unscoped).
        primary_key_scope: Option<SingleUseScope>,
    },
    /// `CustomDualPrfLabel` attempted to combine conflicting `IdentityScope` halves outside `AlternativeDDualKem`.
    CustomDualPrfScopeConflict {
        /// Identity scope projected from `PrimaryKey`.
        primary_scope: IdentityScope,
        /// Conflicting identity scope projected from `SecondaryKey`.
        secondary_scope: IdentityScope,
    },
    /// Supplied `KdfSuitePosture` had internally inconsistent statement form, suite KDF, capability choice, or credential form.
    IncoherentSuitePosture {
        /// Compatibility-statement form descriptor in `KdfSuitePosture`.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Suite KDF identifier in `KdfSuitePosture`.
        suite_kdf: SuiteKdfIdentifier,
        /// Algebraic-capability choice in `KdfSuitePosture`.
        capability_choice: AlgebraicCapabilityChoice,
        /// Credential form in `KdfSuitePosture`.
        credential_form: CredentialForm,
    },
    /// Selected KDF member disagreed with `KdfSuitePosture::suite_kdf`.
    SuiteKdfMemberMismatch {
        /// Selected `kdf-port` member identifier.
        member: KdfIdentifier,
        /// Suite KDF identifier required by `KdfSuitePosture`.
        expected_suite_kdf: SuiteKdfIdentifier,
    },
    /// Pairwise `Q17g` reader device-pairing profile was bound to a deployment `KdfSuitePosture`.
    PairwiseProfileDisallowedInDeploymentSuite {
        /// Pairwise session domain profile rejected under a deployment suite posture.
        domain_profile: KdfDomainProfile,
    },
    /// `DeploymentAuthorityPosture::FirstFinderEscrow` violated random-source non-publisher-hierarchy or asset-scope discipline.
    FirstFinderEscrowPolicyViolation {
        /// Domain profile evaluated under `FirstFinderEscrow`.
        domain_profile: KdfDomainProfile,
        /// Credential form declared on `KdfSuitePosture`.
        credential_form: CredentialForm,
        /// Disallowed `IdentityScope` (`Entitlement`) attempted on posture, input slot, or output, when applicable.
        attempted_scope: Option<IdentityScope>,
    },
    /// Stage slot or output `CredentialForm`, `IdentityScope`, or `CounterLayout` drifted from `KdfSuitePosture`.
    SuiteSlotBindingMismatch {
        /// Credential form required by `KdfSuitePosture`.
        posture_credential_form: CredentialForm,
        /// Optional stream-cipher counter layout required by `KdfSuitePosture`.
        posture_counter_layout: Option<CounterLayout>,
        /// Conflicting or stage-bound credential form projected from slots or output.
        bound_credential_form: Option<CredentialForm>,
        /// Conflicting or stage-bound identity scope projected from slots or output.
        bound_identity_scope: Option<IdentityScope>,
        /// Conflicting or stage-bound counter layout projected from context or output.
        bound_counter_layout: Option<CounterLayout>,
    },
}

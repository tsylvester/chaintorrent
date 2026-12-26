//! Public sponge and byte/bit bound constants, static declaration and validated invocation-form value objects, standalone four-slot declaration signature types, and secret-free `Kmac256DeclarationError` for [`super`].

use std::collections::BTreeSet;

use crate::settings::{KMAC256_MEMBER_IDENTIFIER, Kmac256Settings};
use kdf_port::declaration::{
    KdfContextKind, KdfDeclarationError, KdfDomainProfile, KdfIdentifier,
    KdfKeyInputFormDescriptor, KdfMemberDeclaration, KdfOutputSlotInheritance, KdfPlanParams,
    KdfSlotForms, MAX_KDF_CONTEXT_BYTES, MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES,
    MAX_KDF_OUTPUT_BYTES, MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::piece_geometry::CounterLayout;

/// Canonical `kdf-port` member identifier declared by `concrete-kdf-kmac256` ([`KdfIdentifier::Kmac256`]).
pub const KMAC256_DECLARATION_MEMBER: KdfIdentifier = KMAC256_MEMBER_IDENTIFIER;

/// Canonical compatibility-suite KDF identifier bound to `concrete-kdf-kmac256` ([`SuiteKdfIdentifier::Kmac256`]).
pub const KMAC256_SUITE_KDF: SuiteKdfIdentifier = SuiteKdfIdentifier::Kmac256;

/// Canonical Option H1 header-sidecar wrapping suite identifier bound to `concrete-kdf-kmac256` ([`SidecarWrapSuiteIdentifier::Kmac256OptionH1`]).
pub const KMAC256_SIDECAR_WRAP_SUITE: SidecarWrapSuiteIdentifier =
    SidecarWrapSuiteIdentifier::Kmac256OptionH1;

/// Number of inner family selections declared by `concrete-kdf-kmac256` (`0_usize`).
pub const KMAC256_DECLARED_INNER_FAMILY_COUNT: usize = 0_usize;

/// Option H1 post-quantum collision and preimage security strength of `NIST SP 800-185` `KMAC256` in bits (`256_usize`).
pub const KMAC256_SECURITY_STRENGTH_BITS: usize = 256_usize;

/// `Keccak-f[1600]` sponge capacity of `cSHAKE256` / `KMAC256` in bits (`512_usize`).
pub const KMAC256_KECCAK_CAPACITY_BITS: usize = 512_usize;

/// `Keccak[512]` (`1,088`-bit) `bytepad` sponge block rate of `cSHAKE256` / `KMAC256` in bytes (`136_usize`).
pub const KMAC256_KECCAK_RATE_BYTES: usize = 136_usize;

/// Inclusive minimum input-key byte length accepted by `concrete-kdf-kmac256` (`16_usize`, aligned with [`MIN_KDF_KEY_BYTES`]).
pub const KMAC256_MIN_KEY_BYTES: usize = MIN_KDF_KEY_BYTES;

/// Inclusive maximum input-key byte length accepted by `concrete-kdf-kmac256` (`1_024_usize`, aligned with [`MAX_KDF_KEY_BYTES`]).
pub const KMAC256_MAX_KEY_BYTES: usize = MAX_KDF_KEY_BYTES;

/// Inclusive minimum domain-customization byte length accepted by `concrete-kdf-kmac256` (`1_usize`, aligned with [`MIN_KDF_CUSTOMIZATION_BYTES`]).
pub const KMAC256_MIN_CUSTOMIZATION_BYTES: usize = MIN_KDF_CUSTOMIZATION_BYTES;

/// Inclusive maximum domain-customization byte length accepted by `concrete-kdf-kmac256` (`256_usize`, aligned with [`MAX_KDF_CUSTOMIZATION_BYTES`]).
pub const KMAC256_MAX_CUSTOMIZATION_BYTES: usize = MAX_KDF_CUSTOMIZATION_BYTES;

/// Inclusive maximum derivation-context byte length accepted by `concrete-kdf-kmac256` (`262_144_usize`, aligned with [`MAX_KDF_CONTEXT_BYTES`]).
pub const KMAC256_MAX_CONTEXT_BYTES: usize = MAX_KDF_CONTEXT_BYTES;

/// Inclusive minimum derived output byte length emitted by `concrete-kdf-kmac256` (`32_usize`, aligned with [`MIN_KDF_OUTPUT_BYTES`]).
pub const KMAC256_MIN_OUTPUT_BYTES: usize = MIN_KDF_OUTPUT_BYTES;

/// Inclusive maximum derived output byte length emitted by `concrete-kdf-kmac256` (`262_144_usize`, aligned with [`MAX_KDF_OUTPUT_BYTES`]).
pub const KMAC256_MAX_OUTPUT_BYTES: usize = MAX_KDF_OUTPUT_BYTES;

/// Inclusive maximum derived output bit length (`2_097_152_usize`) for `NIST SP 800-185` `right_encode(L)` bit-length framing.
pub const KMAC256_MAX_OUTPUT_BITS: usize = 2_097_152_usize;

/// Already-typed constructor parameters for [`Kmac256StaticDeclaration::from_admitted_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256StaticDeclarationAdmittedParams {
    /// Optional pre-admitted zero-setting configuration record from [`crate::settings`].
    pub admitted_settings: Option<Kmac256Settings>,
}

/// Unvalidated caller-boundary constructor parameters for [`Kmac256StaticDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256StaticDeclarationConstructorParams {
    /// Candidate `kdf-port` member identifier that must equal [`KdfIdentifier::Kmac256`].
    pub member: KdfIdentifier,
    /// Candidate compatibility-suite KDF identifier that must equal [`SuiteKdfIdentifier::Kmac256`].
    pub suite_kdf: SuiteKdfIdentifier,
    /// Candidate header-sidecar wrapping suite identifier that must equal [`SidecarWrapSuiteIdentifier::Kmac256OptionH1`].
    pub sidecar_wrap_suite: SidecarWrapSuiteIdentifier,
    /// Optional pre-admitted zero-setting configuration record from [`crate::settings`].
    pub admitted_settings: Option<Kmac256Settings>,
}

/// Two-arm return type for [`Kmac256StaticDeclaration::try_new`].
pub type Kmac256StaticDeclarationTryNewReturn =
    Result<Kmac256StaticDeclaration, Kmac256DeclarationError>;

/// Pre-fold static member declaration value object for [`KdfIdentifier::Kmac256`] exposing Option H1 capability projections (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-11, BRANCH-STATIC-DECLARATION-TRY-NEW-MEMBER-MISMATCH, BRANCH-STATIC-DECLARATION-TRY-NEW-SUITE-MISMATCH, BRANCH-STATIC-DECLARATION-TRY-NEW-WRAP-SUITE-MISMATCH, BRANCH-STATIC-DECLARATION-ADMITTED-NO-SETTINGS, BRANCH-STATIC-DECLARATION-ADMITTED-WITH-SETTINGS, BRANCH-STATIC-DECLARATION-OPTION-H1-CAPABILITY-SETS
/// // Contract: Kmac256StaticDeclaration refuses mismatched member, suite_kdf, and sidecar_wrap_suite identifiers, admits pre-settings and settings-bound declarations, and projects Option H1 capability sets excluding DecryptedCredential outputs and Public single-use payloads.
/// // Arrange: pre-settings and settings-bound Kmac256StaticDeclaration inputs alongside mismatched Blake3Keyed member, suite_kdf, and sidecar_wrap_suite constructor inputs.
/// // Act: call Kmac256StaticDeclaration::try_new across all five inputs and inspect scalar and Option H1 capability-set projections.
/// // Assert: mismatched identifiers fail closed with exact typed errors, None and Some(settings) declarations project expected scalar flags and pure stateless policies, and capability sets admit 5 capabilities, 7 credential forms, 15 output material kinds (excluding DecryptedCredential), and Secret-only single-use payloads.
/// use boundary_wrappers::secret_wrapper::SecretMaterialKind;
/// use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
/// use concrete_kdf_kmac256::declaration::{
///     Kmac256DeclarationError, Kmac256StaticDeclaration,
///     Kmac256StaticDeclarationConstructorParams,
/// };
/// use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
/// use kdf_port::declaration::{KdfCrashRepetition, KdfFinalityDeclaration, KdfIdentifier};
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
///
/// // Arrange
/// let settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
///     document: serde_json::Value::Object(serde_json::Map::new()),
/// })
/// .unwrap();
///
/// // Act
/// let member_err = Kmac256StaticDeclaration::try_new(Kmac256StaticDeclarationConstructorParams {
///     member: KdfIdentifier::Blake3Keyed,
///     suite_kdf: SuiteKdfIdentifier::Kmac256,
///     sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     admitted_settings: None,
/// });
/// let suite_err = Kmac256StaticDeclaration::try_new(Kmac256StaticDeclarationConstructorParams {
///     member: KdfIdentifier::Kmac256,
///     suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
///     sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     admitted_settings: None,
/// });
/// let wrap_err = Kmac256StaticDeclaration::try_new(Kmac256StaticDeclarationConstructorParams {
///     member: KdfIdentifier::Kmac256,
///     suite_kdf: SuiteKdfIdentifier::Kmac256,
///     sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
///     admitted_settings: None,
/// });
/// let pre_settings =
///     Kmac256StaticDeclaration::try_new(Kmac256StaticDeclarationConstructorParams {
///         member: KdfIdentifier::Kmac256,
///         suite_kdf: SuiteKdfIdentifier::Kmac256,
///         sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         admitted_settings: None,
///     })
///     .unwrap();
/// let with_settings =
///     Kmac256StaticDeclaration::try_new(Kmac256StaticDeclarationConstructorParams {
///         member: KdfIdentifier::Kmac256,
///         suite_kdf: SuiteKdfIdentifier::Kmac256,
///         sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         admitted_settings: Some(settings),
///     })
///     .unwrap();
///
/// // Assert
/// assert_eq!(
///     member_err,
///     Err(Kmac256DeclarationError::MemberMismatch {
///         expected_member: KdfIdentifier::Kmac256,
///         actual_member: KdfIdentifier::Blake3Keyed,
///     })
/// );
/// assert_eq!(
///     suite_err,
///     Err(Kmac256DeclarationError::SuiteIdentifierMismatch {
///         expected_suite_kdf: SuiteKdfIdentifier::Kmac256,
///         actual_suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
///     })
/// );
/// assert_eq!(
///     wrap_err,
///     Err(Kmac256DeclarationError::WrapSuiteMismatch {
///         expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
///     })
/// );
/// assert!(!pre_settings.has_admitted_settings());
/// assert_eq!(pre_settings.admitted_settings(), None);
/// assert_eq!(pre_settings.declared_setting_count(), 0);
/// assert_eq!(pre_settings.declared_inner_family_count(), 0);
/// assert_eq!(
///     pre_settings.finality(),
///     KdfFinalityDeclaration::NoIrreversibleEffect
/// );
/// assert_eq!(
///     pre_settings.crash_repetition(),
///     KdfCrashRepetition::StatelessDeterministic
/// );
/// assert!(with_settings.has_admitted_settings());
/// assert_eq!(with_settings.admitted_settings(), Some(settings));
/// assert_eq!(with_settings.declared_setting_count(), 0);
/// assert_eq!(pre_settings.admitted_capability_choices().len(), 5);
/// assert_eq!(pre_settings.admitted_credential_forms().len(), 7);
/// assert_eq!(pre_settings.admitted_key_material_kinds().len(), 16);
/// assert_eq!(pre_settings.admitted_output_material_kinds().len(), 15);
/// assert!(
///     !pre_settings
///         .admitted_output_material_kinds()
///         .contains(&SecretMaterialKind::DecryptedCredential)
/// );
/// assert_eq!(
///     pre_settings
///         .admitted_single_use_payload_kinds()
///         .into_iter()
///         .collect::<Vec<_>>(),
///     vec![SingleUsePayloadKind::Secret]
/// );
/// assert_eq!(
///     pre_settings
///         .admitted_dual_kem_capsule_forms()
///         .into_iter()
///         .collect::<Vec<_>>(),
///     vec![CapsuleFormDescriptor::AlternativeDDualEntitlement]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256StaticDeclaration {
    pub(super) admitted_settings: Option<Kmac256Settings>,
}

/// Cross-slot invocation-form validation parameters for [`Kmac256ValidatedInvocationForms::try_new`] and [`Kmac256StaticDeclaration::validate_declared_invocation_forms`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256ValidateInvocationFormsParams {
    /// Validated pre-fold stage plan parameters from [`kdf_port::declaration`].
    pub plan_params: KdfPlanParams,
    /// Per-stage input-slot form bundle with explicit nullable `secondary_key`.
    pub slot_forms: KdfSlotForms,
}

/// Two-arm return type for [`Kmac256ValidatedInvocationForms::try_new`] and [`Kmac256StaticDeclaration::validate_declared_invocation_forms`].
pub type Kmac256ValidateInvocationFormsReturn =
    Result<Kmac256ValidatedInvocationForms, Kmac256DeclarationError>;

/// Validated pre-fold Option H1 invocation-form bundle binding plan parameters, slot forms, output provenance, and compatible statement forms (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-11, BRANCH-VALIDATE-INVOCATION-COUNTER-LAYOUT-MISMATCH, BRANCH-VALIDATE-INVOCATION-ADMITTED
/// // Contract: Kmac256ValidatedInvocationForms admits aligned piece-group derivation forms with PieceGroupCounterLayoutAndIdentity provenance and refuses mismatched context vs output CounterLayout values.
/// // Arrange: PublisherPieceGroupKey plan parameters targeting SixtyFourIvSixtyFour output paired with one matching SixtyFourIvSixtyFour context and one mismatched NinetySixIvThirtyTwo context.
/// // Act: validate both invocation-form bundles via Kmac256ValidatedInvocationForms::try_new.
/// // Assert: matching layout returns Ok exposing PieceGroupCounterLayoutAndIdentity provenance and all 3 compatible statement forms, while mismatched layout fails closed with CounterLayoutMismatch.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use concrete_kdf_kmac256::declaration::{
///     Kmac256DeclarationError, Kmac256ValidateInvocationFormsParams,
///     Kmac256ValidatedInvocationForms,
/// };
/// use kdf_port::declaration::{
///     KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfCustomizationPolicy, KdfDomainProfile,
///     KdfInheritedSlotProperty, KdfInputSlot, KdfKeyInputFormDescriptor, KdfOperationMode,
///     KdfOutputFormDescriptor, KdfOutputSlotInheritance, KdfOutputWidthDescriptor, KdfPlanParams,
///     KdfPlanParamsConstructorParams, KdfSlotForms,
/// };
/// use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};
///
/// // Arrange
/// let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits256,
///     target_output_form: KdfOutputFormDescriptor::MultiUsePieceGroupKey {
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     },
/// })
/// .unwrap();
/// let primary_key = KdfKeyInputFormDescriptor::MultiUseSecret {
///     secret_form: SecretFormDescriptor::PublisherDerivationSeed {
///         declared_byte_length: KDF_OUTPUT_512_BYTES,
///     },
/// };
///
/// // Act
/// let admitted = Kmac256ValidatedInvocationForms::try_new(Kmac256ValidateInvocationFormsParams {
///     plan_params: plan_params.clone(),
///     slot_forms: KdfSlotForms {
///         primary_key,
///         secondary_key: None,
///         derivation_context: KdfContextFormDescriptor::DeploymentPieceGroup {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///             group_index_form: GroupIndexForm::EvmAbi,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         },
///     },
/// })
/// .unwrap();
/// let refused = Kmac256ValidatedInvocationForms::try_new(Kmac256ValidateInvocationFormsParams {
///     plan_params,
///     slot_forms: KdfSlotForms {
///         primary_key,
///         secondary_key: None,
///         derivation_context: KdfContextFormDescriptor::DeploymentPieceGroup {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///             group_index_form: GroupIndexForm::EvmAbi,
///             counter_layout: CounterLayout::NinetySixIvThirtyTwo,
///         },
///     },
/// });
///
/// // Assert
/// assert_eq!(
///     admitted.inherited_provenance(),
///     &[KdfOutputSlotInheritance {
///         source_slot: KdfInputSlot::DerivationContext,
///         property: KdfInheritedSlotProperty::PieceGroupCounterLayoutAndIdentity,
///     }]
/// );
/// assert_eq!(admitted.compatible_statement_forms().len(), 3);
/// assert_eq!(
///     refused,
///     Err(Kmac256DeclarationError::CounterLayoutMismatch {
///         context_layout: CounterLayout::NinetySixIvThirtyTwo,
///         output_layout: CounterLayout::SixtyFourIvSixtyFour,
///     })
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256ValidatedInvocationForms {
    pub(super) plan_params: KdfPlanParams,
    pub(super) slot_forms: KdfSlotForms,
    pub(super) inherited_provenance: &'static [KdfOutputSlotInheritance],
    pub(super) compatible_statement_forms: BTreeSet<CompatibilityStatementFormDescriptor>,
}

/// Fieldless collaborator slot for [`super::kmac256_declaration`], holding zero unused handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationDeps {}

/// Trusted caller parameters for [`super::kmac256_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationParams {
    /// Selected `kdf-port` member identifier that must equal [`KdfIdentifier::Kmac256`].
    pub member: KdfIdentifier,
}

/// Trusted payload slot for [`super::kmac256_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationPayload {
    /// Optional pre-admitted zero-setting configuration record from [`crate::settings`].
    pub admitted_settings: Option<Kmac256Settings>,
}

/// Success arm returned by [`super::kmac256_declaration`] pairing the canonical port declaration with [`Kmac256StaticDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationSuccessReturn {
    /// Validated `kdf-port` member capability declaration for [`KdfIdentifier::Kmac256`].
    pub member_declaration: KdfMemberDeclaration,
    /// Concrete-owned static declaration value object exposing Option H1 capability sets.
    pub static_declaration: Kmac256StaticDeclaration,
}

/// Error arm alias returned by [`super::kmac256_declaration`].
pub type Kmac256DeclarationErrorReturn = Kmac256DeclarationError;

/// Two-arm outcome returned by [`super::kmac256_declaration`].
pub type Kmac256DeclarationReturn =
    Result<Kmac256DeclarationSuccessReturn, Kmac256DeclarationErrorReturn>;

/// Standalone trusted four-slot function pointer signature for [`super::kmac256_declaration`].
pub type Kmac256DeclarationFn = fn(
    &Kmac256DeclarationDeps,
    Kmac256DeclarationParams,
    Kmac256DeclarationPayload,
) -> Kmac256DeclarationReturn;

/// Uniquely owned, secret-free, thread-safe pre-fold member-declaration and cross-slot form refusal for `concrete-kdf-kmac256` (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-11, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE, BRANCH-DECLARATION-ERROR-SOURCE-NONE, BRANCH-DECLARATION-CLOSED-SET-ORDER
/// // Contract: Kmac256DeclarationError renders canonical snake-case identifier spellings via Display, delegates Error::source solely on PortDeclaration, and owned declaration records order None before Some(settings).
/// // Arrange: a direct MemberMismatch error, a PortDeclaration error wrapping EmptyCustomDomainLabel, and pre-settings vs settings-bound Kmac256StaticDeclaration values.
/// // Act: format both errors via Display, query Error::source, and compare static declaration records under Ord.
/// // Assert: Display uses canonical "kmac256" and "blake3_keyed" spellings, direct error source is None while PortDeclaration delegates to KdfDeclarationError, and None < Some(settings) holds.
/// use std::error::Error;
///
/// use concrete_kdf_kmac256::declaration::{
///     Kmac256DeclarationError, Kmac256StaticDeclaration, Kmac256StaticDeclarationAdmittedParams,
/// };
/// use concrete_kdf_kmac256::settings::{Kmac256Settings, Kmac256SettingsConstructorParams};
/// use kdf_port::declaration::{KdfDeclarationError, KdfIdentifier};
///
/// // Arrange
/// let direct_err = Kmac256DeclarationError::MemberMismatch {
///     expected_member: KdfIdentifier::Kmac256,
///     actual_member: KdfIdentifier::Blake3Keyed,
/// };
/// let delegated_err =
///     Kmac256DeclarationError::PortDeclaration(KdfDeclarationError::EmptyCustomDomainLabel);
/// let settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
///     document: serde_json::Value::Object(serde_json::Map::new()),
/// })
/// .unwrap();
/// let without_settings = Kmac256StaticDeclaration::from_admitted_settings(
///     Kmac256StaticDeclarationAdmittedParams {
///         admitted_settings: None,
///     },
/// );
/// let with_settings = Kmac256StaticDeclaration::from_admitted_settings(
///     Kmac256StaticDeclarationAdmittedParams {
///         admitted_settings: Some(settings),
///     },
/// );
///
/// // Act
/// let direct_text = direct_err.to_string();
/// let delegated_source = delegated_err
///     .source()
///     .and_then(|src| src.downcast_ref::<KdfDeclarationError>());
///
/// // Assert
/// assert!(direct_text.contains("kmac256"));
/// assert!(direct_text.contains("blake3_keyed"));
/// assert!(direct_err.source().is_none());
/// assert_eq!(
///     delegated_source,
///     Some(&KdfDeclarationError::EmptyCustomDomainLabel)
/// );
/// assert!(without_settings < with_settings);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kmac256DeclarationError {
    /// Requested `kdf-port` member identifier disagreed with [`KdfIdentifier::Kmac256`].
    MemberMismatch {
        /// Expected member identifier ([`KdfIdentifier::Kmac256`]).
        expected_member: KdfIdentifier,
        /// Actual non-`Kmac256` member identifier supplied by the caller.
        actual_member: KdfIdentifier,
    },
    /// Compatibility-suite KDF identifier disagreed with [`SuiteKdfIdentifier::Kmac256`].
    SuiteIdentifierMismatch {
        /// Expected compatibility-suite KDF identifier ([`SuiteKdfIdentifier::Kmac256`]).
        expected_suite_kdf: SuiteKdfIdentifier,
        /// Actual non-`Kmac256` compatibility-suite KDF identifier supplied by the caller.
        actual_suite_kdf: SuiteKdfIdentifier,
    },
    /// Header-sidecar wrapping suite identifier disagreed with Option H1 [`SidecarWrapSuiteIdentifier::Kmac256OptionH1`].
    WrapSuiteMismatch {
        /// Expected Option H1 sidecar wrapping suite ([`SidecarWrapSuiteIdentifier::Kmac256OptionH1`]).
        expected_wrap_suite: SidecarWrapSuiteIdentifier,
        /// Actual classical sidecar wrapping suite rejected by `concrete-kdf-kmac256`.
        actual_wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Single-key derivation profile supplied a non-`None` `secondary_key` slot form.
    UnexpectedSecondaryKeySlot {
        /// Single-key domain profile refusing a secondary key slot.
        domain_profile: KdfDomainProfile,
        /// Unexpected secondary key input form descriptor supplied on `KdfSlotForms`.
        secondary_key_form: KdfKeyInputFormDescriptor,
    },
    /// Dual-PRF combiner profile omitted the required `secondary_key` slot form.
    MissingSecondaryKeySlot {
        /// Dual-PRF combiner domain profile requiring a secondary key slot.
        domain_profile: KdfDomainProfile,
    },
    /// Derivation-context slot kind disagreed with `domain_profile.required_context_kind()`.
    ContextKindMismatch {
        /// Domain profile enforcing a specific structured or pairwise context kind.
        domain_profile: KdfDomainProfile,
        /// Context kind required by `domain_profile`.
        expected_context_kind: KdfContextKind,
        /// Actual context kind carried by `slot_forms.derivation_context`.
        actual_context_kind: KdfContextKind,
    },
    /// Piece-group derivation context `CounterLayout` disagreed with the target output piece-group key `CounterLayout`.
    CounterLayoutMismatch {
        /// Cipher counter layout declared on `DeploymentPieceGroup` derivation context.
        context_layout: CounterLayout,
        /// Cipher counter layout declared on the target `PieceGroupKeyFormDescriptor` output.
        output_layout: CounterLayout,
    },
    /// Header-sidecar wrapping primary key `CredentialForm` disagreed with the `SidecarParameterSetGroup` context `CredentialForm`.
    SidecarCredentialFormMismatch {
        /// Optional `CredentialForm` projected from `slot_forms.primary_key` (`None` for raw secret wrappers).
        primary_key_credential_form: Option<CredentialForm>,
        /// Mandatory `CredentialForm` bound on the `SidecarParameterSetGroup` derivation context.
        context_credential_form: CredentialForm,
    },
    /// `KemEncapsulatedKey` primary FO pre-key seed byte width disagreed with `C12_MP_ENCAPSULATED_KEY_BYTES` (`64`).
    LatticeFoSeedWidthMismatch {
        /// Required `64`-byte (`512`-bit) `C12-MP` FO pre-key seed width.
        expected_bytes: usize,
        /// Actual declared byte length of `slot_forms.primary_key`.
        actual_bytes: usize,
    },
    /// `AlternativeDDualKem` primary and secondary halves did not pair a `C12-MP` (`Cat5` or `Cat3`) lattice primary key with a `BonehBoyenBls12_381Entitlement` secondary key.
    DualKemHalfFormMismatch {
        /// Optional `CredentialForm` projected from `slot_forms.primary_key`.
        primary_credential_form: Option<CredentialForm>,
        /// Optional `CredentialForm` projected from `slot_forms.secondary_key`.
        secondary_credential_form: Option<CredentialForm>,
    },
    /// `Q17gHybridKem` primary and secondary shared-secret byte widths disagreed with `(32, 48)`.
    Q17gHybridHalfWidthMismatch {
        /// Declared byte width of `slot_forms.primary_key` (expected `32` for `ML-KEM-1024`).
        primary_bytes: usize,
        /// Declared byte width of `slot_forms.secondary_key` (expected `48` for `P-384`).
        secondary_bytes: usize,
    },
    /// Scoped `SingleUseSecret` output `IdentityScope` disagreed with `slot_forms.primary_key.identity_scope()`.
    InheritedIdentityScopeMismatch {
        /// Optional `IdentityScope` carried by `slot_forms.primary_key` (`None` when unscoped).
        primary_scope: Option<IdentityScope>,
        /// Target `IdentityScope` (`Asset` or `Entitlement`) requested on the `SingleUseSecret` output form.
        output_scope: IdentityScope,
    },
    /// Underlying `kdf-port` slot-form or member-declaration refusal surfaced intact.
    PortDeclaration(KdfDeclarationError),
}

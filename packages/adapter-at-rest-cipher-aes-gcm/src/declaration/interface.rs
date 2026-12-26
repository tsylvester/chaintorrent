//! Declared inner-selection constants, immutable inner selection records, holder-scoped declaration record, four-slot declaration signature types, named return aliases, and secret-free declaration refusal surface for [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclaration, AtRestCipherDeclarationError,
    AtRestCipherOperation, AtRestCipherPlanParams, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestPlaintextFormDescriptor, DeviceCustodyRole,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationError, ClockIdentifier,
    ClockRequestForm, ClockStagePlanParams, ClockTimestampForm,
};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationError, EntropyDrawBounds, EntropyDrawFormDescriptor,
    EntropyHandleScope, EntropyIdentifier, EntropyRequestFormDescriptor,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::AES_256_GCM_NONCE_BYTES;

use crate::settings::Aes256GcmAtRestSettings;

/// `96`-bit (`12`-byte) fresh per-seal `AES-256-GCM` nonce width drawn from `entropy-port` (`CR-07`).
pub const AES_256_GCM_NONCE_ENTROPY_BYTES: usize = AES_256_GCM_NONCE_BYTES;

/// `256`-bit (`32`-byte) managed key-slot key width drawn from `entropy-port` for `HolderManagedSlot` purposes (`CR-07`).
pub const AES_256_GCM_KEY_SLOT_ENTROPY_BYTES: usize = AT_REST_AES_256_KEY_BYTES;

/// `512`-bit (`64`-byte) `ciphertext_custody_id` and `key_slot_id` identifier width drawn from `entropy-port` (`CR-07`).
pub const AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Narrowed inclusive minimum draw width (`12` bytes) for the adapter's least-authority inner `EntropyHandleScope`.
pub const AES_256_GCM_MIN_ENTROPY_DRAW_BYTES: usize = AES_256_GCM_NONCE_ENTROPY_BYTES;

/// Narrowed inclusive maximum draw width (`64` bytes) for the adapter's least-authority inner `EntropyHandleScope`.
pub const AES_256_GCM_MAX_ENTROPY_DRAW_BYTES: usize = AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES;

/// Fixed least-authority inner `clock-port` scope (`MonotonicReadOnly`) for deadline tracking without wall-clock or sleep authority.
pub const AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE: ClockAuthorityScope =
    ClockAuthorityScope::MonotonicReadOnly;

/// Fixed least-authority inner `clock-port` request form (`MonotonicSample`) for elapsed deadline sampling.
pub const AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM: ClockRequestForm =
    ClockRequestForm::MonotonicSample;

const _: () = assert!(AES_256_GCM_NONCE_ENTROPY_BYTES == 12);
const _: () = assert!(AES_256_GCM_KEY_SLOT_ENTROPY_BYTES == 32);
const _: () = assert!(AES_256_GCM_CUSTODY_ID_ENTROPY_BYTES == 64);
const _: () = assert!(
    AES_256_GCM_MIN_ENTROPY_DRAW_BYTES <= AES_256_GCM_KEY_SLOT_ENTROPY_BYTES
        && AES_256_GCM_KEY_SLOT_ENTROPY_BYTES <= AES_256_GCM_MAX_ENTROPY_DRAW_BYTES
);

/// Immutable inner `entropy-port` selection narrowed to `[12, 64]`-byte least-authority bounds for `EntropyIdentifier::Os` (`CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, BRANCH-INNER-ENTROPY-ADMIT-NARROWED, BRANCH-INNER-ENTROPY-REFUSE-INSUFFICIENT-BOUNDS
/// // Contract: Aes256GcmInnerEntropySelection narrows an enclosing Os entropy declaration to [12, 64] bytes and refuses narrower bounds.
/// // Arrange: an Aes256GcmAtRestDeclaration from settings, a wide [1, 4096] EntropyDeclaration, and a narrow [16, 64] EntropyDeclaration.
/// // Act: call validate_entropy_declaration on both declarations.
/// // Assert: the wide declaration narrows to [12, 64] bytes while the narrow declaration returns InnerEntropyDeclaration(HandleScopeExceedsBounds).
/// use adapter_at_rest_cipher_aes_gcm::declaration::{
///     AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
///     Aes256GcmAtRestDeclarationError, DeclareAes256GcmAtRestCipherDeps,
///     DeclareAes256GcmAtRestCipherParams, DeclareAes256GcmAtRestCipherPayload,
///     declare_aes_256_gcm_at_rest_cipher,
/// };
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationError,
///     EntropyDeclarationOrigin, EntropyEffectProfile, EntropyIdentifier, EntropyInnerSelections,
///     EntropyOutputInheritance, EntropyPostAdmissionFailureCapability, EntropySlotRelation,
/// };
///
/// // Arrange
/// let settings = admit_aes_256_gcm_at_rest_settings(
///     &AdmitAes256GcmAtRestSettingsDeps {},
///     AdmitAes256GcmAtRestSettingsParams {},
///     serde_json::json!({
///         "schema_version": "v1",
///         "allowed_purposes": ["in_flight_lease"]
///     }),
/// )
/// .expect("valid settings")
/// .settings;
/// let declaration = declare_aes_256_gcm_at_rest_cipher(
///     &DeclareAes256GcmAtRestCipherDeps {},
///     DeclareAes256GcmAtRestCipherParams {},
///     DeclareAes256GcmAtRestCipherPayload { settings },
/// )?
/// .declaration;
/// let wide = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
///     identifier: EntropyIdentifier::Os,
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 4096,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///     inner_selections: EntropyInnerSelections::None,
///     effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///     post_admission_failure: EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///     origin: EntropyDeclarationOrigin::Static,
/// })
/// .map_err(Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration)?;
/// let narrow = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
///     identifier: EntropyIdentifier::Os,
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 64,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///     inner_selections: EntropyInnerSelections::None,
///     effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///     post_admission_failure: EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///     origin: EntropyDeclarationOrigin::Static,
/// })
/// .map_err(Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration)?;
///
/// // Act
/// let selection = declaration.inner_entropy_selection();
/// let narrowed = selection.validate_entropy_declaration(&wide)?;
/// let refused = selection.validate_entropy_declaration(&narrow);
///
/// // Assert
/// assert_eq!(
///     narrowed.draw_bounds().min_draw_byte_length(),
///     AES_256_GCM_MIN_ENTROPY_DRAW_BYTES
/// );
/// assert_eq!(
///     narrowed.draw_bounds().max_draw_byte_length(),
///     AES_256_GCM_MAX_ENTROPY_DRAW_BYTES
/// );
/// assert_eq!(
///     refused,
///     Err(Aes256GcmAtRestDeclarationError::InnerEntropyDeclaration(
///         EntropyDeclarationError::HandleScopeExceedsBounds {
///             allowed_bounds: narrow.draw_bounds(),
///             requested_bounds: selection.required_draw_bounds(),
///         }
///     ))
/// );
/// Ok::<(), Aes256GcmAtRestDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmInnerEntropySelection {
    pub(super) member_identifier: EntropyIdentifier,
    pub(super) required_draw_bounds: EntropyDrawBounds,
    pub(super) required_handle_scope: EntropyHandleScope,
    pub(super) required_request_forms: BTreeSet<EntropyRequestFormDescriptor>,
    pub(super) expected_draw_forms: BTreeSet<EntropyDrawFormDescriptor>,
}

/// Immutable inner `clock-port` selection narrowed to `ClockAuthorityScope::MonotonicReadOnly` and `ClockRequestForm::MonotonicSample` for `ClockIdentifier::OsClock`.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, BRANCH-INNER-CLOCK-ADMIT-NARROWED, BRANCH-INNER-CLOCK-REFUSE-INSUFFICIENT-SCOPE
/// // Contract: Aes256GcmInnerClockSelection narrows a monotonic-capable ClockDeclaration to MonotonicReadOnly and refuses WallClockReadOnly.
/// // Arrange: an Aes256GcmAtRestDeclaration, a WallAndMonotonicReadOnly ClockDeclaration accepting MonotonicSample, and a WallClockReadOnly ClockDeclaration.
/// // Act: invoke validate_clock_declaration on both clock declarations.
/// // Assert: the monotonic-capable declaration narrows strictly to MonotonicReadOnly + {MonotonicSample} and WallClockReadOnly returns InsufficientInnerClockAuthorityScope.
/// use std::collections::BTreeSet;
/// use adapter_at_rest_cipher_aes_gcm::declaration::{
///     Aes256GcmAtRestDeclarationError, DeclareAes256GcmAtRestCipherDeps,
///     DeclareAes256GcmAtRestCipherParams, DeclareAes256GcmAtRestCipherPayload,
///     declare_aes_256_gcm_at_rest_cipher,
/// };
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
///     ClockRequestForm,
/// };
///
/// // Arrange
/// let settings = admit_aes_256_gcm_at_rest_settings(
///     &AdmitAes256GcmAtRestSettingsDeps {},
///     AdmitAes256GcmAtRestSettingsParams {},
///     serde_json::json!({
///         "schema_version": "v1",
///         "allowed_purposes": ["in_flight_lease"]
///     }),
/// )
/// .expect("valid settings")
/// .settings;
/// let declaration = declare_aes_256_gcm_at_rest_cipher(
///     &DeclareAes256GcmAtRestCipherDeps {},
///     DeclareAes256GcmAtRestCipherParams {},
///     DeclareAes256GcmAtRestCipherPayload { settings },
/// )?
/// .declaration;
/// let wide_clock = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([
///         ClockRequestForm::WallClockSample,
///         ClockRequestForm::MonotonicSample,
///     ]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })
/// .map_err(Aes256GcmAtRestDeclarationError::InnerClockDeclaration)?;
/// let wall_only = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallClockReadOnly,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })
/// .map_err(Aes256GcmAtRestDeclarationError::InnerClockDeclaration)?;
///
/// // Act
/// let selection = declaration.inner_clock_selection();
/// let narrowed = selection.validate_clock_declaration(&wide_clock)?;
/// let refused = selection.validate_clock_declaration(&wall_only);
///
/// // Assert
/// assert_eq!(
///     narrowed.granted_authority_scope(),
///     ClockAuthorityScope::MonotonicReadOnly
/// );
/// assert_eq!(
///     narrowed.accepted_request_forms(),
///     &BTreeSet::from([ClockRequestForm::MonotonicSample])
/// );
/// assert_eq!(
///     refused,
///     Err(Aes256GcmAtRestDeclarationError::InsufficientInnerClockAuthorityScope {
///         required_scope: ClockAuthorityScope::MonotonicReadOnly,
///         granted_scope: ClockAuthorityScope::WallClockReadOnly,
///     })
/// );
/// Ok::<(), Aes256GcmAtRestDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmInnerClockSelection {
    pub(super) member_identifier: ClockIdentifier,
    pub(super) required_authority_scope: ClockAuthorityScope,
    pub(super) required_request_forms: BTreeSet<ClockRequestForm>,
    pub(super) expected_output_forms: BTreeSet<ClockTimestampForm>,
    pub(super) stage_plan_params: ClockStagePlanParams,
}

/// Parameter record pairing an [`AtRestPlaintextFormDescriptor`] with its target [`AtRestContextFormDescriptor`] for holder-scoped custody admission (`CR-07`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmPlaintextAdmissionParams {
    /// Custody plaintext form descriptor checked against family custody rules and holder-scoped byte bounds.
    pub plaintext_form: AtRestPlaintextFormDescriptor,
    /// Target associated-data context form descriptor checked against the holder's admitted context forms.
    pub context_form: AtRestContextFormDescriptor,
}

/// Immutable holder-scoped declaration binding admitted [`Aes256GcmAtRestSettings`] to [`AtRestCipherDeclaration`] and fixed inner `entropy-port` and `clock-port` selections (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARE-PAIRWISE-ONLY-SCOPE, BRANCH-DECLARATION-ACCESSOR-PROJECTIONS, BRANCH-PLAN-PARAMS-ADMITTED, BRANCH-PLAINTEXT-ADMITTED
/// // Contract: Aes256GcmAtRestDeclaration scoped to PairwiseReaderSync admits Reader pairwise plans and RecipientEnvelopeSecret plaintext while omitting 32-byte key-slot entropy.
/// // Arrange: PairwiseReaderSync-only settings admitted for Reader with a RecipientEnvelopeSecret plaintext form and PairwiseMlKem1024ReaderEvm context form.
/// // Act: build Aes256GcmAtRestDeclaration, validate stage plan params, and validate plaintext for context.
/// // Assert: identifier is Aes256Gcm, entropy request forms omit 32-byte draws, IssuanceSecret is excluded, and both plan params and plaintext form are admitted.
/// use adapter_at_rest_cipher_aes_gcm::declaration::{
///     Aes256GcmAtRestDeclarationError, Aes256GcmPlaintextAdmissionParams,
///     DeclareAes256GcmAtRestCipherDeps, DeclareAes256GcmAtRestCipherParams,
///     DeclareAes256GcmAtRestCipherPayload, declare_aes_256_gcm_at_rest_cipher,
/// };
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use at_rest_cipher_port::declaration::{
///     AtRestCipherIdentifier, AtRestCipherOperation, AtRestCipherPlanParams,
///     AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestCustodyPurpose,
///     AtRestKeyBindingMode, AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind,
///     DeviceCustodyRole,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use entropy_port::declaration::EntropyRequestFormDescriptor;
///
/// // Arrange
/// let settings = admit_aes_256_gcm_at_rest_settings(
///     &AdmitAes256GcmAtRestSettingsDeps {},
///     AdmitAes256GcmAtRestSettingsParams {},
///     serde_json::json!({
///         "schema_version": "v1",
///         "allowed_purposes": ["pairwise_reader_sync"],
///         "allowed_device_roles": ["reader"]
///     }),
/// )
/// .expect("valid pairwise settings")
/// .settings;
/// let plan_params = AtRestCipherPlanParams {
///     operation: AtRestCipherOperation::Seal,
///     purpose: AtRestCustodyPurpose::PairwiseReaderSync,
///     suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
///     key_binding_mode: AtRestKeyBindingMode::PairwiseSessionDerived,
///     device_role: Some(DeviceCustodyRole::Reader),
/// };
/// let plaintext_form = AtRestPlaintextFormDescriptor::SecretBuffer {
///     secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
///         declared_byte_length: 64,
///     },
/// };
///
/// // Act
/// let declaration = declare_aes_256_gcm_at_rest_cipher(
///     &DeclareAes256GcmAtRestCipherDeps {},
///     DeclareAes256GcmAtRestCipherParams {},
///     DeclareAes256GcmAtRestCipherPayload { settings },
/// )?
/// .declaration;
/// let admitted_plan = declaration.validate_stage_plan_params(plan_params)?;
/// let admitted_plaintext = declaration.validate_plaintext_for_context(
///     Aes256GcmPlaintextAdmissionParams {
///         plaintext_form,
///         context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(declaration.member_identifier(), AtRestCipherIdentifier::Aes256Gcm);
/// assert!(!declaration
///     .inner_entropy_selection()
///     .required_request_forms()
///     .contains(&EntropyRequestFormDescriptor::FreshDraw {
///         draw_byte_length: 32,
///     }));
/// assert!(!declaration.admits_plaintext_target_kind(AtRestPlaintextTargetKind::IssuanceSecret));
/// assert_eq!(admitted_plan, plan_params);
/// assert_eq!(admitted_plaintext, plaintext_form);
/// Ok::<(), Aes256GcmAtRestDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256GcmAtRestDeclaration {
    pub(super) member_declaration: AtRestCipherDeclaration,
    pub(super) settings: Aes256GcmAtRestSettings,
    pub(super) inner_entropy_selection: Aes256GcmInnerEntropySelection,
    pub(super) inner_clock_selection: Aes256GcmInnerClockSelection,
}

/// Fieldless collaborator slot for [`super::declare_aes_256_gcm_at_rest_cipher`], carrying zero unused handles and zero production `Default` impl.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256GcmAtRestCipherDeps {}

/// Fieldless trusted caller parameter slot for [`super::declare_aes_256_gcm_at_rest_cipher`], carrying zero production `Default` impl.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256GcmAtRestCipherParams {}

/// Trusted payload carrying admitted holder-scoped [`Aes256GcmAtRestSettings`] into [`super::declare_aes_256_gcm_at_rest_cipher`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256GcmAtRestCipherPayload {
    /// Admitted holder-scoped adapter settings from [`crate::settings`].
    pub settings: Aes256GcmAtRestSettings,
}

/// Success return record emitted by [`super::declare_aes_256_gcm_at_rest_cipher`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256GcmAtRestCipherSuccessReturn {
    /// Immutable holder-scoped `AES-256-GCM` adapter declaration.
    pub declaration: Aes256GcmAtRestDeclaration,
}

/// Error return alias for [`super::declare_aes_256_gcm_at_rest_cipher`].
pub type DeclareAes256GcmAtRestCipherErrorReturn = Aes256GcmAtRestDeclarationError;

/// Two-arm return type for [`super::declare_aes_256_gcm_at_rest_cipher`].
pub type DeclareAes256GcmAtRestCipherReturn =
    Result<DeclareAes256GcmAtRestCipherSuccessReturn, DeclareAes256GcmAtRestCipherErrorReturn>;

/// Standalone four-slot function signature for [`super::declare_aes_256_gcm_at_rest_cipher`].
pub type DeclareAes256GcmAtRestCipherFn = fn(
    &DeclareAes256GcmAtRestCipherDeps,
    DeclareAes256GcmAtRestCipherParams,
    DeclareAes256GcmAtRestCipherPayload,
) -> DeclareAes256GcmAtRestCipherReturn;

/// Two-arm return alias for inner `entropy-port` declaration narrowing and validation.
pub type Aes256GcmInnerEntropyDeclarationReturn =
    Result<EntropyDeclaration, Aes256GcmAtRestDeclarationError>;

/// Two-arm return alias for inner `clock-port` declaration narrowing and validation.
pub type Aes256GcmInnerClockDeclarationReturn =
    Result<ClockDeclaration, Aes256GcmAtRestDeclarationError>;

/// Two-arm return alias for holder-scoped stage plan-parameter validation.
pub type Aes256GcmPlanAdmissionReturn =
    Result<AtRestCipherPlanParams, Aes256GcmAtRestDeclarationError>;

/// Two-arm return alias for holder-scoped plaintext and context admission validation.
pub type Aes256GcmPlaintextAdmissionReturn =
    Result<AtRestPlaintextFormDescriptor, Aes256GcmAtRestDeclarationError>;

/// Uniquely owned thread-safe secret-free pre-run declaration refusal for `adapter-at-rest-cipher-aes-gcm` (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v3, IW-05@v3, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE, BRANCH-PLAINTEXT-REFUSE-MEMORY-ONLY-OR-POLICY
/// // Contract: Aes256GcmAtRestDeclarationError formats secret-free diagnostics and exposes upstream PortDeclaration causes via Error::source while local variants return None.
/// // Arrange: a HolderKeyring Root declaration, a MemoryOnly EntropyDraw plaintext form, and an excluded PairwiseMlKem1024ReaderEvm context form.
/// // Act: validate both requests via validate_plaintext_for_context and inspect Display and Error::source on both refusals.
/// // Assert: MemoryOnly refusal downcasts source() to AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused and unadmitted context returns None from source().
/// use std::error::Error;
/// use adapter_at_rest_cipher_aes_gcm::declaration::{
///     Aes256GcmAtRestDeclarationError, Aes256GcmPlaintextAdmissionParams,
///     DeclareAes256GcmAtRestCipherDeps, DeclareAes256GcmAtRestCipherParams,
///     DeclareAes256GcmAtRestCipherPayload, declare_aes_256_gcm_at_rest_cipher,
/// };
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     admit_aes_256_gcm_at_rest_settings,
/// };
/// use at_rest_cipher_port::declaration::{
///     AtRestCipherDeclarationError, AtRestContextFormDescriptor, AtRestPlaintextFormDescriptor,
///     AtRestPlaintextTargetKind,
/// };
/// use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
///
/// // Arrange
/// let settings = admit_aes_256_gcm_at_rest_settings(
///     &AdmitAes256GcmAtRestSettingsDeps {},
///     AdmitAes256GcmAtRestSettingsParams {},
///     serde_json::json!({
///         "schema_version": "v1",
///         "allowed_purposes": ["holder_keyring"],
///         "allowed_device_roles": ["root"]
///     }),
/// )
/// .expect("valid root keyring settings")
/// .settings;
/// let declaration = declare_aes_256_gcm_at_rest_cipher(
///     &DeclareAes256GcmAtRestCipherDeps {},
///     DeclareAes256GcmAtRestCipherParams {},
///     DeclareAes256GcmAtRestCipherPayload { settings },
/// )
/// .expect("valid declaration")
/// .declaration;
/// let memory_only_form = AtRestPlaintextFormDescriptor::SecretBuffer {
///     secret_form: SecretFormDescriptor::EntropyDraw {
///         declared_byte_length: 32,
///     },
/// };
///
/// // Act
/// let port_err = declaration
///     .validate_plaintext_for_context(Aes256GcmPlaintextAdmissionParams {
///         plaintext_form: memory_only_form,
///         context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
///     })
///     .expect_err("MemoryOnly secret must be refused");
/// let local_err = declaration
///     .validate_plaintext_for_context(Aes256GcmPlaintextAdmissionParams {
///         plaintext_form: memory_only_form,
///         context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
///     })
///     .expect_err("unadmitted context form must be refused");
/// let recovered = port_err
///     .source()
///     .and_then(|src| src.downcast_ref::<AtRestCipherDeclarationError>());
///
/// // Assert
/// assert_eq!(
///     recovered,
///     Some(&AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
///         target_kind: AtRestPlaintextTargetKind::SecretBuffer,
///         material_kind: Some(SecretMaterialKind::EntropyDraw),
///     })
/// );
/// assert!(!port_err.to_string().is_empty());
/// assert_eq!(
///     local_err,
///     Aes256GcmAtRestDeclarationError::ContextFormNotAdmittedByHolderScope {
///         context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
///     }
/// );
/// assert!(local_err.to_string().contains("pairwise_ml_kem_1024_reader_evm"));
/// assert!(local_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aes256GcmAtRestDeclarationError {
    /// Upstream `at_rest_cipher_port::declaration` refusal preserved unchanged and exposed via `std::error::Error::source`.
    PortDeclaration(AtRestCipherDeclarationError),
    /// Upstream `entropy_port::declaration` refusal preserved unchanged and exposed via `std::error::Error::source`.
    InnerEntropyDeclaration(EntropyDeclarationError),
    /// Upstream `clock_port::declaration` refusal preserved unchanged and exposed via `std::error::Error::source`.
    InnerClockDeclaration(ClockDeclarationError),
    /// Stage plan requested an [`AtRestCipherOperation`] excluded by the holder's narrowed settings (`IW-05`).
    OperationNotAdmittedByHolderScope {
        /// Refused cipher operation.
        operation: AtRestCipherOperation,
    },
    /// Stage plan requested an [`AtRestCustodyPurpose`] excluded by the holder's narrowed settings (`IW-05`).
    PurposeNotAdmittedByHolderScope {
        /// Refused custody purpose.
        purpose: AtRestCustodyPurpose,
    },
    /// Stage plan requested a [`DeviceCustodyRole`] excluded by the holder's narrowed settings (`IW-05`).
    DeviceRoleNotAdmittedByHolderScope {
        /// Refused device custody role.
        role: DeviceCustodyRole,
    },
    /// Plaintext admission requested an [`AtRestContextFormDescriptor`] outside the holder's admitted context set (`IW-05`).
    ContextFormNotAdmittedByHolderScope {
        /// Refused associated-data context form descriptor.
        context_form: AtRestContextFormDescriptor,
    },
    /// Validated plaintext form descriptor's maximum staged byte width exceeded the holder's narrowed `max_plaintext_bytes` ceiling (`CR-07`).
    PlaintextExceedsHolderMaxBytes {
        /// Maximum plaintext byte width declared by the plaintext form descriptor.
        required_max_bytes: usize,
        /// Narrowed holder maximum plaintext byte ceiling.
        holder_max_plaintext_bytes: usize,
    },
    /// Inner `clock-port` declaration lacked the required least-authority monotonic scope.
    InsufficientInnerClockAuthorityScope {
        /// Minimum [`ClockAuthorityScope`] required by the adapter (`MonotonicReadOnly`).
        required_scope: ClockAuthorityScope,
        /// Actual [`ClockAuthorityScope`] granted by the inner clock declaration.
        granted_scope: ClockAuthorityScope,
    },
    /// Inner `clock-port` declaration omitted acceptance of a required [`ClockRequestForm`].
    UnsupportedInnerClockRequestForm {
        /// Required [`ClockRequestForm`] absent from the inner clock declaration.
        required_form: ClockRequestForm,
    },
}

pub(super) type InnerEntropySelectionBuildReturn =
    Result<Aes256GcmInnerEntropySelection, Aes256GcmAtRestDeclarationError>;

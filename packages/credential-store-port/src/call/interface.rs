//! Collaborator-map aliases, standalone four-slot family-call inputs, post-invoke receipt-attribution error, and direct `Send`-future call signature aliases for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreStagePlanParams,
    WrappingKeySlotId,
};
use crate::error::CredentialStoreError;
use crate::port::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope, CredentialStoreOutput,
    ICredentialStorePort,
};

/// Post-fold composition-root shared handle to a dynamically dispatchable [`ICredentialStorePort`] member (`IW-04`).
pub type CredentialStoreMemberHandle = Arc<dyn ICredentialStorePort>;

/// Deterministic closed-set map from [`CredentialStoreIdentifier`] to constructed [`CredentialStoreMemberHandle`].
pub type CredentialStoreMemberMap =
    BTreeMap<CredentialStoreIdentifier, CredentialStoreMemberHandle>;

/// Collaborator bundle passed to [`super::call_credential_store`] holding constructed operating-system keystore port handles keyed by [`CredentialStoreIdentifier`] (`IW-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-DEPS-DEBUG-REGISTERED-IDENTIFIERS
/// // Contract: CredentialStoreCallDeps formats registered CredentialStoreIdentifier keys in ascending BTreeMap order via CredentialStoreIdentifier::name without requiring Debug on dyn ICredentialStorePort.
/// // Arrange: an empty CredentialStoreCallDeps and a CredentialStoreCallDeps holding LinuxSecretService and MacosKeychain handles.
/// // Act: format both values via std::fmt::Debug.
/// // Assert: empty deps lists zero members, and populated deps renders macos_keychain ahead of linux_secret_service without Rust variant Debug names.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
///
/// use credential_store_port::call::{
///     CredentialStoreCallDeps, CredentialStoreMemberHandle, CredentialStoreMemberMap,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreIdentifier, CredentialStoreOperationKind,
/// };
/// use credential_store_port::error::{
///     CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
///     PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
/// };
/// use credential_store_port::port::{
///     CredentialStoreCallFuture, CredentialStorePortParams, CredentialStorePortPayload,
///     CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
///     CredentialStoreSlotInspectPayload, ICredentialStorePort,
/// };
///
/// struct NonDebugPort;
///
/// impl ICredentialStorePort for NonDebugPort {
///     fn invoke<'a>(
///         &'a self,
///         params: CredentialStorePortParams,
///         payload: CredentialStorePortPayload,
///     ) -> CredentialStoreCallFuture<'a> {
///         Box::pin(std::future::ready(Err(
///             CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
///                 disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
///                 operation_kind: params.stage_plan_params.operation_kind(),
///                 detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
///                 unconsumed_inputs: payload.into_unconsumed_inputs(),
///             }),
///         )))
///     }
///
///     fn inspect_slot<'a>(
///         &'a self,
///         _params: CredentialStoreSlotInspectParams,
///         _payload: CredentialStoreSlotInspectPayload,
///     ) -> CredentialStoreSlotInspectFuture<'a> {
///         Box::pin(std::future::ready(Err(
///             CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
///                 disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
///                 operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
///                 detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
///                 unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
///             }),
///         )))
///     }
/// }
///
/// // Arrange
/// let empty_deps = CredentialStoreCallDeps {
///     members: CredentialStoreMemberMap::new(),
/// };
/// let linux_handle: CredentialStoreMemberHandle = Arc::new(NonDebugPort);
/// let macos_handle: CredentialStoreMemberHandle = Arc::new(NonDebugPort);
/// let populated_deps = CredentialStoreCallDeps {
///     members: BTreeMap::from([
///         (CredentialStoreIdentifier::LinuxSecretService, linux_handle),
///         (CredentialStoreIdentifier::MacosKeychain, macos_handle),
///     ]),
/// };
///
/// // Act
/// let empty_debug = format!("{empty_deps:?}");
/// let populated_debug = format!("{populated_deps:?}");
///
/// // Assert
/// assert!(empty_debug.contains("CredentialStoreCallDeps"));
/// assert!(empty_debug.contains("[]"));
/// assert!(populated_debug.contains("\"macos_keychain\""));
/// assert!(populated_debug.contains("\"linux_secret_service\""));
/// assert!(
///     populated_debug.find("\"macos_keychain\"")
///         < populated_debug.find("\"linux_secret_service\"")
/// );
/// assert!(!populated_debug.contains("MacosKeychain"));
/// ```
#[derive(Clone)]
pub struct CredentialStoreCallDeps {
    /// Constructed operating-system keystore adapter port handles keyed by closed [`CredentialStoreIdentifier`].
    pub members: CredentialStoreMemberMap,
}

/// Static member selection and stage operation plan parameters passed to [`super::call_credential_store`] (`IW-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-PARAMS-EXPECTED-FORMS-AND-SLOTS
/// // Contract: CredentialStoreCallParams projects expected_output_slot_forms, expected_single_use_wrapping_key_form, and expected_related_slot_id across single-slot, rotation, and retirement plans.
/// // Arrange: a RotateWrappingKey CredentialStoreCallParams over distinct origin and target slots at Bits512.
/// // Act: query expected_output_slot_forms(), expected_single_use_wrapping_key_form(), and expected_related_slot_id().
/// // Assert: output forms reflect Provisional PublicMultiUse Bits512, single-use form is Some(Bits512), and related slot is Some(origin).
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
/// };
/// use credential_store_port::call::CredentialStoreCallParams;
/// use credential_store_port::declaration::{
///     CredentialStoreIdentifier, CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
///     CredentialStoreStagePlanParamsConstructorParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
///     WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState,
///     WrappingKeyWidthClass,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x12_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let origin_slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let target_slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let plan_params = CredentialStoreStagePlanParams::try_new(
///     CredentialStoreStagePlanParamsConstructorParams {
///         holder_principal: principal,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         operation_input: CredentialStoreOperationPlanInput::RotateWrappingKey {
///             prior_active_slot_id: origin_slot,
///             target_slot_id: target_slot,
///             expected_width: WrappingKeyWidthClass::Bits512,
///             saga_wiring_present: true,
///         },
///         admits_crash_repetition: false,
///     },
/// )?;
/// let call_params = CredentialStoreCallParams {
///     identifier: CredentialStoreIdentifier::MacosKeychain,
///     plan_params,
/// };
///
/// // Act
/// let output_forms = call_params.expected_output_slot_forms();
/// let single_use_form = call_params.expected_single_use_wrapping_key_form();
/// let related_slot = call_params.expected_related_slot_id();
///
/// // Assert
/// assert_eq!(output_forms.resulting_slot_state, WrappingKeySlotLifecycleState::Provisional);
/// assert_eq!(output_forms.outcome_custody_mode, OutputSlotCustodyMode::PublicMultiUse);
/// assert_eq!(output_forms.wrapping_key_width, WrappingKeyWidthClass::Bits512);
/// assert_eq!(
///     single_use_form,
///     Some(WrappingKeyWidthClass::Bits512.single_use_form_descriptor())
/// );
/// assert_eq!(related_slot, Some(origin_slot));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreCallParams {
    /// Selected operating-system native keystore adapter member identifier.
    pub identifier: CredentialStoreIdentifier,
    /// Validated stage operation plan parameters from [`crate::declaration`].
    pub plan_params: CredentialStoreStagePlanParams,
}

/// Move-only per-invocation payload passed to [`super::call_credential_store`] omitting `CredentialStoreLeaseAuthority` so family callers cannot forge `CallerFencedLease` (`IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-PAYLOAD-RECOVERY-AND-SECRET-SAFE-LIFECYCLE
/// // Contract: CredentialStoreCallPayload formats secret-free Debug/Display output and moves any Fresh SingleUseWrapper intact into CredentialStoreUnconsumedInputs via into_unconsumed_inputs.
/// // Arrange: a CredentialStoreCallPayload carrying a Fresh Bits256 wrapping-key SingleUseWrapper with marker secret bytes.
/// // Act: format via Debug and Display, then move the key out via into_unconsumed_inputs().
/// // Assert: Debug and Display omit secret bytes while into_unconsumed_inputs() returns the exact wrapping-key bytes intact with None secret_material.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use credential_store_port::call::CredentialStoreCallPayload;
/// use credential_store_port::declaration::WrappingKeyWidthClass;
/// use credential_store_port::port::{
///     CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x19_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x29_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     },
/// )?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x39_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let wrapping_key = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
///             secret_bytes: b"DOCTEST_CALL_PAYLOAD_SECRET_0001".to_vec(),
///         },
///     )?),
/// })?;
/// let payload = CredentialStoreCallPayload {
///     idempotency_key,
///     envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
///         CredentialStoreInputParams {
///             holder_principal: principal,
///             single_use_wrapping_key: Some(wrapping_key),
///         },
///     )),
/// };
///
/// // Act
/// let debug_text = format!("{payload:?}");
/// let display_text = format!("{payload}");
/// let recovered = payload.into_unconsumed_inputs();
///
/// // Assert
/// assert!(!debug_text.contains("DOCTEST_CALL_PAYLOAD_SECRET_0001"));
/// assert!(!display_text.contains("DOCTEST_CALL_PAYLOAD_SECRET_0001"));
/// assert_eq!(
///     recovered
///         .single_use_wrapping_key
///         .as_ref()
///         .map(SingleUseWrapper::expose_secret_bytes),
///     Some(b"DOCTEST_CALL_PAYLOAD_SECRET_0001".as_slice())
/// );
/// assert!(recovered.secret_material.is_none());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CredentialStoreCallPayload {
    /// Narrowed non-`SagaRun` execution stage idempotency key from [`boundary_wrappers::idempotency_primitives`].
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Fresh input-bearing or key-only resume invocation envelope from [`crate::port`].
    pub envelope: CredentialStoreInvocationEnvelope,
}

/// Secret-free uniquely owned post-invoke receipt-attribution mismatch error surfaced as an opaque member source inside [`CredentialStoreError`] (`IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-OUTPUT-MISMATCH-ERROR-DISPLAY-AND-SOURCE
/// // Contract: CredentialStoreCallOutputMismatchError formats secret-free Display text using canonical names and reports None from Error::source.
/// // Arrange: a MemberIdentifier mismatch between MacosKeychain and WindowsDpapi.
/// // Act: format via Display and inspect std::error::Error::source().
/// // Assert: Display carries canonical snake-case names without Debug variant spellings, and source() is None.
/// use std::error::Error;
///
/// use credential_store_port::call::CredentialStoreCallOutputMismatchError;
/// use credential_store_port::declaration::CredentialStoreIdentifier;
///
/// // Arrange
/// let err = CredentialStoreCallOutputMismatchError::MemberIdentifier {
///     expected_identifier: CredentialStoreIdentifier::MacosKeychain,
///     actual_identifier: CredentialStoreIdentifier::WindowsDpapi,
/// };
///
/// // Act
/// let text = err.to_string();
/// let source = err.source();
///
/// // Assert
/// assert!(text.contains("macos_keychain"));
/// assert!(text.contains("windows_dpapi"));
/// assert!(!text.contains("MacosKeychain"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStoreCallOutputMismatchError {
    /// Emitted slot receipt named a different [`CredentialStoreIdentifier`] than requested.
    MemberIdentifier {
        /// Selected member identifier requested by the stage call.
        expected_identifier: CredentialStoreIdentifier,
        /// Conflicting member identifier reported on the emitted slot receipt.
        actual_identifier: CredentialStoreIdentifier,
    },
    /// Emitted slot receipt named a different [`CredentialStoreOperationKind`] than requested.
    OperationKind {
        /// Operation kind planned for the stage call.
        expected_operation: CredentialStoreOperationKind,
        /// Conflicting operation kind reported on the emitted slot receipt.
        actual_operation: CredentialStoreOperationKind,
    },
    /// Emitted slot receipt carried a different holder [`PrincipalId`] than planned.
    HolderPrincipal {
        /// Expected holder principal from stage plan parameters.
        expected_principal: PrincipalId,
        /// Conflicting holder principal reported on the emitted slot receipt.
        actual_principal: PrincipalId,
    },
    /// Emitted slot receipt targeted a different primary [`WrappingKeySlotId`] than planned.
    PrimaryTargetSlot {
        /// Expected primary target slot identifier from stage plan parameters.
        expected_slot_id: WrappingKeySlotId,
        /// Conflicting primary target slot identifier reported on the emitted slot receipt.
        actual_slot_id: WrappingKeySlotId,
    },
    /// Emitted slot receipt carried a different related [`WrappingKeySlotId`] than planned.
    RelatedSlot {
        /// Expected optional related slot identifier from stage plan parameters.
        expected_related_slot_id: Option<WrappingKeySlotId>,
        /// Conflicting optional related slot identifier reported on the emitted slot receipt.
        actual_related_slot_id: Option<WrappingKeySlotId>,
    },
}

/// Direct two-arm return alias for [`super::call_credential_store`] carrying zero per-function return wrapper.
pub type CredentialStoreCallReturn = Result<CredentialStoreOutput, CredentialStoreError>;

/// Standalone four-slot family call function pointer signature implemented by [`super::call_credential_store`].
pub type CredentialStoreCallFn = for<'a> fn(
    &'a CredentialStoreCallDeps,
    CredentialStoreCallParams,
    CredentialStoreCallPayload,
) -> CredentialStoreCallFuture<'a>;

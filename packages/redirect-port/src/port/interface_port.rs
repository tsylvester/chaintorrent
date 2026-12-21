//! Port invocation and observation contracts, dynamically dispatchable [`IRedirectPort`] trait, and typed receipt-validation error surface for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdView};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshot, RedirectBackupSnapshotReceiptView,
    RedirectDeclarationError, RedirectExecutionPayload, RedirectOperationKind, RedirectOutput,
    RedirectOutputSlotForms, RedirectScope, RedirectScopeForm, RedirectScopedBinding,
    RedirectSnapshotLifecycleState, RedirectStagePlanParams,
};
use crate::error::{RedirectError, RedirectPreEffectDisposition, RedirectReceiptSlot};

use super::interface::RedirectSettlementObservation;

/// Invocation parameters passed to [`IRedirectPort::invoke`] pairing stage plan parameters with an optional reclaimed-lease [`FencingToken`] (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-PORT-PARAMS-RECLAIMED-LEASE-FRESH-REFUSED, BRANCH-PORT-PARAMS-VALID, BRANCH-VALIDATION-ERROR-INTO-REDIRECT-ERROR
/// // Contract: RedirectPortParams::validate_payload admits reclaimed-lease ResumeByKey invocations, refuses reclaimed-lease Fresh invocations without consuming payload, and converts validation errors into RedirectError with single-use recovery.
/// // Arrange: a BackupAndApply RedirectPortParams carrying a reclaimed FencingToken, a ResumeByKey payload, and a Fresh payload carrying a SingleUseWrapper presence nonce.
/// // Act: validate both payloads and convert the Fresh refusal via into_redirect_error carrying the unconsumed SingleUseWrapper.
/// // Assert: ResumeByKey returns Ok(StageExecution), Fresh returns ReclaimedLeaseRequiresResumeByKey leaving payload unconsumed, and into_redirect_error preserves the SingleUseWrapper for recovery.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, FencingTokenConstructorParams,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
///     PrincipalIdView,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayload, RedirectFinalityMode,
///     RedirectIdentifier, RedirectInput, RedirectInvocationEnvelope, RedirectLoopbackPort,
///     RedirectLoopbackPortConstructorParams, RedirectOperationKind, RedirectPresentRootForm,
///     RedirectScope, RedirectScopeForm, RedirectScopedBinding, RedirectScopedBindingForm,
///     RedirectStagePlanParams,
/// };
/// use redirect_port::error::{
///     RedirectDisposition, RedirectPreEffectDisposition, RedirectReceiptSlot,
///     RedirectRefusalDetail,
/// };
/// use redirect_port::port::{
///     RedirectPortParams, RedirectPortPreEffectErrorParams, RedirectPortValidationError,
/// };
///
/// // Arrange
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 7 })?;
/// let port = RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: 4_873 })?;
/// let params = RedirectPortParams {
///     plan_params: RedirectStagePlanParams {
///         operation: RedirectOperationKind::BackupAndApply,
///         scope: RedirectScope::User,
///         backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///         finality_mode: RedirectFinalityMode::Compensable,
///         compensation_wired: true,
///         finalizer_wired: true,
///         allow_crash_repetition: false,
///         loopback_port: port,
///     },
///     reclaimed_lease_token: Some(token),
/// };
/// let key = ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///     scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let resume_payload = RedirectExecutionPayload {
///     idempotency_key: key,
///     envelope: RedirectInvocationEnvelope::ResumeByKey,
/// };
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x33_u8; 20] }),
/// })?;
/// let nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: 16,
///     },
///     material: SingleUseMaterial::Public(vec![0x55_u8; 16]),
/// })?;
/// let fresh_payload = RedirectExecutionPayload {
///     idempotency_key: key,
///     envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
///         scope_form: RedirectScopeForm {
///             member: RedirectIdentifier::Npm,
///             scoped_binding: RedirectScopedBindingForm::User,
///             backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///             principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             applied_config_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///         },
///         authorizing_principal: principal,
///         scoped_binding: RedirectScopedBinding::User,
///         loopback_port: port,
///         consent: RedirectConsentInput::PresenceConfirmed {
///             presence_nonce: nonce,
///         },
///         prior_snapshot: None,
///     })),
/// };
///
/// // Act
/// let resumed_scope = params.validate_payload(&resume_payload)?;
/// let refused = params.validate_payload(&fresh_payload);
/// let recovered_nonce = fresh_payload.into_unconsumed_single_use();
/// let validation_err = refused.expect_err("reclaimed lease with Fresh envelope must be refused");
/// let redirect_err = validation_err.clone().into_redirect_error(RedirectPortPreEffectErrorParams {
///     disposition: RedirectPreEffectDisposition::ValueRefusal,
///     unconsumed_single_use: recovered_nonce,
/// });
///
/// // Assert
/// assert_eq!(resumed_scope, ExecutionIdempotencyScopeKind::StageExecution);
/// assert_eq!(
///     validation_err,
///     RedirectPortValidationError::ReclaimedLeaseRequiresResumeByKey {
///         fencing_token: token,
///     }
/// );
/// assert_eq!(redirect_err.disposition(), RedirectDisposition::ValueRefusal);
/// assert_eq!(
///     redirect_err.refusal_detail(),
///     Some(&RedirectRefusalDetail::ReceiptFormRefusal {
///         expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope,
///         declaration_error: None,
///     })
/// );
/// assert!(redirect_err.into_unconsumed_single_use().is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPortParams {
    /// Stage plan parameters governing operation, scope, backup policy, finality mode, and loopback port.
    pub plan_params: RedirectStagePlanParams,
    /// Optional reclaimed-lease fencing token (`None` on normal family calls; `Some` on lapsed-lease `ResumeByKey` re-execution).
    pub reclaimed_lease_token: Option<FencingToken>,
}

/// Two-arm non-consuming payload validation outcome returned by [`RedirectPortParams::validate_payload`].
pub type RedirectPortPayloadCheckReturn =
    Result<ExecutionIdempotencyScopeKind, RedirectPortValidationError>;

/// Non-mutating host-settlement observation parameters passed to [`IRedirectPort::observe_settlement`] (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectObserveParams {
    /// Stage plan parameters governing operation, scope, backup policy, finality mode, and loopback port.
    pub plan_params: RedirectStagePlanParams,
    /// Expected active stage scope form descriptor for host-receipt validation.
    pub expected_active_scope_form: RedirectScopeForm,
    /// Reclaimed lease fencing token authorizing this reconciliation observation query.
    pub reclaimed_lease_token: FencingToken,
}

/// Non-mutating host-settlement observation payload passed to [`IRedirectPort::observe_settlement`] (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectObservePayload {
    /// Narrowed execution idempotency key whose recorded host state is queried.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Recorded `KMAC256` input fingerprint for the in-flight execution record under inspection.
    pub recorded_input_fingerprint: InputFingerprint,
    /// Authorizing control principal product.
    pub authorizing_principal: PrincipalId,
    /// Runtime scoped binding carrying any committed directory-root [`protocol_products::merkle_commitment::MerkleRootProduct`].
    pub scoped_binding: RedirectScopedBinding,
    /// Optional prior backup snapshot boxed to bound payload size (`None` on `BackupAndApply`; `Some` on `CompensateRestore` and `FinalizeRedirect`).
    pub prior_snapshot: Option<Box<RedirectBackupSnapshot>>,
}

/// Validated observation view projected by [`RedirectObserveParams::validate_payload`] (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectValidatedObserveView {
    /// Validated authorizing control principal view.
    pub authorizing_principal: PrincipalIdView,
    /// Validated directory-root commitment on directory-scoped bindings, or `None` on user-level bindings.
    pub directory_root: Option<MerkleRoot>,
    /// Validated prior backup-snapshot receipt view boxed for size parity (`None` on `BackupAndApply`; `Some` on restore/finalize).
    pub prior_snapshot: Option<Box<RedirectBackupSnapshotReceiptView>>,
    /// Derived expected output slot forms for verifying any returned `CommittedOutput`.
    pub expected_output_forms: RedirectOutputSlotForms,
}

/// Two-arm observation payload validation outcome returned by [`RedirectObserveParams::validate_payload`].
pub type RedirectObservePayloadCheckReturn =
    Result<RedirectValidatedObserveView, RedirectPortValidationError>;

/// Direct two-arm port invocation outcome returning [`RedirectOutput`] or concrete-independent [`RedirectError`].
pub type RedirectPortCallReturn = Result<RedirectOutput, RedirectError>;

/// Heap-allocated sendable future returned by [`IRedirectPort::invoke`].
pub type RedirectPortCallFuture<'a> =
    Pin<Box<dyn Future<Output = RedirectPortCallReturn> + Send + 'a>>;

/// Direct two-arm host-settlement observation outcome returning [`RedirectSettlementObservation`] or concrete-independent [`RedirectError`].
pub type RedirectPortObserveReturn = Result<RedirectSettlementObservation, RedirectError>;

/// Heap-allocated sendable future returned by [`IRedirectPort::observe_settlement`].
pub type RedirectPortObserveFuture<'a> =
    Pin<Box<dyn Future<Output = RedirectPortObserveReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable (`dyn`-compatible, `Send + Sync`) package-manager redirect port covering idempotent backup/apply, compensating restore, finalizer, and non-mutating settlement observation (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-OBSERVE-PARAMS-VALID, BRANCH-OBSERVATION-UNAPPLIED-INSPECT-AND-VERIFY
/// // Contract: Arc<dyn IRedirectPort> is Send + Sync object-safe, dispatches boxed Send futures for observe_settlement across the port boundary, and verifies returned UnappliedOnHost observations against the validated observe view.
/// // Arrange: a thread-safe IRedirectPort implementer behind Arc<dyn IRedirectPort>, valid RedirectObserveParams, and valid RedirectObservePayload.
/// // Act: validate observe_payload, dispatch observe_settlement through Arc<dyn IRedirectPort>, poll the returned Send future to completion, and inspect and verify the returned observation.
/// // Assert: dyn IRedirectPort satisfies Send + Sync, validate_payload projects a user-scoped observe view without directory_root or prior_snapshot, and the future resolves to UnappliedOnHost whose kind, borrows, and verify_receipt match UnappliedOnHost.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, FencingTokenConstructorParams,
///     InputFingerprint, InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
///     PrincipalIdView,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectExecutionPayload, RedirectFinalityMode, RedirectIdentifier,
///     RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectOperationKind,
///     RedirectPresentRootForm, RedirectScope, RedirectScopeForm, RedirectScopedBinding,
///     RedirectScopedBindingForm, RedirectStagePlanParams,
/// };
/// use redirect_port::error::{
///     RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
///     RedirectPreEffectRefusalDetailParams,
/// };
/// use redirect_port::port::{
///     IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
///     RedirectPortObserveFuture, RedirectPortParams, RedirectSettlementObservation,
///     RedirectSettlementObservationKind, RedirectValidatedObservationView,
/// };
///
/// struct UnappliedObservationPort;
///
/// impl IRedirectPort for UnappliedObservationPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: RedirectPortParams,
///         payload: RedirectExecutionPayload,
///     ) -> RedirectPortCallFuture<'a> {
///         Box::pin(async move {
///             Err(RedirectError::from_pre_effect_refusal_detail(
///                 RedirectPreEffectRefusalDetailParams {
///                     disposition: RedirectPreEffectDisposition::ValueRefusal,
///                     detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
///                     unconsumed_single_use: payload.into_unconsumed_single_use(),
///                 },
///             ))
///         })
///     }
///
///     fn observe_settlement<'a>(
///         &'a self,
///         params: RedirectObserveParams,
///         payload: RedirectObservePayload,
///     ) -> RedirectPortObserveFuture<'a> {
///         Box::pin(async move {
///             let _view = params.validate_payload(&payload).map_err(|err| {
///                 err.into_redirect_error(redirect_port::port::RedirectPortPreEffectErrorParams {
///                     disposition: RedirectPreEffectDisposition::ValueRefusal,
///                     unconsumed_single_use: None,
///                 })
///             })?;
///             Ok(RedirectSettlementObservation::UnappliedOnHost)
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// let port: Arc<dyn IRedirectPort> = Arc::new(UnappliedObservationPort);
/// let scope_form = RedirectScopeForm {
///     member: RedirectIdentifier::Npm,
///     scoped_binding: RedirectScopedBindingForm::User,
///     backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     applied_config_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
/// };
/// let observe_params = RedirectObserveParams {
///     plan_params: RedirectStagePlanParams {
///         operation: RedirectOperationKind::BackupAndApply,
///         scope: RedirectScope::User,
///         backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///         finality_mode: RedirectFinalityMode::Compensable,
///         compensation_wired: true,
///         finalizer_wired: true,
///         allow_crash_repetition: false,
///         loopback_port: RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams {
///             port: 4_873,
///         })?,
///     },
///     expected_active_scope_form: scope_form,
///     reclaimed_lease_token: FencingToken::try_new(FencingTokenConstructorParams { sequence: 1 })?,
/// };
/// let observe_payload = RedirectObservePayload {
///     idempotency_key: ExecutionStageIdempotencyKey::try_new(
///         ExecutionStageIdempotencyKeyConstructorParams {
///             scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///             correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         },
///     )?,
///     recorded_input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
///         digest: KeyedDigest {
///             bytes: [0xAA_u8; KEYED_DIGEST_BYTE_LENGTH],
///         },
///     })?,
///     authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x33_u8; 20] }),
///     })?,
///     scoped_binding: RedirectScopedBinding::User,
///     prior_snapshot: None,
/// };
///
/// // Act
/// let validated_observe = observe_params.validate_payload(&observe_payload)?;
/// let mut fut = port.observe_settlement(observe_params, observe_payload);
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let poll_result = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_send_sync::<dyn IRedirectPort>();
/// assert!(validated_observe.directory_root.is_none());
/// assert!(validated_observe.prior_snapshot.is_none());
/// match poll_result {
///     Poll::Ready(outcome) => {
///         let observation = outcome?;
///         let verified_view =
///             observation.verify_receipt(&validated_observe.expected_output_forms)?;
///         assert_eq!(
///             observation.kind(),
///             RedirectSettlementObservationKind::UnappliedOnHost
///         );
///         assert!(observation.committed_output().is_none());
///         assert!(observation.observed_service_state().is_none());
///         assert_eq!(verified_view, RedirectValidatedObservationView::UnappliedOnHost);
///     }
///     Poll::Pending => {
///         return Err("observe_settlement future unexpectedly returned Pending".into());
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IRedirectPort: Send + Sync {
    /// Executes `BackupAndApply`, `CompensateRestore`, or `FinalizeRedirect` across `Fresh` and `ResumeByKey` envelopes.
    fn invoke<'a>(
        &'a self,
        params: RedirectPortParams,
        payload: RedirectExecutionPayload,
    ) -> RedirectPortCallFuture<'a>;

    /// Queries recorded host configuration settlement for an idempotency key without mutating host files.
    fn observe_settlement<'a>(
        &'a self,
        params: RedirectObserveParams,
        payload: RedirectObservePayload,
    ) -> RedirectPortObserveFuture<'a>;
}

/// Compact boxed receipt-validation error returned by [`RedirectPortParams::validate_payload`], [`RedirectObserveParams::validate_payload`], and [`RedirectSettlementObservation::verify_receipt`] (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectPortValidationError {
    /// A reclaimed lease [`FencingToken`] was paired with a [`crate::declaration::RedirectInvocationEnvelope::Fresh`] envelope instead of `ResumeByKey`.
    ReclaimedLeaseRequiresResumeByKey {
        /// Reclaimed lease fencing token that requires `ResumeByKey`.
        fencing_token: FencingToken,
    },
    /// Observation query carried an [`ExecutionIdempotencyScopeKind`] disallowed for `operation`.
    DisallowedObserveExecutionScope {
        /// Planned redirect operation.
        operation: RedirectOperationKind,
        /// Disallowed execution idempotency scope kind.
        scope_kind: ExecutionIdempotencyScopeKind,
    },
    /// Expected active scope form's [`RedirectScope`] disagreed with `plan_params.scope`.
    ScopeDisagreesWithPlan {
        /// Redirect scope declared by the stage plan.
        plan_scope: RedirectScope,
        /// Redirect scope carried by `expected_active_scope_form`.
        form_scope: RedirectScope,
    },
    /// Expected active scope form's [`RedirectBackupPolicy`] disagreed with `plan_params.backup_policy`.
    BackupPolicyDisagreesWithPlan {
        /// Backup policy declared by the stage plan.
        plan_policy: RedirectBackupPolicy,
        /// Backup policy carried by `expected_active_scope_form`.
        form_policy: RedirectBackupPolicy,
    },
    /// `BackupAndApply` observation payload carried an unexpected prior backup snapshot.
    UnexpectedPriorSnapshotForApply,
    /// `CompensateRestore` or `FinalizeRedirect` observation payload omitted its required prior backup snapshot.
    MissingPriorSnapshotForTransition {
        /// Transition operation requiring a prior snapshot.
        operation: RedirectOperationKind,
    },
    /// Prior backup snapshot lifecycle state is disallowed for the observed transition `operation`.
    InvalidPriorSnapshotLifecycle {
        /// Transition operation that rejected `lifecycle_state`.
        operation: RedirectOperationKind,
        /// Disallowed prior snapshot lifecycle state.
        lifecycle_state: RedirectSnapshotLifecycleState,
    },
    /// Boxed declaration or boundary-product receipt validation failure tagged with its [`RedirectReceiptSlot`].
    DeclarationReceipt {
        /// Closed receipt slot classified by the port validator.
        expected_slot: RedirectReceiptSlot,
        /// Boxed underlying [`RedirectDeclarationError`] keeping `RedirectPortValidationError` pointer-sized (`<= 16` bytes).
        source: Box<RedirectDeclarationError>,
    },
}

/// Move-only pre-effect conversion parameters consumed by [`RedirectPortValidationError::into_redirect_error`] (`SI-07`, `IC-06`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectPortPreEffectErrorParams {
    /// Narrowed pre-effect disposition classifying the refused port validation.
    pub disposition: RedirectPreEffectDisposition,
    /// Optional unconsumed move-only [`SingleUseWrapper`] preserved intact for caller recovery.
    pub unconsumed_single_use: Option<SingleUseWrapper>,
}

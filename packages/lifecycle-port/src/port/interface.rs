//! Dynamically dispatchable [`ILifecyclePort`] trait, boundary call parameter and payload objects, and direct return and `Send`-future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{
    LifecycleFamilyOutput, LifecycleInvocationEnvelope, LifecycleStagePlanParams,
};
use crate::error::LifecycleError;

/// Direct two-arm port invocation outcome returning [`LifecycleFamilyOutput`] or concrete-independent [`LifecycleError`] with zero per-function return wrapper.
pub type LifecyclePortReturn = Result<LifecycleFamilyOutput, LifecycleError>;

/// Heap-allocated sendable future returned by [`ILifecyclePort::invoke`], borrowing `&'a self` across `.await` points without `Arc` self-cloning or `'static` escalation.
pub type LifecycleCallFuture<'a> = Pin<Box<dyn Future<Output = LifecyclePortReturn> + Send + 'a>>;

/// Fold-admitted stage plan parameter object passed to [`ILifecyclePort::invoke`], omitting member identifiers and composition-root operational settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecyclePortParams {
    /// Fold-admitted [`LifecycleStagePlanParams`] fixing operation, host platform, privilege and lock scopes, deployment identity and Merkle commitment forms, authorization slot, slot relation, finality mode, and crash-repetition admission.
    pub plan_params: LifecycleStagePlanParams,
}

/// Move-only family and port invocation payload pairing a narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`] with [`LifecycleInvocationEnvelope`].
///
/// # Examples
///
/// ```
/// // Covers: SI-06, IC-03
/// // Contract: LifecyclePayload formats via descriptor-only Debug omitting confirmation-nonce bytes and supports move-only destructuring with pre-effect single-use authorization recovery inside LifecycleError.
/// // Arrange: an ExecutionStageIdempotencyKey and a Fresh LifecycleFamilyInput carrying an AcquireLock command and a SingleUseLifecycleAuthorizationProduct with a recognizable ASCII marker nonce.
/// // Act: format LifecyclePayload with Debug, destructure it by move into a pre-effect ValueRefusal LifecycleError, and recover the unconsumed authorization.
/// // Assert: Debug output names LifecyclePayload and PresenceConfirmedMutation while omitting the raw nonce marker, the destructured key retains StageExecution scope, refusal disposition equals ValueRefusal, and into_unconsumed_authorization returns the intact authorization matching the original form.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind, LifecycleAuthorizationView,
///     LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
///     LifecycleFamilyInput, LifecycleHostPlatform, LifecycleInvocationEnvelope,
///     LifecycleLockCommandView, LifecycleLockScope, LifecycleOperationKind,
///     LifecyclePrivilegeScope, LifecycleUnitName, LifecycleUnitNameConstructorParams,
///     MIN_LIFECYCLE_LEASE_TTL_MILLIS, SingleUseLifecycleAuthorizationConstructorParams,
///     SingleUseLifecycleAuthorizationProduct,
/// };
/// use lifecycle_port::error::{
///     LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
///     LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
///     LifecycleVerifiedPreCustodyRefusalDetail,
/// };
/// use lifecycle_port::port::LifecyclePayload;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x21_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let unit = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
///     name: "chaintorrent.lock-v1".to_owned(),
/// })?;
/// let command_view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
///     operation: LifecycleOperationKind::AcquireLock,
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     owner_principal: principal.clone(),
///     service_unit_id: unit.clone(),
///     fencing_token: FencingToken::initial(),
///     lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
/// });
/// let command = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
///     form_descriptor: command_view.form_descriptor(),
///     view: command_view,
/// })?;
/// let auth_form = LifecycleAuthorizationFormDescriptor {
///     authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
/// };
/// let authorization = SingleUseLifecycleAuthorizationProduct::try_new(
///     SingleUseLifecycleAuthorizationConstructorParams {
///         form_descriptor: auth_form,
///         view: LifecycleAuthorizationView {
///             authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
///             privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///             lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///             owner_principal: principal,
///             service_unit_id: unit,
///             confirmation_nonce: *b"NONCE_SECRET_MARKER_0123456789AB",
///             minimum_fencing_token: FencingToken::initial(),
///             issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///         },
///     },
/// )?;
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     },
/// )?;
/// let payload = LifecyclePayload {
///     idempotency_key,
///     envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
///         command,
///         authorization: Some(authorization),
///     }),
/// };
///
/// // Act
/// let debug_text = format!("{payload:?}");
/// let LifecyclePayload {
///     idempotency_key: extracted_key,
///     envelope,
/// } = payload;
/// let unconsumed = match envelope {
///     LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
///     LifecycleInvocationEnvelope::ResumeByKey => None,
/// };
/// let refusal = LifecycleError::new(LifecycleErrorVerifiedParams {
///     spec: LifecycleErrorSpec::PreCustodyRefusal {
///         disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///         detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///             expected_slot: LifecycleReceiptSlot::Command,
///         },
///         unconsumed_authorization: unconsumed,
///     },
/// });
/// let disposition = refusal.disposition();
/// let recovered = refusal.into_unconsumed_authorization();
///
/// // Assert
/// assert!(debug_text.contains("LifecyclePayload"));
/// assert!(debug_text.contains("PresenceConfirmedMutation"));
/// assert!(!debug_text.contains("NONCE_SECRET_MARKER"));
/// assert_eq!(
///     extracted_key.execution_scope_kind(),
///     ExecutionIdempotencyScopeKind::StageExecution
/// );
/// assert_eq!(disposition, LifecycleDisposition::ValueRefusal);
/// assert_eq!(
///     recovered.map(|auth| auth.form_descriptor()),
///     Some(auth_form)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct LifecyclePayload {
    /// Narrowed non-`SagaRun` stage execution, inner-call, compensation, or finalizer idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Move-only invocation envelope (`Fresh(LifecycleFamilyInput)` or `ResumeByKey`).
    pub envelope: LifecycleInvocationEnvelope,
}

/// Cohesive, vendor-neutral, dynamically dispatchable (`dyn`-compatible) operating-system lifecycle port managing single-instance locks and persistent daemon services across process boundaries.
///
/// # Examples
///
/// ```
/// // Covers: SI-06, IC-03
/// // Contract: Box<dyn ILifecyclePort> is Send + Sync object-safe, commits single-use authorizations under DurableStoreCustody during Compensable InstallService calls, and emits provisional outcomes matching computed_outcome_form.
/// // Arrange: an in-memory ILifecyclePort implementer behind Box<dyn ILifecyclePort>, a Compensable InstallService LifecyclePortParams, and a matching Fresh LifecyclePayload carrying command and single-use authorization.
/// // Act: dispatch invoke through Box<dyn ILifecyclePort>, poll the returned Send LifecycleCallFuture to completion, and receipt-decode the emitted outcome.
/// // Assert: dyn ILifecyclePort is Send + Sync, invoke resolves to Ok(LifecycleFamilyOutput) with computed_outcome_form (provisional == true), and the decoded service outcome preserves owner principal, unit, and ProvisionalPendingFinalize state.
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use lifecycle_port::declaration::{
///     LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind,
///     LifecycleAuthorizationReceiptParams, LifecycleAuthorizationView, LifecycleCommandProduct,
///     LifecycleCommandProductConstructorParams, LifecycleCommandProductReceiptParams,
///     LifecycleCommandView, LifecycleExpectedCommandRelation, LifecycleFamilyInput,
///     LifecycleFamilyOutput, LifecycleHostPlatform, LifecycleInvocationEnvelope, LifecycleLockScope,
///     LifecycleOperationKind, LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
///     LifecycleOutcomeProductReceiptParams, LifecycleOutcomeView,
///     LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope, LifecycleRestartPolicy,
///     LifecycleServiceCommandView, LifecycleServiceOutcomeView, LifecycleServiceRegistrationState,
///     LifecycleServiceRuntimeState, LifecycleSlotRelation, LifecycleStageAuthorizationSpec,
///     LifecycleStageEffectSpec, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams,
///     LifecycleUnitName, LifecycleUnitNameConstructorParams, MIN_LIFECYCLE_DEADLINE_MILLIS,
///     SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
/// };
/// use lifecycle_port::error::{
///     LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
///     LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
///     LifecycleVerifiedPreCustodyRefusalDetail,
/// };
/// use lifecycle_port::port::{
///     ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
///     MerkleRootProductConstructorParams, MerkleRootView,
/// };
///
/// struct ProvisionalInstallPort {
///     observed_at_unix_millis: u64,
/// }
///
/// impl ILifecyclePort for ProvisionalInstallPort {
///     fn invoke<'a>(
///         &'a self,
///         params: LifecyclePortParams,
///         payload: LifecyclePayload,
///     ) -> LifecycleCallFuture<'a> {
///         Box::pin(async move {
///             let LifecyclePayload {
///                 idempotency_key: _,
///                 envelope,
///             } = payload;
///             let LifecycleInvocationEnvelope::Fresh(input) = envelope else {
///                 return Err(LifecycleError::new(LifecycleErrorVerifiedParams {
///                     spec: LifecycleErrorSpec::PreCustodyRefusal {
///                         disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///                         detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: LifecycleReceiptSlot::Command,
///                         },
///                         unconsumed_authorization: None,
///                     },
///                 }));
///             };
///             if input.input_forms() != params.plan_params.expected_input_forms() {
///                 return Err(LifecycleError::new(LifecycleErrorVerifiedParams {
///                     spec: LifecycleErrorSpec::PreCustodyRefusal {
///                         disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///                         detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: LifecycleReceiptSlot::Command,
///                         },
///                         unconsumed_authorization: input.authorization,
///                     },
///                 }));
///             }
///             let LifecycleFamilyInput {
///                 command,
///                 authorization,
///             } = input;
///             let Some(auth) = authorization else {
///                 return Err(LifecycleError::new(LifecycleErrorVerifiedParams {
///                     spec: LifecycleErrorSpec::PreCustodyRefusal {
///                         disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///                         detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: LifecycleReceiptSlot::Authorization,
///                         },
///                         unconsumed_authorization: None,
///                     },
///                 }));
///             };
///             let cmd_view = match command.decode_receipt(LifecycleCommandProductReceiptParams {
///                 accepted_form: params.plan_params.expected_command_form(),
///             }) {
///                 Ok(LifecycleCommandView::DaemonService(service_cmd)) => service_cmd,
///                 Ok(LifecycleCommandView::SingleInstanceLock(_)) | Err(_) => {
///                     return Err(LifecycleError::new(LifecycleErrorVerifiedParams {
///                         spec: LifecycleErrorSpec::PreCustodyRefusal {
///                             disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///                             detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///                                 expected_slot: LifecycleReceiptSlot::Command,
///                             },
///                             unconsumed_authorization: Some(auth),
///                         },
///                     }));
///                 }
///             };
///             if auth
///                 .decode_receipt(LifecycleAuthorizationReceiptParams {
///                     accepted_form: auth.form_descriptor(),
///                     expected_command: Some(LifecycleExpectedCommandRelation {
///                         command: &command,
///                         accepted_command_form: params.plan_params.expected_command_form(),
///                     }),
///                 })
///                 .is_err()
///             {
///                 return Err(LifecycleError::new(LifecycleErrorVerifiedParams {
///                     spec: LifecycleErrorSpec::PreCustodyRefusal {
///                         disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///                         detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: LifecycleReceiptSlot::Authorization,
///                         },
///                         unconsumed_authorization: Some(auth),
///                     },
///                 }));
///             }
///             let _commit = match auth.commit(SingleUseCommitParams {
///                 mode: SingleUseCommitMode::DurableStoreCustody,
///             }) {
///                 Ok(committed) => committed,
///                 Err(commit_err) => {
///                     return Err(LifecycleError::new(LifecycleErrorVerifiedParams {
///                         spec: LifecycleErrorSpec::PreCustodyRefusal {
///                             disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
///                             detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///                                 expected_slot: LifecycleReceiptSlot::Authorization,
///                             },
///                             unconsumed_authorization: Some(commit_err.into_unconsumed()),
///                         },
///                     }));
///                 }
///             };
///             let outcome_form = params.plan_params.computed_outcome_form();
///             let outcome_view = LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
///                 host_platform: cmd_view.host_platform,
///                 privilege_scope: cmd_view.privilege_scope,
///                 lock_scope: cmd_view.lock_scope,
///                 provisional: true,
///                 owner_principal: cmd_view.owner_principal,
///                 service_unit_id: cmd_view.service_unit_id,
///                 compatibility_suite_id: cmd_view.compatibility_suite_id,
///                 binary_root_codec: params.plan_params.binary_root_codec(),
///                 registration_state: LifecycleServiceRegistrationState::ProvisionalPendingFinalize,
///                 runtime_state: LifecycleServiceRuntimeState::Stopped,
///                 restart_policy: cmd_view.restart_policy,
///                 active_binary_commitment: Some(cmd_view.binary_commitment),
///                 fencing_token: cmd_view.fencing_token,
///                 observed_at_unix_millis: self.observed_at_unix_millis,
///             });
///             let outcome = LifecycleOutcomeProduct::try_new(
///                 LifecycleOutcomeProductConstructorParams {
///                     form_descriptor: outcome_form,
///                     view: outcome_view,
///                 },
///             )
///             .map_err(|err| {
///                 LifecycleError::new(LifecycleErrorVerifiedParams {
///                     spec: LifecycleErrorSpec::PreCustodyMemberSource {
///                         disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
///                         member_source: Box::new(err),
///                         unconsumed_authorization: None,
///                     },
///                 })
///             })?;
///             Ok(LifecycleFamilyOutput { outcome })
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// let port: Box<dyn ILifecyclePort> = Box::new(ProvisionalInstallPort {
///     observed_at_unix_millis: 1_700_000_005_000,
/// });
/// let plan_params = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
///     effect_spec: LifecycleStageEffectSpec::CompensableMutation {
///         operation: LifecyclePrimaryMutationOperation::InstallService,
///         authorization: LifecycleStageAuthorizationSpec::Required {
///             authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
///             slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
///         },
///         crash_repetition_admitted: false,
///     },
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     binary_root_codec: MerkleCodecKind::FieldFrame,
/// });
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let unit = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
///     name: "chaintorrent.daemon-v1".to_owned(),
/// })?;
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView {
///         bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let binary_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let binary_commitment = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
///     view: MerkleRootView::PlaintextPublic { root: binary_root },
/// })?;
/// let command_view = LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
///     operation: LifecycleOperationKind::InstallService,
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     owner_principal: principal.clone(),
///     service_unit_id: unit.clone(),
///     compatibility_suite_id: suite_id,
///     binary_commitment,
///     restart_policy: LifecycleRestartPolicy::OnFailure,
///     enable_on_boot: true,
///     fencing_token: FencingToken::initial(),
///     operation_deadline_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
/// });
/// let command = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
///     form_descriptor: command_view.form_descriptor(),
///     view: command_view,
/// })?;
/// let authorization = SingleUseLifecycleAuthorizationProduct::try_new(
///     SingleUseLifecycleAuthorizationConstructorParams {
///         form_descriptor: LifecycleAuthorizationFormDescriptor {
///             authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
///             privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///             lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///             principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///         },
///         view: LifecycleAuthorizationView {
///             authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
///             privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///             lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///             owner_principal: principal.clone(),
///             service_unit_id: unit.clone(),
///             confirmation_nonce: [0x77_u8; 32],
///             minimum_fencing_token: FencingToken::initial(),
///             issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///         },
///     },
/// )?;
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x12_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     },
/// )?;
/// let payload = LifecyclePayload {
///     idempotency_key,
///     envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
///         command,
///         authorization: Some(authorization),
///     }),
/// };
///
/// // Act
/// let mut future = port.invoke(LifecyclePortParams { plan_params }, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let family_output = match future.as_mut().poll(&mut cx) {
///     Poll::Ready(result) => result?,
///     Poll::Pending => return Err("in-memory lifecycle port future unexpectedly pending".into()),
/// };
/// let decoded = family_output
///     .outcome
///     .decode_receipt(LifecycleOutcomeProductReceiptParams {
///         accepted_form: plan_params.computed_outcome_form(),
///     })?;
///
/// // Assert
/// assert_send_sync::<dyn ILifecyclePort>();
/// assert_eq!(
///     family_output.outcome.form_descriptor(),
///     plan_params.computed_outcome_form()
/// );
/// assert!(matches!(
///     decoded,
///     LifecycleOutcomeView::ServiceOutcome(ref service)
///         if service.provisional
///             && service.owner_principal == principal
///             && service.service_unit_id == unit
///             && service.registration_state
///                 == LifecycleServiceRegistrationState::ProvisionalPendingFinalize
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ILifecyclePort: Send + Sync {
    /// Executes one admitted single-instance lock, persistent daemon service, or saga completion lifecycle operation over `params` and move-only `payload`.
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a>;
}

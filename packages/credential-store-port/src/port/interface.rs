//! Public boundary request, envelope, receipt, output, slot-inspection types, and cohesive dynamically dispatchable [`ICredentialStorePort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOutputSlotForms,
    CredentialStoreStagePlanParams, DistinctWrappingKeySlotPair, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use crate::error::CredentialStoreError;

pub use super::interface_identifiers::{
    CredentialStoreInvocationEnvelopeKind, CredentialStoreLeaseAuthority,
    CredentialStoreLeaseAuthorityKind, CredentialStorePortValidationError,
    CredentialStoreSlotPresence, CredentialStoreSlotSubject, CredentialStoreSlotSubjectKind,
    SingleSlotIrreversibleOperationKind, SlotTransitionOperationKind,
};

/// Move-only constructor parameters for [`CredentialStoreInput::new`].
pub struct CredentialStoreInputParams {
    /// Authorized holder principal executing the keystore operation.
    pub holder_principal: PrincipalId,
    /// Optional single-use wrapping key moved into provisional store or rotation operations.
    pub single_use_wrapping_key: Option<SingleUseWrapper>,
}

/// Move-only decomposed parts returned by [`CredentialStoreInput::into_parts`].
pub struct CredentialStoreInputParts {
    /// Authorized holder principal extracted by move.
    pub holder_principal: PrincipalId,
    /// Optional single-use wrapping key extracted by move without cloning or exposing raw bytes.
    pub single_use_wrapping_key: Option<SingleUseWrapper>,
}

/// Move-only boundary input bundle carrying holder principal and optional single-use wrapping key (`IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-INPUT-NEW-AND-SLOT-FORMS, BRANCH-INPUT-INTO-PARTS-AND-UNCONSUMED-RECOVERY
/// // Contract: CredentialStoreInput::new projects input_slot_forms without copying secret bytes and moves single_use_wrapping_key into CredentialStoreUnconsumedInputs on pre-effect recovery.
/// // Arrange: a PrincipalId and a 256-bit wrapping-key SingleUseWrapper inside CredentialStoreInputParams.
/// // Act: construct CredentialStoreInput via new, compute input_slot_forms(), and recover unconsumed inputs via into_unconsumed_inputs().
/// // Assert: input_slot_forms carries EvmBytes20 and Bits256 single-use form descriptor, and recovered single-use bytes match unchanged.
/// use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreInputSlotForms, WrappingKeyWidthClass,
/// };
/// use credential_store_port::port::{CredentialStoreInput, CredentialStoreInputParams};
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
/// let wrapping_key = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
///         secret_bytes: b"DOCTEST_PORT_INPUT_KEY_BYTES_001".to_vec(),
///     })?),
/// })?;
///
/// // Act
/// let input = CredentialStoreInput::new(CredentialStoreInputParams {
///     holder_principal: principal,
///     single_use_wrapping_key: Some(wrapping_key),
/// });
/// let forms = input.input_slot_forms();
/// let unconsumed = input.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(
///     forms,
///     CredentialStoreInputSlotForms {
///         holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         single_use_wrapping_key_form: Some(
///             WrappingKeyWidthClass::Bits256.single_use_form_descriptor()
///         ),
///     }
/// );
/// assert_eq!(
///     unconsumed
///         .single_use_wrapping_key
///         .as_ref()
///         .map(SingleUseWrapper::expose_secret_bytes),
///     Some(b"DOCTEST_PORT_INPUT_KEY_BYTES_001".as_slice())
/// );
/// assert!(unconsumed.secret_material.is_none());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CredentialStoreInput {
    pub(super) holder_principal: PrincipalId,
    pub(super) single_use_wrapping_key: Option<SingleUseWrapper>,
}

/// Move-only invocation envelope distinguishing fresh input-bearing calls from key-only custody resumes.
pub enum CredentialStoreInvocationEnvelope {
    /// Fresh invocation carrying caller-owned [`CredentialStoreInput`].
    Fresh(CredentialStoreInput),
    /// Key-only custody resume whose single-use wrapping key already resides in durable idempotency custody.
    ResumeByKey,
}

/// Static stage-plan parameters passed to [`ICredentialStorePort::invoke`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStorePortParams {
    /// Admitted stage operation plan parameters from [`crate::declaration`].
    pub stage_plan_params: CredentialStoreStagePlanParams,
}

/// Move-only per-run execution payload passed to [`ICredentialStorePort::invoke`].
pub struct CredentialStorePortPayload {
    /// Narrowed non-`SagaRun` execution stage idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Adapter-managed or caller-fenced lease authority governing this invocation.
    pub lease_authority: CredentialStoreLeaseAuthority,
    /// Fresh input-bearing or key-only resume invocation envelope.
    pub envelope: CredentialStoreInvocationEnvelope,
}

/// Infallible constructor parameters for [`CredentialStoreSlotReceipt::new_single_slot_irreversible`] and [`CredentialStoreOutput::new_single_slot_irreversible`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSlotIrreversibleReceiptParams {
    /// Closed operating-system keystore adapter member identifier.
    pub member_identifier: CredentialStoreIdentifier,
    /// Authorized holder principal executing the operation.
    pub holder_principal: PrincipalId,
    /// Narrowed single-slot irreversible operation kind.
    pub operation: SingleSlotIrreversibleOperationKind,
    /// Target wrapping-key slot identifier.
    pub target_slot_id: WrappingKeySlotId,
    /// Symmetric wrapping-key width class of the slot.
    pub wrapping_key_width: WrappingKeyWidthClass,
    /// Fencing token under which the irreversible slot operation settled.
    pub settled_fencing_token: FencingToken,
}

/// Infallible constructor parameters for [`CredentialStoreSlotReceipt::new_load`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LoadWrappingKeyReceiptParams {
    /// Closed operating-system keystore adapter member identifier.
    pub member_identifier: CredentialStoreIdentifier,
    /// Authorized holder principal executing the read-only load.
    pub holder_principal: PrincipalId,
    /// Active wrapping-key slot identifier that was read.
    pub target_slot_id: WrappingKeySlotId,
    /// Symmetric wrapping-key width class of the loaded slot.
    pub wrapping_key_width: WrappingKeyWidthClass,
}

/// Infallible constructor parameters for [`CredentialStoreSlotReceipt::new_slot_transition`] and [`CredentialStoreOutput::new_slot_transition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotTransitionReceiptParams {
    /// Closed operating-system keystore adapter member identifier.
    pub member_identifier: CredentialStoreIdentifier,
    /// Authorized holder principal executing the slot transition.
    pub holder_principal: PrincipalId,
    /// Narrowed two-slot transition operation kind (`RotateWrappingKey` or `RetireWrappingKey`).
    pub operation: SlotTransitionOperationKind,
    /// Validated pair of distinct origin and target wrapping-key slots.
    pub slot_pair: DistinctWrappingKeySlotPair,
    /// Symmetric wrapping-key width class of the transition.
    pub wrapping_key_width: WrappingKeyWidthClass,
    /// Fencing token under which the transition settled.
    pub settled_fencing_token: FencingToken,
}

/// Unvalidated boundary constructor parameters for [`CredentialStoreSlotReceipt::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotReceiptConstructorParams {
    /// Closed operating-system keystore adapter member identifier.
    pub member_identifier: CredentialStoreIdentifier,
    /// Authorized holder principal executing the operation.
    pub holder_principal: PrincipalId,
    /// Credential-store operation kind reported by the adapter.
    pub operation_kind: CredentialStoreOperationKind,
    /// Slot subject topology reported by the adapter.
    pub slot_subject: CredentialStoreSlotSubject,
    /// Symmetric wrapping-key width class of the target slot.
    pub wrapping_key_width: WrappingKeyWidthClass,
    /// Resulting wrapping-key slot lifecycle state reported by the adapter.
    pub resulting_slot_state: WrappingKeySlotLifecycleState,
    /// Durable idempotency output-slot custody mode reported by the adapter.
    pub outcome_custody_mode: OutputSlotCustodyMode,
    /// Settled fencing token (`Some` on irreversible operations, `None` on read-only `LoadWrappingKey`).
    pub settled_fencing_token: Option<FencingToken>,
}

/// Two-arm return type for [`CredentialStoreSlotReceipt::try_new`].
pub type CredentialStoreSlotReceiptReturn =
    Result<CredentialStoreSlotReceipt, CredentialStorePortValidationError>;

/// Validated non-secret slot lifecycle receipt emitted by [`ICredentialStorePort::invoke`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotReceipt {
    pub(super) member_identifier: CredentialStoreIdentifier,
    pub(super) holder_principal: PrincipalId,
    pub(super) operation_kind: CredentialStoreOperationKind,
    pub(super) slot_subject: CredentialStoreSlotSubject,
    pub(super) wrapping_key_width: WrappingKeyWidthClass,
    pub(super) resulting_slot_state: WrappingKeySlotLifecycleState,
    pub(super) outcome_custody_mode: OutputSlotCustodyMode,
    pub(super) settled_fencing_token: Option<FencingToken>,
}

/// Constructor parameters for [`CredentialStoreOutput::try_new_load`].
#[derive(Clone)]
pub struct LoadedWrappingKeyOutputParams {
    /// Load receipt parameters describing the active slot read.
    pub receipt_params: LoadWrappingKeyReceiptParams,
    /// Loaded active wrapping-key [`SecretWrapper`] validated against `receipt_params.wrapping_key_width`.
    pub loaded_wrapping_key: SecretWrapper,
}

/// Unvalidated boundary constructor parameters for [`CredentialStoreOutput::try_new`].
#[derive(Clone)]
pub struct CredentialStoreOutputConstructorParams {
    /// Validated non-secret slot lifecycle receipt.
    pub slot_receipt: CredentialStoreSlotReceipt,
    /// Optional loaded active wrapping-key [`SecretWrapper`] (`Some` only on `LoadWrappingKey`).
    pub loaded_wrapping_key: Option<SecretWrapper>,
}

/// Two-arm return type for [`CredentialStoreOutput::try_new_load`] and [`CredentialStoreOutput::try_new`].
pub type CredentialStoreOutputReturn =
    Result<CredentialStoreOutput, CredentialStorePortValidationError>;

/// Input parameters for [`CredentialStoreOutput::verify_output_slot_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyOutputSlotFormsParams {
    /// Expected static [`CredentialStoreOutputSlotForms`] derived from the admitted stage plan.
    pub expected_forms: CredentialStoreOutputSlotForms,
}

/// Two-arm return type for [`CredentialStoreOutput::verify_output_slot_forms`].
pub type CredentialStoreOutputFormsCheckReturn =
    Result<CredentialStoreOutputSlotForms, CredentialStorePortValidationError>;

/// Decomposed parts returned by [`CredentialStoreOutput::into_parts`].
#[derive(Clone)]
pub struct CredentialStoreOutputParts {
    /// Validated non-secret slot lifecycle receipt.
    pub slot_receipt: CredentialStoreSlotReceipt,
    /// Optional loaded active wrapping-key [`SecretWrapper`].
    pub loaded_wrapping_key: Option<SecretWrapper>,
}

/// Validated boundary output object returned by [`ICredentialStorePort::invoke`] (`IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-SLOT-RECEIPT-NEW-INFALLIBLE, BRANCH-OUTPUT-NEW-IRREVERSIBLE, BRANCH-OUTPUT-VERIFY-FORMS-VALID
/// // Contract: CredentialStoreOutput::new_single_slot_irreversible constructs a Provisional PublicMultiUse output with no loaded secret key that conforms to expected_output_slot_forms.
/// // Arrange: SingleSlotIrreversibleReceiptParams for StoreWrappingKey at Bits256 and matching expected CredentialStoreOutputSlotForms.
/// // Act: construct CredentialStoreOutput via new_single_slot_irreversible and verify via verify_output_slot_forms.
/// // Assert: loaded_wrapping_key() is None, slot_receipt() carries Provisional/PublicMultiUse/Some(token), and verify_output_slot_forms returns Ok(expected_forms).
/// use boundary_wrappers::idempotency_primitives::{FencingToken, OutputSlotCustodyMode};
/// use credential_store_port::declaration::{
///     AdmittedOutputFormsParams, CredentialStoreIdentifier, CredentialStoreOperationKind,
///     CredentialStoreOutputSlotForms, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
///     WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
/// };
/// use credential_store_port::port::{
///     CredentialStoreOutput, SingleSlotIrreversibleOperationKind,
///     SingleSlotIrreversibleReceiptParams, VerifyOutputSlotFormsParams,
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
///         bytes: [0x31_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x41_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let token = FencingToken::initial();
/// let expected_forms = CredentialStoreOutputSlotForms::from_admitted_stage(
///     AdmittedOutputFormsParams {
///         holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
///         wrapping_key_width: WrappingKeyWidthClass::Bits256,
///     },
/// );
///
/// // Act
/// let output = CredentialStoreOutput::new_single_slot_irreversible(
///     SingleSlotIrreversibleReceiptParams {
///         member_identifier: CredentialStoreIdentifier::MacosKeychain,
///         holder_principal: principal,
///         operation: SingleSlotIrreversibleOperationKind::StoreWrappingKey,
///         target_slot_id: slot,
///         wrapping_key_width: WrappingKeyWidthClass::Bits256,
///         settled_fencing_token: token,
///     },
/// );
/// let verified = output.verify_output_slot_forms(VerifyOutputSlotFormsParams { expected_forms })?;
///
/// // Assert
/// assert!(output.loaded_wrapping_key().is_none());
/// assert_eq!(
///     output.slot_receipt().resulting_slot_state(),
///     WrappingKeySlotLifecycleState::Provisional
/// );
/// assert_eq!(
///     output.slot_receipt().outcome_custody_mode(),
///     OutputSlotCustodyMode::PublicMultiUse
/// );
/// assert_eq!(output.slot_receipt().settled_fencing_token(), Some(token));
/// assert_eq!(verified, expected_forms);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct CredentialStoreOutput {
    pub(super) slot_receipt: CredentialStoreSlotReceipt,
    pub(super) loaded_wrapping_key: Option<SecretWrapper>,
}

/// Static parameters passed to [`ICredentialStorePort::inspect_slot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotInspectParams {
    /// Authorized holder principal owning the inspected slot.
    pub holder_principal: PrincipalId,
    /// Non-secret wrapping-key slot identifier to inspect.
    pub target_slot_id: WrappingKeySlotId,
    /// Expected symmetric wrapping-key width class for the slot.
    pub expected_width: WrappingKeyWidthClass,
}

/// Per-run execution payload passed to [`ICredentialStorePort::inspect_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotInspectPayload {
    /// Narrowed non-`SagaRun` execution stage idempotency key being reconciled.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Active fencing token authorizing this reconciliation inspection.
    pub fencing_token: FencingToken,
}

/// Non-secret attributes of an occupied wrapping-key slot observed during keystore reconciliation (`CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreObservedSlot {
    /// Symmetric wrapping-key width class recorded in non-secret slot metadata.
    pub wrapping_key_width: WrappingKeyWidthClass,
    /// Current lifecycle state of the occupied slot.
    pub lifecycle_state: WrappingKeySlotLifecycleState,
    /// Optional fencing token recorded on the occupied slot entry.
    pub recorded_fencing_token: Option<FencingToken>,
}

/// Non-secret observation sum returned inside [`CredentialStoreSlotInspection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreSlotObservation {
    /// Target wrapping-key slot has no recorded entry in the operating-system keystore.
    Absent,
    /// Target wrapping-key slot holds a recorded non-secret slot entry.
    Occupied(CredentialStoreObservedSlot),
}

/// Constructor parameters for [`CredentialStoreSlotInspection::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotInspectionParams {
    /// Closed operating-system keystore adapter member identifier.
    pub member_identifier: CredentialStoreIdentifier,
    /// Authorized holder principal owning the inspected slot.
    pub holder_principal: PrincipalId,
    /// Inspected wrapping-key slot identifier.
    pub target_slot_id: WrappingKeySlotId,
    /// Fencing token presented for this reconciliation inspection.
    pub fencing_token: FencingToken,
    /// Non-secret slot presence and lifecycle observation.
    pub observation: CredentialStoreSlotObservation,
}

/// Non-secret slot-inspection result returned by [`ICredentialStorePort::inspect_slot`] (`IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-SLOT-OBSERVATION-ABSENT, BRANCH-SLOT-OBSERVATION-OCCUPIED-REVERTED, BRANCH-SLOT-OBSERVATION-OCCUPIED-PERSISTED
/// // Contract: CredentialStoreSlotInspection maps Absent -> NoEffectObserved, Occupied(CompensatedRemoved) -> RevertedOnServiceState, and Occupied(Active) -> CounterpartyStateOccupied without loading secret material.
/// // Arrange: three CredentialStoreSlotInspection values covering Absent, Occupied(CompensatedRemoved), and Occupied(Active).
/// // Act: read presence() and settlement_fact_kind() across all three inspections.
/// // Assert: presence and ObservedSettlementFactKind match each lifecycle state.
/// use boundary_wrappers::idempotency_primitives::{FencingToken, ObservedSettlementFactKind};
/// use credential_store_port::declaration::{
///     CredentialStoreIdentifier, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
///     WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
/// };
/// use credential_store_port::port::{
///     CredentialStoreObservedSlot, CredentialStoreSlotInspection,
///     CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation,
///     CredentialStoreSlotPresence,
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
///         bytes: [0x51_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x61_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let token = FencingToken::initial();
/// let absent = CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
///     member_identifier: CredentialStoreIdentifier::LinuxSecretService,
///     holder_principal: principal.clone(),
///     target_slot_id: slot,
///     fencing_token: token,
///     observation: CredentialStoreSlotObservation::Absent,
/// });
/// let reverted = CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
///     member_identifier: CredentialStoreIdentifier::LinuxSecretService,
///     holder_principal: principal.clone(),
///     target_slot_id: slot,
///     fencing_token: token,
///     observation: CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
///         wrapping_key_width: WrappingKeyWidthClass::Bits256,
///         lifecycle_state: WrappingKeySlotLifecycleState::CompensatedRemoved,
///         recorded_fencing_token: Some(token),
///     }),
/// });
/// let active = CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
///     member_identifier: CredentialStoreIdentifier::LinuxSecretService,
///     holder_principal: principal,
///     target_slot_id: slot,
///     fencing_token: token,
///     observation: CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
///         wrapping_key_width: WrappingKeyWidthClass::Bits256,
///         lifecycle_state: WrappingKeySlotLifecycleState::Active,
///         recorded_fencing_token: Some(token),
///     }),
/// });
///
/// // Act
/// let summary = [
///     (absent.presence(), absent.settlement_fact_kind()),
///     (reverted.presence(), reverted.settlement_fact_kind()),
///     (active.presence(), active.settlement_fact_kind()),
/// ];
///
/// // Assert
/// assert_eq!(
///     summary,
///     [
///         (
///             CredentialStoreSlotPresence::Absent,
///             ObservedSettlementFactKind::NoEffectObserved,
///         ),
///         (
///             CredentialStoreSlotPresence::Occupied,
///             ObservedSettlementFactKind::RevertedOnServiceState,
///         ),
///         (
///             CredentialStoreSlotPresence::Occupied,
///             ObservedSettlementFactKind::CounterpartyStateOccupied,
///         ),
///     ]
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSlotInspection {
    pub(super) member_identifier: CredentialStoreIdentifier,
    pub(super) holder_principal: PrincipalId,
    pub(super) target_slot_id: WrappingKeySlotId,
    pub(super) fencing_token: FencingToken,
    pub(super) observation: CredentialStoreSlotObservation,
}

/// Direct two-arm return type for [`ICredentialStorePort::invoke`].
pub type CredentialStorePortReturn = Result<CredentialStoreOutput, CredentialStoreError>;

/// Heap-allocated sendable future returned by [`ICredentialStorePort::invoke`].
pub type CredentialStoreCallFuture<'a> =
    Pin<Box<dyn Future<Output = CredentialStorePortReturn> + Send + 'a>>;

/// Direct two-arm return type for [`ICredentialStorePort::inspect_slot`].
pub type CredentialStoreSlotInspectReturn =
    Result<CredentialStoreSlotInspection, CredentialStoreError>;

/// Heap-allocated sendable future returned by [`ICredentialStorePort::inspect_slot`].
pub type CredentialStoreSlotInspectFuture<'a> =
    Pin<Box<dyn Future<Output = CredentialStoreSlotInspectReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable `Send`-future port trait for holder-scoped operating-system native keystore backends (`IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07
/// // Contract: ICredentialStorePort is dyn-compatible and Send + Sync without Sized bounds, associated types, or generic methods.
/// // Arrange: a compile-time function accepting &dyn ICredentialStorePort and Box<dyn ICredentialStorePort>.
/// // Act: check that trait object references and boxes satisfy Send + Sync trait bounds.
/// // Assert: the trait-object signatures compile cleanly.
/// use credential_store_port::port::ICredentialStorePort;
///
/// // Arrange
/// fn assert_dyn_port_bounds<T: Send + Sync + ?Sized>() {}
/// fn accept_borrowed_port(_port: &dyn ICredentialStorePort) {}
/// fn accept_boxed_port(_port: Box<dyn ICredentialStorePort>) {}
///
/// // Act & Assert
/// assert_dyn_port_bounds::<dyn ICredentialStorePort>();
/// let _borrowed_fn: fn(&dyn ICredentialStorePort) = accept_borrowed_port;
/// let _boxed_fn: fn(Box<dyn ICredentialStorePort>) = accept_boxed_port;
/// ```
pub trait ICredentialStorePort: Send + Sync {
    /// Executes a holder-scoped wrapping-key store, load, rotate, finalize, compensate, or retire stage invocation.
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a>;

    /// Observes non-secret slot presence, width, lifecycle state, and recorded fencing token without loading secret wrapping-key bytes.
    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a>;
}

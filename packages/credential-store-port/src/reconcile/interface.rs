//! Standalone four-slot reconciliation aliases, collaborator `deps`, plan `params`, runtime `payload`, and validated [`CredentialStoreReconcileOutcome`] definitions for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, OutcomeOutputSlotDeclaration,
};
#[cfg(test)]
use idempotency_store_port::declaration::{InputFingerprintRecord, SingleUseCustodySlot};
#[cfg(test)]
use idempotency_store_port::port::{IdempotencyStoreOutput, IdempotencyStorePortReturn};
use idempotency_store_port::port::{StageOutcomeSettledResponse, StageResumeDecision};

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreOperationKind,
    CredentialStoreOutputSlotForms, CredentialStoreStagePlanParams,
};
#[cfg(test)]
use crate::error::CredentialStoreError;
use crate::port::{
    CredentialStoreObservedSlot, CredentialStoreOutput, ICredentialStorePort,
    SingleSlotIrreversibleReceiptParams, SlotTransitionReceiptParams,
};

pub use super::interface_errors::{
    CredentialStoreReconcileError, CustodiedWrapperConformanceContext,
    EmittedOutputVerificationContext, FencedCredentialStoreError, FencedCredentialStoreErrorParams,
    IncompatibleSettledOutcomeContext, ObservedSlotFencingConflictContext,
    SettledObservedConflictContext, SlotInspectionMismatchContext,
};
pub use super::interface_identifiers::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreCustodiedSlotViolation,
    CredentialStoreEmittedOutputViolation, CredentialStoreObservedConflictKind,
    CredentialStoreObservedConflictReason, CredentialStoreReconcileRecoveryClassification,
    CredentialStoreReconcileResolution, MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES,
    OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH, OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH,
    SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH,
};

/// Shared dynamically dispatchable [`ICredentialStorePort`] handle registered inside [`CredentialStoreReconcileMember`].
pub type SharedCredentialStorePort = Arc<dyn ICredentialStorePort>;

/// Deterministic ordered collaborator map keying constructed [`CredentialStoreReconcileMember`] entries by [`CredentialStoreIdentifier`].
pub type CredentialStoreReconcileMemberMap =
    BTreeMap<CredentialStoreIdentifier, CredentialStoreReconcileMember>;

/// Direct two-arm reconciliation return alias yielding [`CredentialStoreReconcileOutcome`] or [`CredentialStoreReconcileError`].
pub type CredentialStoreReconcileReturn =
    Result<CredentialStoreReconcileOutcome, CredentialStoreReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_credential_store`].
pub type CredentialStoreReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = CredentialStoreReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function pointer signature implemented by [`super::reconcile_credential_store`].
pub type CredentialStoreReconcileFn = for<'a> fn(
    &'a CredentialStoreReconcileDeps,
    CredentialStoreReconcileParams,
    CredentialStoreReconcilePayload,
) -> CredentialStoreReconcileFuture<'a>;

/// Constructed operating-system native keystore member paired with its validated [`CredentialStoreDeclaration`].
#[derive(Clone)]
pub struct CredentialStoreReconcileMember {
    /// Selected keystore adapter member's validated capability and holder-scope declaration.
    pub declaration: CredentialStoreDeclaration,
    /// Shared dynamically dispatchable [`ICredentialStorePort`] handle.
    pub port: SharedCredentialStorePort,
}

/// Collaborator dependency bundle for [`super::reconcile_credential_store`] holding solely the keystore and idempotency-store collaborator maps.
#[derive(Clone, Debug)]
pub struct CredentialStoreReconcileDeps {
    /// Deterministic ordered map of constructed keystore members keyed by [`CredentialStoreIdentifier`].
    pub credential_store_members: CredentialStoreReconcileMemberMap,
    /// Idempotency-store collaborator dependency bundle handed directly to [`idempotency_store_port::call::call_idempotency_store`].
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
}

/// Static stage-plan and store-selection parameters for [`super::reconcile_credential_store`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreReconcileParams {
    /// Selected operating-system native keystore member identifier.
    pub credential_store_identifier: CredentialStoreIdentifier,
    /// Admitted irreversible stage operation plan parameters.
    pub stage_plan_params: CredentialStoreStagePlanParams,
    /// Holder-scoped idempotency-store call parameters for `ResumeStageByKey` and `SettleStageOutcome`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive durable outcome-record schema version persisted and checked on replay.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Per-run reconciliation payload supplying the narrowed stage key, caller clock start timestamp, and optional expected fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreReconcilePayload {
    /// Narrowed non-`SagaRun` execution stage idempotency key being reconciled.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Caller's `clock-port`-issued start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS` and `>= stage_key.issued_at_unix_millis()`).
    pub call_started_at_unix_millis: u64,
    /// Optional expected composite [`InputFingerprint`] checked against persisted store metadata on `ResumeStageByKey`.
    pub expected_fingerprint: Option<InputFingerprint>,
}

/// Infallible constructor parameters for [`CredentialStoreReconcileOutcome::new_single_slot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSlotReconcileOutcomeParams {
    /// Closed classification of how reconciliation established the settled output.
    pub resolution: CredentialStoreReconcileResolution,
    /// Single-slot irreversible receipt parameters supplying `settled_fencing_token`.
    pub receipt_params: SingleSlotIrreversibleReceiptParams,
    /// Durable retention expiry deadline in Unix milliseconds reported by the idempotency store.
    pub retention_expires_at_unix_millis: u64,
    /// Optional non-secret keystore slot attributes observed during reconciliation.
    pub observed_slot: Option<CredentialStoreObservedSlot>,
}

/// Infallible constructor parameters for [`CredentialStoreReconcileOutcome::new_slot_transition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotTransitionReconcileOutcomeParams {
    /// Closed classification of how reconciliation established the settled output.
    pub resolution: CredentialStoreReconcileResolution,
    /// Two-slot transition receipt parameters supplying `settled_fencing_token`.
    pub receipt_params: SlotTransitionReceiptParams,
    /// Durable retention expiry deadline in Unix milliseconds reported by the idempotency store.
    pub retention_expires_at_unix_millis: u64,
    /// Optional non-secret keystore slot attributes observed during reconciliation.
    pub observed_slot: Option<CredentialStoreObservedSlot>,
}

/// Boundary constructor parameters for [`CredentialStoreReconcileOutcome::try_from_verified_output`].
#[derive(Clone)]
pub struct VerifiedOutputReconcileOutcomeParams {
    /// Closed classification of how reconciliation established the settled output.
    pub resolution: CredentialStoreReconcileResolution,
    /// Candidate verified [`CredentialStoreOutput`] checked to carry zero loaded wrapping key and matching settled fencing token.
    pub output: CredentialStoreOutput,
    /// Authoritative [`FencingToken`] under which the reconciliation settled.
    pub settled_fencing_token: FencingToken,
    /// Durable retention expiry deadline in Unix milliseconds reported by the idempotency store.
    pub retention_expires_at_unix_millis: u64,
    /// Optional non-secret keystore slot attributes observed during reconciliation.
    pub observed_slot: Option<CredentialStoreObservedSlot>,
}

/// Secret-free validation error returned by [`CredentialStoreReconcileOutcome::try_from_verified_output`] with `std::mem::size_of::<Self>() < MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES` (`128`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStoreReconcileOutcomeValidationError {
    /// Candidate output unexpectedly carried a loaded secret wrapping key (`IW-04`, `CR-07`).
    UnexpectedLoadedWrappingKey {
        /// Secret form descriptor of the rejected loaded wrapping key.
        received_form: SecretFormDescriptor,
    },
    /// Candidate output receipt named non-irreversible `LoadWrappingKey`.
    NonIrreversibleReceiptOperation {
        /// Non-irreversible receipt operation kind refused from reconciliation outcomes.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Candidate output receipt's settled fencing token disagreed with `settled_fencing_token`.
    SettledFencingTokenMismatch {
        /// Authoritative settled fencing token expected by reconciliation.
        expected_fencing_token: FencingToken,
        /// Optional fencing token actually carried on the output receipt.
        receipt_fencing_token: Option<FencingToken>,
    },
}

/// Direct two-arm validation return alias for [`CredentialStoreReconcileOutcome::try_from_verified_output`].
pub type CredentialStoreReconcileOutcomeValidationReturn =
    Result<CredentialStoreReconcileOutcome, CredentialStoreReconcileOutcomeValidationError>;

/// Validated non-secret reconciliation outcome sealing a settled irreversible [`CredentialStoreOutput`] with its [`FencingToken`] and retention metadata (`XA-03`, `IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, IW-04, CR-07, BRANCH-OUTCOME-NEW-INFALLIBLE
/// // Contract: CredentialStoreReconcileOutcome::new_single_slot binds settled_fencing_token from receipt_params and projects all fields without carrying loaded wrapping-key secrets.
/// // Arrange: SingleSlotReconcileOutcomeParams for StoreWrappingKey under AlreadySettledReplay.
/// // Act: construct CredentialStoreReconcileOutcome::new_single_slot, inspect its accessors, and extract the output via into_output().
/// // Assert: resolution, settled_fencing_token, retention_expires_at_unix_millis, observed_slot, and extracted output receipt match exactly with no loaded key.
/// use boundary_wrappers::idempotency_primitives::FencingToken;
/// use credential_store_port::declaration::{
///     CredentialStoreIdentifier, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
///     WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
/// };
/// use credential_store_port::port::{
///     SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
/// };
/// use credential_store_port::reconcile::{
///     CredentialStoreReconcileOutcome, CredentialStoreReconcileResolution,
///     SingleSlotReconcileOutcomeParams,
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
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x33_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let token = FencingToken::initial();
///
/// // Act
/// let outcome = CredentialStoreReconcileOutcome::new_single_slot(
///     SingleSlotReconcileOutcomeParams {
///         resolution: CredentialStoreReconcileResolution::AlreadySettledReplay,
///         receipt_params: SingleSlotIrreversibleReceiptParams {
///             member_identifier: CredentialStoreIdentifier::MacosKeychain,
///             holder_principal: principal,
///             operation: SingleSlotIrreversibleOperationKind::StoreWrappingKey,
///             target_slot_id: slot,
///             wrapping_key_width: WrappingKeyWidthClass::Bits256,
///             settled_fencing_token: token,
///         },
///         retention_expires_at_unix_millis: 1_700_000_060_000,
///         observed_slot: None,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     outcome.resolution(),
///     CredentialStoreReconcileResolution::AlreadySettledReplay
/// );
/// assert_eq!(outcome.settled_fencing_token(), token);
/// assert_eq!(outcome.retention_expires_at_unix_millis(), 1_700_000_060_000);
/// assert!(outcome.observed_slot().is_none());
/// assert_eq!(outcome.slot_receipt().settled_fencing_token(), Some(token));
/// let output = outcome.into_output();
/// assert!(output.loaded_wrapping_key().is_none());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct CredentialStoreReconcileOutcome {
    pub(super) resolution: CredentialStoreReconcileResolution,
    pub(super) output: CredentialStoreOutput,
    pub(super) settled_fencing_token: FencingToken,
    pub(super) retention_expires_at_unix_millis: u64,
    pub(super) observed_slot: Option<CredentialStoreObservedSlot>,
}

/// Validated pre-flight member borrow and expected output slot forms passed to internal reconciliation helpers.
pub(super) struct PreflightContext<'a> {
    pub(super) member: &'a CredentialStoreReconcileMember,
    pub(super) expected_output_forms: CredentialStoreOutputSlotForms,
}

/// Expected `PublicMultiUse` single output slot declaration paired with its outcome record form.
pub(super) struct ExpectedPublicOutputSlotAndForm {
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

/// Durably settled store response paired with its validated data-only [`ObservedSettlementOutcome`].
pub(super) struct SettledObservedFactPair {
    pub(super) settled_response: Box<StageOutcomeSettledResponse>,
    pub(super) observed_outcome: ObservedSettlementOutcome,
}

/// Internal reconciliation outcome paired with its deterministic store-measured `duration_millis`.
pub(super) struct TimedReconcileExecution {
    pub(super) result: CredentialStoreReconcileReturn,
    pub(super) duration_millis: u64,
}

/// Internal two-arm return alias for [`super::outcome::verify_irreversible_receipt_operation`].
pub(super) type InternalOutcomeOperationCheckReturn =
    Result<(), CredentialStoreReconcileOutcomeValidationError>;

/// Internal two-arm unit validation return alias for reconciliation helpers.
pub(super) type InternalUnitValidationReturn = Result<(), CredentialStoreReconcileError>;

/// Internal two-arm pre-flight validation return alias.
pub(super) type InternalPreflightReturn<'a> =
    Result<PreflightContext<'a>, CredentialStoreReconcileError>;

/// Internal two-arm return alias for reclaimed single-use wrapping-key extraction and validation.
pub(super) type InternalCustodiedKeyReturn =
    Result<Option<SingleUseWrapper>, CredentialStoreReconcileError>;

/// Internal two-arm return alias for `ResumeStageByKey` output envelope extraction.
pub(super) type InternalStageResumeDecisionReturn =
    Result<StageResumeDecision, CredentialStoreReconcileError>;

/// Internal two-arm return alias for `SettleStageOutcome` response extraction and submission.
pub(super) type InternalSettledStageResponseReturn =
    Result<Box<StageOutcomeSettledResponse>, CredentialStoreReconcileError>;

/// Internal two-arm return alias for data-only `ObservedServiceSettlement` submission.
pub(super) type InternalSettledObservedFactReturn =
    Result<SettledObservedFactPair, CredentialStoreReconcileError>;

/// Named unit-test return alias used across `#[cfg(test)]` modules without local test-module `type` aliases.
#[cfg(test)]
pub(super) type ReconcileUnitTestReturn = Result<(), Box<dyn std::error::Error>>;

/// Named ready-future poller return alias for `#[cfg(test)]` synchronous polling.
#[cfg(test)]
pub(super) type PolledReadyReturn<T> = Result<T, String>;

/// Named `#[cfg(test)]` setup return alias for constructing a wrapping-key [`SingleUseWrapper`].
#[cfg(test)]
pub(super) type SingleUseWrapperSetupReturn = Result<SingleUseWrapper, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` setup return alias for constructing a raw [`SingleUseCustodySlot`].
#[cfg(test)]
pub(super) type SingleUseCustodySlotSetupReturn =
    Result<SingleUseCustodySlot, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` setup return alias for constructing an [`InputFingerprintRecord`].
#[cfg(test)]
pub(super) type FingerprintRecordSetupReturn =
    Result<InputFingerprintRecord, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` setup return alias for constructing a scripted [`IdempotencyStoreOutput`].
#[cfg(test)]
pub(super) type StoreOutputSetupReturn = Result<IdempotencyStoreOutput, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` one-shot hook invoked inside `ScriptedCredentialStorePort::invoke`.
#[cfg(test)]
pub(super) type InvokeHook = Box<dyn FnOnce() + Send>;

/// Named `#[cfg(test)]` seeded lapsed stage tokens and grant timestamp returned by `seed_lapsed_stage`.
#[cfg(test)]
pub(super) struct SeededLapsedStage {
    pub(super) lapsed_token: FencingToken,
    pub(super) active_fencing_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
}

/// Named `#[cfg(test)]` seeded settled stage token and retention deadline returned by `seed_settled_output_products_stage`.
#[cfg(test)]
pub(super) struct SeededSettledStage {
    pub(super) settled_fencing_token: FencingToken,
    pub(super) retention_expires_at_unix_millis: u64,
}

/// Named `#[cfg(test)]` bundle pairing `FinalizeWrappingKey` reconciliation parameters with its matching stage key.
#[cfg(test)]
pub(super) struct FinalizeParamsAndKey {
    pub(super) params: CredentialStoreReconcileParams,
    pub(super) stage_key: ExecutionStageIdempotencyKey,
}

/// Named `#[cfg(test)]` setup return alias for advancing `IdempotencyStorePortSubstitute`'s virtual clock.
#[cfg(test)]
pub(super) type ClockAdvanceSetupReturn = Result<u64, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` setup return alias for seeding an in-flight stage lease.
#[cfg(test)]
pub(super) type SeededFencingTokenSetupReturn = Result<FencingToken, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` setup return alias for seeding a lapsed stage lease.
#[cfg(test)]
pub(super) type SeededLapsedStageSetupReturn =
    Result<SeededLapsedStage, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` setup return alias for seeding a settled `OutputProducts` stage record.
#[cfg(test)]
pub(super) type SeededSettledStageSetupReturn =
    Result<SeededSettledStage, Box<dyn std::error::Error>>;

/// Named `#[cfg(test)]` synchronous poll return alias over [`IdempotencyStorePortReturn`].
#[cfg(test)]
pub(super) type PolledStorePortReturn = PolledReadyReturn<IdempotencyStorePortReturn>;

/// Named `#[cfg(test)]` setup return alias for constructing a [`CredentialStoreError`].
#[cfg(test)]
pub(super) type CredentialStoreErrorSetupReturn =
    Result<CredentialStoreError, Box<dyn std::error::Error>>;

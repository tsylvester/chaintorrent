//! Reconciliation error types preserving intact callee errors, opaque member sources, and single-use input recovery for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;

use crate::acceptance::RedirectCompositionRefusal;
use crate::declaration::{
    RedirectBackupSnapshotForm, RedirectDeclarationError, RedirectIdentifier,
};
use crate::error::RedirectError;
use crate::port::RedirectPortValidationError;

use super::interface_settled::RedirectSettledSlotDecodeError;

/// Form alignment mismatch between `RedirectReconcilePayload::input_slot_forms.prior_snapshot` and `RedirectReconcilePayload::prior_snapshot` (`XA-03`, `SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectPriorSnapshotFormMismatch {
    /// Declared optional prior backup-snapshot form from `input_slot_forms.prior_snapshot`.
    pub declared_slot_form: Option<RedirectBackupSnapshotForm>,
    /// Actual optional prior backup-snapshot form embedded in `payload.prior_snapshot`.
    pub payload_snapshot_form: Option<RedirectBackupSnapshotForm>,
}

/// Move-only secondary failure encountered while settling a `ValueRefusal` as `ObservedSettlementFactKind::NoEffectObserved` (`XA-03`, `SI-07`, `IC-06`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum RedirectRefusalSettlementError {
    /// Durable idempotency store rejected `SettleStageOutcome`.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Data-only `ObservedSettlement` record assembly failed prior to `SettleStageOutcome`.
    OutcomeRecordAssembly(Box<IdempotencyStoreDeclarationError>),
    /// Durable idempotency store returned a response arm other than `StageOutcomeSettled`.
    UnexpectedStoreOutput {
        /// Actual store operation corresponding to the unexpected output arm.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Durable idempotency store released a mismatched count of unconsumed single-use custody slots.
    ReleasedCustodyMismatch {
        /// Expected count of released single-use custody slots.
        expected_slots: usize,
        /// Actual count of released single-use custody slots.
        actual_slots: usize,
    },
}

/// Move-only compound failure pairing an adapter's `ValueRefusal` [`RedirectError`] with the secondary [`RedirectRefusalSettlementError`] so neither error or opaque member source is swallowed (`XA-03`, `SI-07`, `IC-06`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectRefusalSettlementFailure {
    /// Original `ValueRefusal` [`RedirectError`] returned by `IRedirectPort::invoke`.
    pub redirect_error: RedirectError,
    /// Secondary failure encountered while recording `NoEffectObserved` in the durable store.
    pub settlement_error: RedirectRefusalSettlementError,
}

/// Move-only reconciliation error surface (`Send + Sync + 'static`, `!Clone`, `!Copy`, `< 128` bytes) preserving callee errors, opaque member sources, and single-use recovery (`XA-03`, `SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-RECONCILE-ERROR-INSPECT-SOURCE-AND-RECOVERY, BRANCH-RECONCILE-DEBUG-DISPLAY-SECRET-FREE-AND-EQUALITY
/// // Contract: RedirectReconcileError classifies RedirectPort errors, downcasts opaque member sources through find_source_in_chain, formats secret-free Debug/Display, keeps size_of < 128 bytes, and splits unconsumed SingleUseWrapper intact via take_unconsumed_single_use.
/// // Arrange: a RedirectReconcileError::RedirectPort carrying a pre-effect opaque member error and a 16-byte PresenceConfirmationNonce SingleUseWrapper with ASCII sentinel bytes.
/// // Act: inspect kind(), size_of, find_source_in_chain, Debug/Display, unconsumed_single_use_form, and take_unconsumed_single_use.
/// // Assert: kind equals RedirectPort, size_of < 128, opaque source downcasts intact, Debug/Display omit sentinel bytes, and take_unconsumed_single_use returns a SingleUseWrapper matching descriptor while leaving the outer error intact with None.
/// use std::fmt::{Display, Formatter};
/// use std::mem::size_of;
///
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use redirect_port::error::{
///     RedirectError, RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
/// };
/// use redirect_port::reconcile::{RedirectReconcileError, RedirectReconcileErrorKind};
///
/// #[derive(Clone, Debug, PartialEq, Eq)]
/// struct HostAdapterErr(&'static str);
/// impl Display for HostAdapterErr {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "host-adapter: {}", self.0)
///     }
/// }
/// impl std::error::Error for HostAdapterErr {}
///
/// // Arrange
/// let descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 16,
/// };
/// let nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: descriptor,
///     material: SingleUseMaterial::Public(b"SENTINEL_RECON!!".to_vec()),
/// })?;
/// let redirect_error = RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
///     disposition: RedirectPreEffectDisposition::ValueRefusal,
///     member_source: Box::new(HostAdapterErr("npmrc-locked")),
///     unconsumed_single_use: Some(nonce),
/// });
/// let reconcile_error = RedirectReconcileError::RedirectPort(Box::new(redirect_error));
///
/// // Act
/// let kind = reconcile_error.kind();
/// let byte_size = size_of::<RedirectReconcileError>();
/// let debug_text = format!("{reconcile_error:?}");
/// let display_text = format!("{reconcile_error}");
/// let downcast = reconcile_error
///     .find_source_in_chain::<HostAdapterErr>()
///     .cloned();
/// let form = reconcile_error.unconsumed_single_use_form();
/// let split = reconcile_error.take_unconsumed_single_use();
///
/// // Assert
/// assert_eq!(kind, RedirectReconcileErrorKind::RedirectPort);
/// assert!(byte_size < 128);
/// assert!(!debug_text.contains("SENTINEL_RECON!!"));
/// assert!(!display_text.contains("SENTINEL_RECON!!"));
/// assert_eq!(downcast, Some(HostAdapterErr("npmrc-locked")));
/// assert_eq!(form, Some(descriptor));
/// assert_eq!(
///     split
///         .unconsumed_single_use
///         .as_ref()
///         .map(SingleUseWrapper::form_descriptor),
///     Some(descriptor)
/// );
/// assert!(!split.error.has_unconsumed_single_use());
/// assert_eq!(
///     split.error.find_source_in_chain::<HostAdapterErr>(),
///     Some(&HostAdapterErr("npmrc-locked"))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum RedirectReconcileError {
    /// Requested redirect member was absent or miskeyed in `RedirectReconcileDeps::redirect_members`.
    UnselectedMember {
        /// Unselected package-manager redirect member identifier.
        identifier: RedirectIdentifier,
    },
    /// Caller supplied `reconcile_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroStartTimestamp,
    /// Pre-store `accept_redirect` refused plan parameters or input slot forms.
    Acceptance(RedirectCompositionRefusal),
    /// Pre-store borrowed receipt validation rejected authorizing principal, scoped binding, or prior snapshot.
    ObservePayload(RedirectPortValidationError),
    /// Declared `input_slot_forms.prior_snapshot` disagreed with `payload.prior_snapshot`.
    PriorSnapshotFormMismatch(Box<RedirectPriorSnapshotFormMismatch>),
    /// Durable idempotency store returned an intact `IdempotencyStoreError`.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Reclaimed in-flight or released single-use custody slots disagreed with declared slot expectations.
    CustodySlotMismatch {
        /// Expected count of single-use custody slots.
        expected_slots: usize,
        /// Actual count of single-use custody slots observed.
        actual_slots: usize,
    },
    /// Durable idempotency store returned an unexpected output arm for the requested operation.
    UnexpectedStoreOutput {
        /// Store operation kind invoked by reconciliation.
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual store operation corresponding to the returned output arm.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Persisted settled-output slot decoding or receipt verification failed.
    SettledSlotDecode(Box<RedirectSettledSlotDecodeError>),
    /// Redirect port observation or invocation returned an intact `RedirectError`.
    RedirectPort(Box<RedirectError>),
    /// Host settlement observation failed `RedirectSettlementObservation::verify_receipt`.
    ObservationReceipt(RedirectPortValidationError),
    /// Re-executed redirect output failed `RedirectOutput::verify_receipt`.
    EmittedOutputReceipt(Box<RedirectDeclarationError>),
    /// Durable outcome-record assembly failed prior to `SettleStageOutcome`.
    OutcomeRecordAssembly(Box<IdempotencyStoreDeclarationError>),
    /// Recording `NoEffectObserved` for a `ValueRefusal` failed while preserving both errors intact.
    RefusalSettlement(Box<RedirectRefusalSettlementFailure>),
}

/// Owned split returned by [`RedirectReconcileError::take_unconsumed_single_use`] separating any unconsumed [`SingleUseWrapper`] while keeping the outer [`RedirectReconcileError`] intact (`XA-03`, `SI-07`, `IC-06`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectReconcileErrorSingleUseSplit {
    /// Intact outer [`RedirectReconcileError`] with any unconsumed single-use wrapper moved out.
    pub error: RedirectReconcileError,
    /// Extracted unconsumed move-only [`SingleUseWrapper`] when present.
    pub unconsumed_single_use: Option<SingleUseWrapper>,
}

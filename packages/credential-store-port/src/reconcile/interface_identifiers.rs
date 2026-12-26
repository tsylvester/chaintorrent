//! Framing-width and error-size ceiling constants, closed-set identifiers, and parameterized conflict and violation descriptors for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use idempotency_store_port::declaration::SingleUseCustodySlotForm;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use crate::port::CredentialStorePortValidationError;

/// Single `OutputSlotCustodyMode::PublicMultiUse` slot index (`0_u16`) persisted when settling irreversible `CredentialStoreSlotReceipt` records.
pub const CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX: u16 = 0_u16;

/// Fixed non-secret `SettledOutputSlot` receipt-witness byte width (`144`: `7` tags, `8`-byte LE fencing sequence, `64`-byte primary slot ID, `1`-byte related-slot presence tag, and `64`-byte related slot ID or zero fill).
pub const SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH: usize = 144_usize;

/// Fixed non-secret `ObservedServiceSettlement` byte width for an absent wrapping-key slot (`68`: `4`-byte header plus `64`-byte target slot ID).
pub const OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH: usize = 68_usize;

/// Fixed non-secret `ObservedServiceSettlement` byte width for an occupied wrapping-key slot (`79`: `68`-byte header plus width tag, lifecycle tag, `1`-byte fencing presence tag, and `8`-byte LE fencing sequence or zero fill).
pub const OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH: usize = 79_usize;

/// Strict stack-size upper bound in bytes (`128`) enforced on [`super::CredentialStoreReconcileError`] and [`super::CredentialStoreReconcileOutcomeValidationError`].
pub const MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES: usize = 128_usize;

/// Closed identifier classifying how a succeeded reconciliation established its durably settled [`crate::port::CredentialStoreOutput`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, IW-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// // Contract: CredentialStoreReconcileResolution::ALL orders all three variants by ascending Ord and nonzero tags 1..=3 with canonical snake-case names.
/// // Arrange: all closed CredentialStoreReconcileResolution variants from ALL.
/// // Act: read name() and tag() on each variant.
/// // Assert: pairs match ("already_settled_replay", 1), ("observed_already_applied", 2), and ("reexecuted_on_keystore", 3) in ascending Ord order.
/// use credential_store_port::reconcile::CredentialStoreReconcileResolution;
///
/// // Arrange
/// let all = CredentialStoreReconcileResolution::ALL;
///
/// // Act
/// let pairs = all.map(|resolution| (resolution.name(), resolution.tag()));
///
/// // Assert
/// assert_eq!(
///     pairs,
///     [
///         ("already_settled_replay", 1_u8),
///         ("observed_already_applied", 2_u8),
///         ("reexecuted_on_keystore", 3_u8),
///     ]
/// );
/// assert!(all[0] < all[1] && all[1] < all[2]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreReconcileResolution {
    /// Existing settled `OutputProducts` record replayed directly without invoking `ICredentialStorePort` (`"already_settled_replay"`, tag `1_u8`).
    AlreadySettledReplay,
    /// Non-secret `inspect_slot` confirmed the operation's resulting state was already present on the keystore and settled `OutputProducts` (`"observed_already_applied"`, tag `2_u8`).
    ObservedAlreadyApplied,
    /// Keystore mutation re-executed under `CallerFencedLease` and settled `OutputProducts` (`"reexecuted_on_keystore"`, tag `3_u8`).
    ReexecutedOnKeystore,
}

/// Closed identifier classifying non-secret slot conflicts observed during keystore reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreObservedConflictKind {
    /// Source slot required by `FinalizeWrappingKey` or `RetireWrappingKey` was absent on the keystore (`"missing_source_slot"`, tag `1_u8`).
    MissingSourceSlot,
    /// Occupied slot carried a wrapping-key width disagreeing with the admitted stage plan (`"wrapping_key_width_disagreement"`, tag `2_u8`).
    WrappingKeyWidthDisagreement,
    /// Occupied slot carried a lifecycle state incompatible with both pre-effect and resulting states (`"incompatible_lifecycle_state"`, tag `3_u8`).
    IncompatibleLifecycleState,
}

/// Parameterized closed conflict reason capturing non-secret keystore state contradicting the planned stage operation.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-CONFLICT-AND-VIOLATION-PROJECTIONS-AND-DISPLAY
/// // Contract: CredentialStoreObservedConflictReason projects its closed kind() and renders secret-free Display text from canonical snake-case names.
/// // Arrange: a WrappingKeyWidthDisagreement reason comparing Bits256 against Bits512.
/// // Act: read kind() and format via std::fmt::Display.
/// // Assert: kind() equals WrappingKeyWidthDisagreement and Display renders canonical snake-case names without Debug spellings.
/// use credential_store_port::declaration::WrappingKeyWidthClass;
/// use credential_store_port::reconcile::{
///     CredentialStoreObservedConflictKind, CredentialStoreObservedConflictReason,
/// };
///
/// // Arrange
/// let reason = CredentialStoreObservedConflictReason::WrappingKeyWidthDisagreement {
///     expected_width: WrappingKeyWidthClass::Bits256,
///     observed_width: WrappingKeyWidthClass::Bits512,
/// };
///
/// // Act
/// let kind = reason.kind();
/// let rendered = reason.to_string();
///
/// // Assert
/// assert_eq!(kind, CredentialStoreObservedConflictKind::WrappingKeyWidthDisagreement);
/// assert!(rendered.contains("wrapping_key_width_disagreement"));
/// assert!(rendered.contains("wrapping_key_256_bit"));
/// assert!(rendered.contains("wrapping_key_512_bit"));
/// assert!(!rendered.contains("Bits256"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreObservedConflictReason {
    /// Target slot was absent when `FinalizeWrappingKey` or `RetireWrappingKey` required an existing slot.
    MissingSourceSlot {
        /// Planned irreversible operation requiring an occupied source slot.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Occupied slot reported a different [`WrappingKeyWidthClass`] than the stage plan expected.
    WrappingKeyWidthDisagreement {
        /// Expected symmetric wrapping-key width class from the stage plan.
        expected_width: WrappingKeyWidthClass,
        /// Observed symmetric wrapping-key width class reported by `inspect_slot`.
        observed_width: WrappingKeyWidthClass,
    },
    /// Occupied slot reported a [`WrappingKeySlotLifecycleState`] incompatible with the planned operation.
    IncompatibleLifecycleState {
        /// Planned irreversible operation encountering an incompatible slot state.
        operation_kind: CredentialStoreOperationKind,
        /// Conflicting lifecycle state reported by `inspect_slot`.
        observed_state: WrappingKeySlotLifecycleState,
    },
}

/// Closed recovery-routing classification guiding `plan-orchestrator` completers on [`super::CredentialStoreReconcileError`] (`XA-03`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-RECOVERY-CLASSIFICATION-PREDICATES
/// // Contract: CredentialStoreReconcileRecoveryClassification projects exact (requires_operator_escalation, is_durably_settled_failure) booleans across all four variants.
/// // Arrange: all four CredentialStoreReconcileRecoveryClassification variants from ALL.
/// // Act: project (requires_operator_escalation(), is_durably_settled_failure()) on each variant.
/// // Assert: EscalateToOperator yields (true, false), DurablySettledObservedFailure yields (false, true), and the remaining two yield (false, false).
/// use credential_store_port::reconcile::CredentialStoreReconcileRecoveryClassification;
///
/// // Arrange
/// let all = CredentialStoreReconcileRecoveryClassification::ALL;
///
/// // Act
/// let flags = all.map(|class| {
///     (
///         class.requires_operator_escalation(),
///         class.is_durably_settled_failure(),
///     )
/// });
///
/// // Assert
/// assert_eq!(
///     flags,
///     [
///         (false, false),
///         (false, false),
///         (false, true),
///         (true, false),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreReconcileRecoveryClassification {
    /// Caller or stage plan violated preconditions without corrupting durable custody (`"inspect_caller_preconditions"`, tag `1_u8`).
    InspectCallerPreconditions,
    /// Transient lease contention, superseded token, or keystore unavailability recoverable by retry (`"retry_after_lease_or_keystore_recovery"`, tag `2_u8`).
    RetryAfterLeaseOrKeystoreRecovery,
    /// Non-secret observed conflict or replayed failure is already durably settled (`"durably_settled_observed_failure"`, tag `3_u8`).
    DurablySettledObservedFailure,
    /// Unresolvable integrity, custody, fencing, or post-effect failure requiring operator escalation (`"escalate_to_operator"`, tag `4_u8`).
    EscalateToOperator,
}

/// Secret-free violation classifying why a reclaimed single-use custody slot failed conformance before keystore re-execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStoreCustodiedSlotViolation {
    /// Reclaimed custody slot carried an index other than [`CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX`].
    UnexpectedSlotIndex {
        /// Expected zero-based custody slot index (`0_u16`).
        expected_slot_index: u16,
        /// Actual slot index carried on the reclaimed custody slot.
        actual_slot_index: u16,
    },
    /// Reclaimed custody slot carried a protocol-product variant rather than `SingleUseCustodyValue::RawWrapper`.
    NonRawWrapperCustodyForm {
        /// Actual closed [`SingleUseCustodySlotForm`] carried by the reclaimed slot.
        actual_slot_form: SingleUseCustodySlotForm,
    },
    /// Borrow-only receipt inspection on the reclaimed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] failed.
    ReceiptInspection(SingleUseWrapperError),
    /// Custody-eligibility exposure check on the reclaimed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] failed.
    CustodyExposure(SingleUseWrapperError),
}

/// Secret-free violation classifying why an emitted [`crate::port::CredentialStoreOutput`] failed post-invoke verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStoreEmittedOutputViolation {
    /// Output failed [`crate::port::CredentialStoreOutput::verify_output_slot_forms`].
    SlotFormConformance(CredentialStorePortValidationError),
    /// Receipt member identifier disagreed with the selected [`CredentialStoreIdentifier`].
    MemberIdentifierDisagreement {
        /// Expected selected operating-system keystore member identifier.
        expected_identifier: CredentialStoreIdentifier,
        /// Actual member identifier reported on the emitted receipt.
        actual_identifier: CredentialStoreIdentifier,
    },
    /// Receipt holder principal disagreed with the stage plan's [`PrincipalId`].
    HolderPrincipalDisagreement {
        /// Expected authorized holder principal from the stage plan.
        expected_principal: PrincipalId,
        /// Actual holder principal reported on the emitted receipt.
        actual_principal: PrincipalId,
    },
    /// Receipt operation kind disagreed with the stage plan's [`CredentialStoreOperationKind`].
    OperationKindDisagreement {
        /// Expected planned irreversible operation kind.
        expected_operation: CredentialStoreOperationKind,
        /// Actual operation kind reported on the emitted receipt.
        actual_operation: CredentialStoreOperationKind,
    },
    /// Receipt primary or related [`WrappingKeySlotId`] disagreed with the stage plan's slot topology.
    TargetSlotSubjectDisagreement {
        /// Expected primary target wrapping-key slot identifier.
        expected_primary_slot: WrappingKeySlotId,
        /// Actual primary target wrapping-key slot identifier reported on the emitted receipt.
        actual_primary_slot: WrappingKeySlotId,
        /// Expected optional related wrapping-key slot identifier.
        expected_related_slot: Option<WrappingKeySlotId>,
        /// Actual optional related wrapping-key slot identifier reported on the emitted receipt.
        actual_related_slot: Option<WrappingKeySlotId>,
    },
    /// Receipt settled fencing token disagreed with the active reclaimed [`FencingToken`].
    SettledFencingTokenDisagreement {
        /// Expected active reclaimed fencing token.
        expected_fencing_token: FencingToken,
        /// Actual optional fencing token reported on the emitted receipt.
        actual_fencing_token: Option<FencingToken>,
    },
}

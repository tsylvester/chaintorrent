//! Closed-set constants, canonical spellings, nonzero framing tags, conflict/violation projections, secret-free `Display`, and declaration-only `Debug` for [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::declaration::WrappingKeySlotId;
use crate::port::CredentialStorePortValidationError;

use super::interface::{
    CredentialStoreCustodiedSlotViolation, CredentialStoreEmittedOutputViolation,
    CredentialStoreObservedConflictKind, CredentialStoreObservedConflictReason,
    CredentialStoreReconcileMember, CredentialStoreReconcileRecoveryClassification,
    CredentialStoreReconcileResolution,
};

struct OptionalDisplay<T>(Option<T>);

impl<T: Display> Display for OptionalDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => Display::fmt(value, f),
            None => f.write_str("none"),
        }
    }
}

struct SlotIdHex(WrappingKeySlotId);

impl Display for SlotIdHex {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl CredentialStoreReconcileResolution {
    /// Complete closed member set in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [
        Self::AlreadySettledReplay,
        Self::ObservedAlreadyApplied,
        Self::ReexecutedOnKeystore,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this resolution classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlreadySettledReplay => "already_settled_replay",
            Self::ObservedAlreadyApplied => "observed_already_applied",
            Self::ReexecutedOnKeystore => "reexecuted_on_keystore",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=3_u8`) for this resolution classification.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AlreadySettledReplay => 1_u8,
            Self::ObservedAlreadyApplied => 2_u8,
            Self::ReexecutedOnKeystore => 3_u8,
        }
    }
}

impl CredentialStoreObservedConflictKind {
    /// Complete closed member set in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [
        Self::MissingSourceSlot,
        Self::WrappingKeyWidthDisagreement,
        Self::IncompatibleLifecycleState,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this conflict kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MissingSourceSlot => "missing_source_slot",
            Self::WrappingKeyWidthDisagreement => "wrapping_key_width_disagreement",
            Self::IncompatibleLifecycleState => "incompatible_lifecycle_state",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=3_u8`) for this conflict kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MissingSourceSlot => 1_u8,
            Self::WrappingKeyWidthDisagreement => 2_u8,
            Self::IncompatibleLifecycleState => 3_u8,
        }
    }
}

impl CredentialStoreObservedConflictReason {
    /// Projects the closed unit [`CredentialStoreObservedConflictKind`] for this conflict reason.
    #[must_use]
    pub const fn kind(self) -> CredentialStoreObservedConflictKind {
        match self {
            Self::MissingSourceSlot { .. } => {
                CredentialStoreObservedConflictKind::MissingSourceSlot
            }
            Self::WrappingKeyWidthDisagreement { .. } => {
                CredentialStoreObservedConflictKind::WrappingKeyWidthDisagreement
            }
            Self::IncompatibleLifecycleState { .. } => {
                CredentialStoreObservedConflictKind::IncompatibleLifecycleState
            }
        }
    }
}

impl Display for CredentialStoreObservedConflictReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingSourceSlot { operation_kind } => write!(
                f,
                "{}: operation={}",
                self.kind().name(),
                operation_kind.name()
            ),
            Self::WrappingKeyWidthDisagreement {
                expected_width,
                observed_width,
            } => write!(
                f,
                "{}: expected_width={} observed_width={}",
                self.kind().name(),
                expected_width.name(),
                observed_width.name()
            ),
            Self::IncompatibleLifecycleState {
                operation_kind,
                observed_state,
            } => write!(
                f,
                "{}: operation={} observed_state={}",
                self.kind().name(),
                operation_kind.name(),
                observed_state.name()
            ),
        }
    }
}

impl CredentialStoreReconcileRecoveryClassification {
    /// Complete closed member set in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 4] = [
        Self::InspectCallerPreconditions,
        Self::RetryAfterLeaseOrKeystoreRecovery,
        Self::DurablySettledObservedFailure,
        Self::EscalateToOperator,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this recovery classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InspectCallerPreconditions => "inspect_caller_preconditions",
            Self::RetryAfterLeaseOrKeystoreRecovery => "retry_after_lease_or_keystore_recovery",
            Self::DurablySettledObservedFailure => "durably_settled_observed_failure",
            Self::EscalateToOperator => "escalate_to_operator",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=4_u8`) for this recovery classification.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::InspectCallerPreconditions => 1_u8,
            Self::RetryAfterLeaseOrKeystoreRecovery => 2_u8,
            Self::DurablySettledObservedFailure => 3_u8,
            Self::EscalateToOperator => 4_u8,
        }
    }

    /// Returns `true` solely on [`Self::EscalateToOperator`].
    #[must_use]
    pub const fn requires_operator_escalation(self) -> bool {
        match self {
            Self::EscalateToOperator => true,
            Self::InspectCallerPreconditions
            | Self::RetryAfterLeaseOrKeystoreRecovery
            | Self::DurablySettledObservedFailure => false,
        }
    }

    /// Returns `true` solely on [`Self::DurablySettledObservedFailure`].
    #[must_use]
    pub const fn is_durably_settled_failure(self) -> bool {
        match self {
            Self::DurablySettledObservedFailure => true,
            Self::InspectCallerPreconditions
            | Self::RetryAfterLeaseOrKeystoreRecovery
            | Self::EscalateToOperator => false,
        }
    }
}

impl CredentialStoreCustodiedSlotViolation {
    /// Borrows the underlying [`SingleUseWrapperError`] on [`Self::ReceiptInspection`] and [`Self::CustodyExposure`], returning `None` otherwise.
    #[must_use]
    pub const fn wrapper_error(&self) -> Option<&SingleUseWrapperError> {
        match self {
            Self::ReceiptInspection(err) | Self::CustodyExposure(err) => Some(err),
            Self::UnexpectedSlotIndex { .. } | Self::NonRawWrapperCustodyForm { .. } => None,
        }
    }
}

impl Display for CredentialStoreCustodiedSlotViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedSlotIndex {
                expected_slot_index,
                actual_slot_index,
            } => write!(
                f,
                "unexpected_slot_index: expected={expected_slot_index} actual={actual_slot_index}"
            ),
            Self::NonRawWrapperCustodyForm { actual_slot_form } => {
                write!(
                    f,
                    "non_raw_wrapper_custody_form: actual={actual_slot_form:?}"
                )
            }
            Self::ReceiptInspection(err) => write!(f, "receipt_inspection: {err}"),
            Self::CustodyExposure(err) => write!(f, "custody_exposure: {err}"),
        }
    }
}

impl CredentialStoreEmittedOutputViolation {
    /// Borrows the underlying [`CredentialStorePortValidationError`] on [`Self::SlotFormConformance`], returning `None` on receipt-disagreement variants.
    #[must_use]
    pub const fn port_validation_error(&self) -> Option<&CredentialStorePortValidationError> {
        match self {
            Self::SlotFormConformance(err) => Some(err),
            Self::MemberIdentifierDisagreement { .. }
            | Self::HolderPrincipalDisagreement { .. }
            | Self::OperationKindDisagreement { .. }
            | Self::TargetSlotSubjectDisagreement { .. }
            | Self::SettledFencingTokenDisagreement { .. } => None,
        }
    }
}

impl Display for CredentialStoreEmittedOutputViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SlotFormConformance(err) => write!(f, "slot_form_conformance: {err}"),
            Self::MemberIdentifierDisagreement {
                expected_identifier,
                actual_identifier,
            } => write!(
                f,
                "member_identifier_disagreement: expected={} actual={}",
                expected_identifier.name(),
                actual_identifier.name()
            ),
            Self::HolderPrincipalDisagreement {
                expected_principal,
                actual_principal,
            } => write!(
                f,
                "holder_principal_disagreement: expected_form={} actual_form={}",
                expected_principal.form_descriptor().name(),
                actual_principal.form_descriptor().name()
            ),
            Self::OperationKindDisagreement {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "operation_kind_disagreement: expected={} actual={}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::TargetSlotSubjectDisagreement {
                expected_primary_slot,
                actual_primary_slot,
                expected_related_slot,
                actual_related_slot,
            } => write!(
                f,
                "target_slot_subject_disagreement: expected_primary={} actual_primary={} expected_related={} actual_related={}",
                SlotIdHex(*expected_primary_slot),
                SlotIdHex(*actual_primary_slot),
                OptionalDisplay(expected_related_slot.map(SlotIdHex)),
                OptionalDisplay(actual_related_slot.map(SlotIdHex))
            ),
            Self::SettledFencingTokenDisagreement {
                expected_fencing_token,
                actual_fencing_token,
            } => write!(
                f,
                "settled_fencing_token_disagreement: expected={expected_fencing_token} actual={}",
                OptionalDisplay(*actual_fencing_token)
            ),
        }
    }
}

impl Debug for CredentialStoreReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

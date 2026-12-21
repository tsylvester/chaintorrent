//! Closed-set `ALL`, `name`, `tag`, widening, projection, and [`CredentialStorePortValidationError`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotId, WrappingKeySlotLifecycleState,
};
use crate::error::CredentialStoreReceiptFormMismatch;

use super::interface_identifiers::{
    CredentialStoreInvocationEnvelopeKind, CredentialStoreLeaseAuthority,
    CredentialStoreLeaseAuthorityKind, CredentialStorePortValidationError,
    CredentialStoreSlotPresence, CredentialStoreSlotSubject, CredentialStoreSlotSubjectKind,
    SingleSlotIrreversibleOperationKind, SlotTransitionOperationKind,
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

impl CredentialStoreInvocationEnvelopeKind {
    /// All closed [`CredentialStoreInvocationEnvelopeKind`] variants in strictly ascending `Ord` and `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];

    /// Returns the total canonical lowercase snake-case spelling for this envelope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ResumeByKey => "resume_by_key",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=2_u8`) for this envelope kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Fresh => 1_u8,
            Self::ResumeByKey => 2_u8,
        }
    }
}

impl CredentialStoreLeaseAuthorityKind {
    /// All closed [`CredentialStoreLeaseAuthorityKind`] variants in strictly ascending `Ord` and `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::AdapterManagedLease, Self::CallerFencedLease];

    /// Returns the total canonical lowercase snake-case spelling for this lease-authority kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdapterManagedLease => "adapter_managed_lease",
            Self::CallerFencedLease => "caller_fenced_lease",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=2_u8`) for this lease-authority kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AdapterManagedLease => 1_u8,
            Self::CallerFencedLease => 2_u8,
        }
    }
}

impl CredentialStoreLeaseAuthority {
    /// Projects the closed [`CredentialStoreLeaseAuthorityKind`] discriminant for this lease authority.
    #[must_use]
    pub const fn kind(self) -> CredentialStoreLeaseAuthorityKind {
        match self {
            Self::AdapterManagedLease => CredentialStoreLeaseAuthorityKind::AdapterManagedLease,
            Self::CallerFencedLease { .. } => CredentialStoreLeaseAuthorityKind::CallerFencedLease,
        }
    }

    /// Returns `Some(fencing_token)` on [`Self::CallerFencedLease`] or `None` on [`Self::AdapterManagedLease`].
    #[must_use]
    pub const fn fencing_token(self) -> Option<FencingToken> {
        match self {
            Self::AdapterManagedLease => None,
            Self::CallerFencedLease { fencing_token } => Some(fencing_token),
        }
    }
}

impl SingleSlotIrreversibleOperationKind {
    /// All closed [`SingleSlotIrreversibleOperationKind`] variants in strictly ascending `Ord` and `tag` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::StoreWrappingKey,
        Self::FinalizeWrappingKey,
        Self::CompensateWrappingKey,
    ];

    /// Returns the total canonical lowercase snake-case spelling matching [`CredentialStoreOperationKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StoreWrappingKey => "store_wrapping_key",
            Self::FinalizeWrappingKey => "finalize_wrapping_key",
            Self::CompensateWrappingKey => "compensate_wrapping_key",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=3_u8`) for this single-slot irreversible operation.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::StoreWrappingKey => 1_u8,
            Self::FinalizeWrappingKey => 2_u8,
            Self::CompensateWrappingKey => 3_u8,
        }
    }

    /// Widens this narrowed single-slot irreversible operation infallibly into [`CredentialStoreOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CredentialStoreOperationKind {
        match self {
            Self::StoreWrappingKey => CredentialStoreOperationKind::StoreWrappingKey,
            Self::FinalizeWrappingKey => CredentialStoreOperationKind::FinalizeWrappingKey,
            Self::CompensateWrappingKey => CredentialStoreOperationKind::CompensateWrappingKey,
        }
    }

    /// Projects the resulting [`WrappingKeySlotLifecycleState`] by delegating to [`CredentialStoreOperationKind::resulting_slot_state`].
    #[must_use]
    pub const fn resulting_slot_state(self) -> WrappingKeySlotLifecycleState {
        self.into_operation_kind().resulting_slot_state()
    }
}

impl SlotTransitionOperationKind {
    /// All closed [`SlotTransitionOperationKind`] variants in strictly ascending `Ord` and `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::RotateWrappingKey, Self::RetireWrappingKey];

    /// Returns the total canonical lowercase snake-case spelling matching [`CredentialStoreOperationKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RotateWrappingKey => "rotate_wrapping_key",
            Self::RetireWrappingKey => "retire_wrapping_key",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=2_u8`) for this slot-transition operation.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RotateWrappingKey => 1_u8,
            Self::RetireWrappingKey => 2_u8,
        }
    }

    /// Widens this narrowed slot-transition operation infallibly into [`CredentialStoreOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CredentialStoreOperationKind {
        match self {
            Self::RotateWrappingKey => CredentialStoreOperationKind::RotateWrappingKey,
            Self::RetireWrappingKey => CredentialStoreOperationKind::RetireWrappingKey,
        }
    }

    /// Projects the resulting [`WrappingKeySlotLifecycleState`] by delegating to [`CredentialStoreOperationKind::resulting_slot_state`].
    #[must_use]
    pub const fn resulting_slot_state(self) -> WrappingKeySlotLifecycleState {
        self.into_operation_kind().resulting_slot_state()
    }
}

impl CredentialStoreSlotSubjectKind {
    /// All closed [`CredentialStoreSlotSubjectKind`] variants in strictly ascending `Ord` and `tag` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::SingleSlot, Self::Rotation, Self::Retirement];

    /// Returns the total canonical lowercase snake-case spelling for this slot-subject kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SingleSlot => "single_slot",
            Self::Rotation => "rotation",
            Self::Retirement => "retirement",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=3_u8`) for this slot-subject kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SingleSlot => 1_u8,
            Self::Rotation => 2_u8,
            Self::Retirement => 3_u8,
        }
    }
}

impl CredentialStoreSlotSubject {
    /// Projects the closed [`CredentialStoreSlotSubjectKind`] discriminant for this slot subject.
    #[must_use]
    pub const fn kind(self) -> CredentialStoreSlotSubjectKind {
        match self {
            Self::SingleSlot { .. } => CredentialStoreSlotSubjectKind::SingleSlot,
            Self::Rotation { .. } => CredentialStoreSlotSubjectKind::Rotation,
            Self::Retirement { .. } => CredentialStoreSlotSubjectKind::Retirement,
        }
    }

    /// Projects the primary target [`WrappingKeySlotId`] (`target_slot_id` on `SingleSlot` and `Rotation`, `origin_slot_id` on `Retirement`).
    #[must_use]
    pub const fn primary_target_slot_id(self) -> WrappingKeySlotId {
        match self {
            Self::SingleSlot { target_slot_id } => target_slot_id,
            Self::Rotation { slot_pair } => slot_pair.target_slot_id(),
            Self::Retirement { slot_pair } => slot_pair.origin_slot_id(),
        }
    }

    /// Projects the optional related [`WrappingKeySlotId`] (`None` on `SingleSlot`, `origin_slot_id` on `Rotation`, `target_slot_id` on `Retirement`).
    #[must_use]
    pub const fn related_slot_id(self) -> Option<WrappingKeySlotId> {
        match self {
            Self::SingleSlot { .. } => None,
            Self::Rotation { slot_pair } => Some(slot_pair.origin_slot_id()),
            Self::Retirement { slot_pair } => Some(slot_pair.target_slot_id()),
        }
    }

    /// Reports whether this slot subject topology admits `operation_kind`.
    #[must_use]
    pub const fn admits_operation_kind(self, operation_kind: CredentialStoreOperationKind) -> bool {
        match self {
            Self::SingleSlot { .. } => match operation_kind {
                CredentialStoreOperationKind::StoreWrappingKey
                | CredentialStoreOperationKind::LoadWrappingKey
                | CredentialStoreOperationKind::FinalizeWrappingKey
                | CredentialStoreOperationKind::CompensateWrappingKey => true,
                CredentialStoreOperationKind::RotateWrappingKey
                | CredentialStoreOperationKind::RetireWrappingKey => false,
            },
            Self::Rotation { .. } => match operation_kind {
                CredentialStoreOperationKind::RotateWrappingKey => true,
                CredentialStoreOperationKind::StoreWrappingKey
                | CredentialStoreOperationKind::LoadWrappingKey
                | CredentialStoreOperationKind::FinalizeWrappingKey
                | CredentialStoreOperationKind::CompensateWrappingKey
                | CredentialStoreOperationKind::RetireWrappingKey => false,
            },
            Self::Retirement { .. } => match operation_kind {
                CredentialStoreOperationKind::RetireWrappingKey => true,
                CredentialStoreOperationKind::StoreWrappingKey
                | CredentialStoreOperationKind::LoadWrappingKey
                | CredentialStoreOperationKind::RotateWrappingKey
                | CredentialStoreOperationKind::FinalizeWrappingKey
                | CredentialStoreOperationKind::CompensateWrappingKey => false,
            },
        }
    }
}

impl CredentialStoreSlotPresence {
    /// All closed [`CredentialStoreSlotPresence`] variants in strictly ascending `Ord` and `tag` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Absent, Self::Occupied];

    /// Returns the total canonical lowercase snake-case spelling for this slot presence state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Occupied => "occupied",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=2_u8`) for this slot presence state.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Absent => 1_u8,
            Self::Occupied => 2_u8,
        }
    }
}

impl CredentialStorePortValidationError {
    /// Projects custody-mode and loaded-wrapping-key output mismatches into [`CredentialStoreReceiptFormMismatch`], returning `None` for non-receipt-slot mismatches.
    #[must_use]
    pub const fn into_receipt_form_mismatch(self) -> Option<CredentialStoreReceiptFormMismatch> {
        match self {
            Self::ReceiptCustodyModeMismatch {
                expected_custody_mode,
                actual_custody_mode,
                ..
            } => Some(CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
                expected_custody_mode,
                received_custody_mode: actual_custody_mode,
            }),
            Self::OutputSlotReceiptCustodyModeMismatch {
                expected_custody_mode,
                received_custody_mode,
            } => Some(CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
                expected_custody_mode,
                received_custody_mode,
            }),
            Self::LoadedWrappingKeyFormMismatch {
                expected_form,
                received_form,
            } => Some(
                CredentialStoreReceiptFormMismatch::LoadedWrappingKeyOutput {
                    expected_form,
                    received_form,
                },
            ),
            Self::SlotSubjectOperationMismatch { .. }
            | Self::ResultingSlotStateMismatch { .. }
            | Self::MissingFencingTokenForIrreversibleOperation { .. }
            | Self::UnexpectedFencingTokenOnReadOperation { .. }
            | Self::OutputHolderPrincipalFormMismatch { .. }
            | Self::OutputWrappingKeyWidthMismatch { .. }
            | Self::OutputResultingSlotStateMismatch { .. } => None,
        }
    }
}

impl Display for CredentialStorePortValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::SlotSubjectOperationMismatch {
                operation_kind,
                subject_kind,
            } => write!(
                f,
                "slot subject kind '{}' is incompatible with operation '{}'",
                subject_kind.name(),
                operation_kind.name()
            ),
            Self::ResultingSlotStateMismatch {
                operation_kind,
                expected_state,
                actual_state,
            } => write!(
                f,
                "operation '{}' expected resulting slot state '{}', received '{}'",
                operation_kind.name(),
                expected_state.name(),
                actual_state.name()
            ),
            Self::ReceiptCustodyModeMismatch {
                operation_kind,
                expected_custody_mode,
                actual_custody_mode,
            } => write!(
                f,
                "operation '{}' expected receipt custody mode '{}', received '{}'",
                operation_kind.name(),
                expected_custody_mode.name(),
                actual_custody_mode.name()
            ),
            Self::MissingFencingTokenForIrreversibleOperation { operation_kind } => write!(
                f,
                "irreversible operation '{}' requires a settled fencing token",
                operation_kind.name()
            ),
            Self::UnexpectedFencingTokenOnReadOperation { fencing_token } => write!(
                f,
                "read-only operation 'load_wrapping_key' forbids settled fencing token {fencing_token}"
            ),
            Self::LoadedWrappingKeyFormMismatch {
                expected_form,
                received_form,
            } => write!(
                f,
                "loaded wrapping-key secret form mismatch: expected {}, received {}",
                OptionalDisplay(expected_form),
                OptionalDisplay(received_form)
            ),
            Self::OutputHolderPrincipalFormMismatch {
                expected_form,
                received_form,
            } => write!(
                f,
                "output holder principal form mismatch: expected '{}', received '{}'",
                expected_form.name(),
                received_form.name()
            ),
            Self::OutputSlotReceiptCustodyModeMismatch {
                expected_custody_mode,
                received_custody_mode,
            } => write!(
                f,
                "output slot receipt custody mode mismatch: expected '{}', received '{}'",
                expected_custody_mode.name(),
                received_custody_mode.name()
            ),
            Self::OutputWrappingKeyWidthMismatch {
                expected_width,
                actual_width,
            } => write!(
                f,
                "output wrapping-key width mismatch: expected '{}', received '{}'",
                expected_width.name(),
                actual_width.name()
            ),
            Self::OutputResultingSlotStateMismatch {
                expected_state,
                actual_state,
            } => write!(
                f,
                "output resulting slot state mismatch: expected '{}', received '{}'",
                expected_state.name(),
                actual_state.name()
            ),
        }
    }
}

impl Error for CredentialStorePortValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

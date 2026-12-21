//! Constructors, projections, validation error traits, secret-safe formatting, and `test-support` constant-time equality for [`CredentialStoreReconcileOutcome`] in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::declaration::CredentialStoreOperationKind;
use crate::port::{CredentialStoreObservedSlot, CredentialStoreOutput, CredentialStoreSlotReceipt};

use super::interface::{
    CredentialStoreReconcileOutcome, CredentialStoreReconcileOutcomeValidationError,
    CredentialStoreReconcileOutcomeValidationReturn, CredentialStoreReconcileResolution,
    InternalOutcomeOperationCheckReturn, SingleSlotReconcileOutcomeParams,
    SlotTransitionReconcileOutcomeParams, VerifiedOutputReconcileOutcomeParams,
};

pub(super) const fn verify_irreversible_receipt_operation(
    operation_kind: CredentialStoreOperationKind,
) -> InternalOutcomeOperationCheckReturn {
    if operation_kind.performs_irreversible_effect() {
        Ok(())
    } else {
        Err(
            CredentialStoreReconcileOutcomeValidationError::NonIrreversibleReceiptOperation {
                operation_kind,
            },
        )
    }
}

struct OptionalDisplay<T>(Option<T>);

impl<T: Display> Display for OptionalDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => Display::fmt(value, f),
            None => f.write_str("none"),
        }
    }
}

impl Display for CredentialStoreReconcileOutcomeValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedLoadedWrappingKey { received_form } => write!(
                f,
                "reconciliation outcome refused unexpected loaded wrapping key ({received_form})"
            ),
            Self::NonIrreversibleReceiptOperation { operation_kind } => write!(
                f,
                "reconciliation outcome refused non-irreversible receipt operation {}",
                operation_kind.name()
            ),
            Self::SettledFencingTokenMismatch {
                expected_fencing_token,
                receipt_fencing_token,
            } => write!(
                f,
                "reconciliation outcome settled fencing token mismatch: expected={expected_fencing_token} receipt={}",
                OptionalDisplay(*receipt_fencing_token)
            ),
        }
    }
}

impl Error for CredentialStoreReconcileOutcomeValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for VerifiedOutputReconcileOutcomeParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedOutputReconcileOutcomeParams")
            .field("resolution", &self.resolution.name())
            .field("output", &self.output)
            .field("settled_fencing_token", &self.settled_fencing_token)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field("observed_slot", &self.observed_slot)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for VerifiedOutputReconcileOutcomeParams {
    fn eq(&self, other: &Self) -> bool {
        self.resolution == other.resolution
            && self.output == other.output
            && self.settled_fencing_token == other.settled_fencing_token
            && self.retention_expires_at_unix_millis == other.retention_expires_at_unix_millis
            && self.observed_slot == other.observed_slot
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for VerifiedOutputReconcileOutcomeParams {}

impl CredentialStoreReconcileOutcome {
    /// Infallibly constructs a non-secret single-slot irreversible reconciliation outcome.
    #[must_use]
    pub fn new_single_slot(params: SingleSlotReconcileOutcomeParams) -> Self {
        let settled_fencing_token = params.receipt_params.settled_fencing_token;
        let output = CredentialStoreOutput::new_single_slot_irreversible(params.receipt_params);
        Self {
            resolution: params.resolution,
            output,
            settled_fencing_token,
            retention_expires_at_unix_millis: params.retention_expires_at_unix_millis,
            observed_slot: params.observed_slot,
        }
    }

    /// Infallibly constructs a non-secret distinct-pair slot-transition reconciliation outcome.
    #[must_use]
    pub fn new_slot_transition(params: SlotTransitionReconcileOutcomeParams) -> Self {
        let settled_fencing_token = params.receipt_params.settled_fencing_token;
        let output = CredentialStoreOutput::new_slot_transition(params.receipt_params);
        Self {
            resolution: params.resolution,
            output,
            settled_fencing_token,
            retention_expires_at_unix_millis: params.retention_expires_at_unix_millis,
            observed_slot: params.observed_slot,
        }
    }

    /// Validates that `params.output` carries zero loaded wrapping key, an irreversible receipt operation, and matching `settled_fencing_token`, dropping and zeroizing any rejected secret in place prior to returning `Err`.
    pub fn try_from_verified_output(
        params: VerifiedOutputReconcileOutcomeParams,
    ) -> CredentialStoreReconcileOutcomeValidationReturn {
        let VerifiedOutputReconcileOutcomeParams {
            resolution,
            output,
            settled_fencing_token,
            retention_expires_at_unix_millis,
            observed_slot,
        } = params;

        if let Some(received_form) = output.loaded_wrapping_key_form() {
            drop(output);
            return Err(
                CredentialStoreReconcileOutcomeValidationError::UnexpectedLoadedWrappingKey {
                    received_form,
                },
            );
        }

        let operation_kind = output.slot_receipt().operation_kind();
        if let Err(err) = verify_irreversible_receipt_operation(operation_kind) {
            drop(output);
            return Err(err);
        }

        let receipt_fencing_token = output.slot_receipt().settled_fencing_token();
        if receipt_fencing_token != Some(settled_fencing_token) {
            drop(output);
            return Err(
                CredentialStoreReconcileOutcomeValidationError::SettledFencingTokenMismatch {
                    expected_fencing_token: settled_fencing_token,
                    receipt_fencing_token,
                },
            );
        }

        Ok(Self {
            resolution,
            output,
            settled_fencing_token,
            retention_expires_at_unix_millis,
            observed_slot,
        })
    }

    /// Returns how reconciliation established this durably settled outcome.
    #[must_use]
    pub const fn resolution(&self) -> CredentialStoreReconcileResolution {
        self.resolution
    }

    /// Borrows the validated non-secret [`CredentialStoreOutput`].
    #[must_use]
    pub const fn output(&self) -> &CredentialStoreOutput {
        &self.output
    }

    /// Borrows the validated [`CredentialStoreSlotReceipt`] inside [`Self::output`].
    #[must_use]
    pub const fn slot_receipt(&self) -> &CredentialStoreSlotReceipt {
        self.output.slot_receipt()
    }

    /// Returns the authoritative [`FencingToken`] under which this outcome settled.
    #[must_use]
    pub const fn settled_fencing_token(&self) -> FencingToken {
        self.settled_fencing_token
    }

    /// Returns the durable retention expiry deadline in Unix milliseconds.
    #[must_use]
    pub const fn retention_expires_at_unix_millis(&self) -> u64 {
        self.retention_expires_at_unix_millis
    }

    /// Borrows any non-secret [`CredentialStoreObservedSlot`] observed during reconciliation.
    #[must_use]
    pub const fn observed_slot(&self) -> Option<&CredentialStoreObservedSlot> {
        self.observed_slot.as_ref()
    }

    /// Consumes this outcome and moves out the settled [`CredentialStoreOutput`].
    #[must_use]
    pub fn into_output(self) -> CredentialStoreOutput {
        self.output
    }
}

impl Debug for CredentialStoreReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreReconcileOutcome")
            .field("resolution", &self.resolution.name())
            .field("output", &self.output)
            .field("settled_fencing_token", &self.settled_fencing_token)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field("observed_slot", &self.observed_slot)
            .finish()
    }
}

impl Display for CredentialStoreReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "resolution={}, output=({}), settled_fencing_token={}, retention_expires_at_unix_millis={}, observed_slot={}",
            self.resolution.name(),
            self.output,
            self.settled_fencing_token,
            self.retention_expires_at_unix_millis,
            OptionalDisplay(self.observed_slot)
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreReconcileOutcome {
    fn eq(&self, other: &Self) -> bool {
        self.resolution == other.resolution
            && self.output == other.output
            && self.settled_fencing_token == other.settled_fencing_token
            && self.retention_expires_at_unix_millis == other.retention_expires_at_unix_millis
            && self.observed_slot == other.observed_slot
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreReconcileOutcome {}

//! Closed-set [`PaymentReconcileEscalationReason`] helpers, secret-free `Debug` and `Display` formatting, constant-time/descriptor `PartialEq`/`Eq`, and `std::error::Error::source` delegation for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

#[cfg(not(any(test, feature = "test-support")))]
use idempotency_store_port::error::RecoveredSingleUseInputs;

use crate::declaration::UnconsumedPaymentInputs;

use super::interface::{
    PaymentReconcileError, PaymentReconcileEscalationReason,
    PaymentReconcileIdentifierAdmissionReturn, PaymentReconcileObservedFailure,
    PaymentReconcileOutcome, PaymentReconcileRegisteredMember,
};

impl PaymentReconcileEscalationReason {
    /// Complete ordered array of all four closed [`PaymentReconcileEscalationReason`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::LockAttributesContradictPlan,
        Self::SettlementTierBelowMinimum,
        Self::ExternalStateAdvancedPastLock,
        Self::PreconditionLockAbsent,
    ];

    /// Total canonical lowercase snake-case spelling for this escalation reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LockAttributesContradictPlan => "lock_attributes_contradict_plan",
            Self::SettlementTierBelowMinimum => "settlement_tier_below_minimum",
            Self::ExternalStateAdvancedPastLock => "external_state_advanced_past_lock",
            Self::PreconditionLockAbsent => "precondition_lock_absent",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LockAttributesContradictPlan => 1_u8,
            Self::SettlementTierBelowMinimum => 2_u8,
            Self::ExternalStateAdvancedPastLock => 3_u8,
            Self::PreconditionLockAbsent => 4_u8,
        }
    }

    /// Admits canonical boundary text into [`PaymentReconcileEscalationReason`], failing closed on unrecognized spellings.
    pub fn try_from_name(name: &str) -> PaymentReconcileIdentifierAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(PaymentReconcileError::UnknownEscalationReasonName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary `u8` wire code (`1_u8..=4_u8`) into [`PaymentReconcileEscalationReason`], failing closed on `0_u8` or out-of-range codes.
    pub const fn try_from_wire_code(wire_code: u8) -> PaymentReconcileIdentifierAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::LockAttributesContradictPlan),
            2_u8 => Ok(Self::SettlementTierBelowMinimum),
            3_u8 => Ok(Self::ExternalStateAdvancedPastLock),
            4_u8 => Ok(Self::PreconditionLockAbsent),
            0_u8 | 5_u8..=u8::MAX => {
                Err(PaymentReconcileError::UnknownEscalationReasonWireCode { wire_code })
            }
        }
    }
}

impl TryFrom<&str> for PaymentReconcileEscalationReason {
    type Error = PaymentReconcileError;

    fn try_from(value: &str) -> PaymentReconcileIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PaymentReconcileEscalationReason {
    type Error = PaymentReconcileError;

    fn try_from(value: u8) -> PaymentReconcileIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl Debug for PaymentReconcileRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentReconcileRegisteredMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for PaymentReconcileObservedFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentReconcileObservedFailure")
            .field("lock_id", &self.lock_id)
            .field("operation_kind", &self.operation_kind)
            .field("observed_snapshot", &self.observed_snapshot)
            .field("observed_settlement", &self.observed_settlement)
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field(
                "recovered_input_form",
                &self
                    .recovered_inputs
                    .as_ref()
                    .map(UnconsumedPaymentInputs::signed_intent_form),
            )
            .finish()
    }
}

impl PartialEq for PaymentReconcileObservedFailure {
    fn eq(&self, other: &Self) -> bool {
        let base_eq = self.lock_id == other.lock_id
            && self.operation_kind == other.operation_kind
            && self.observed_snapshot == other.observed_snapshot
            && self.observed_settlement == other.observed_settlement
            && self.previous_lapsed_token == other.previous_lapsed_token
            && self.retention_expires_at_unix_millis == other.retention_expires_at_unix_millis;
        if !base_eq {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.recovered_inputs == other.recovered_inputs
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.recovered_inputs
                .as_ref()
                .map(UnconsumedPaymentInputs::signed_intent_form)
                == other
                    .recovered_inputs
                    .as_ref()
                    .map(UnconsumedPaymentInputs::signed_intent_form)
        }
    }
}

impl Eq for PaymentReconcileObservedFailure {}

impl Debug for PaymentReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadySettledReplay(replay) => {
                f.debug_tuple("AlreadySettledReplay").field(replay).finish()
            }
            Self::ReconciledOutput(output) => {
                f.debug_tuple("ReconciledOutput").field(output).finish()
            }
            Self::SettledObservedFailure(failure) => f
                .debug_tuple("SettledObservedFailure")
                .field(failure)
                .finish(),
            Self::EscalationRequired(escalation) => f
                .debug_tuple("EscalationRequired")
                .field(escalation)
                .finish(),
        }
    }
}

impl PartialEq for PaymentReconcileOutcome {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::AlreadySettledReplay(lhs), Self::AlreadySettledReplay(rhs)) => lhs == rhs,
            (Self::ReconciledOutput(lhs), Self::ReconciledOutput(rhs)) => lhs == rhs,
            (Self::SettledObservedFailure(lhs), Self::SettledObservedFailure(rhs)) => lhs == rhs,
            (Self::EscalationRequired(lhs), Self::EscalationRequired(rhs)) => lhs == rhs,
            (
                Self::AlreadySettledReplay(_),
                Self::ReconciledOutput(_)
                | Self::SettledObservedFailure(_)
                | Self::EscalationRequired(_),
            )
            | (
                Self::ReconciledOutput(_),
                Self::AlreadySettledReplay(_)
                | Self::SettledObservedFailure(_)
                | Self::EscalationRequired(_),
            )
            | (
                Self::SettledObservedFailure(_),
                Self::AlreadySettledReplay(_)
                | Self::ReconciledOutput(_)
                | Self::EscalationRequired(_),
            )
            | (
                Self::EscalationRequired(_),
                Self::AlreadySettledReplay(_)
                | Self::ReconciledOutput(_)
                | Self::SettledObservedFailure(_),
            ) => false,
        }
    }
}

impl Eq for PaymentReconcileOutcome {}

#[cfg(not(any(test, feature = "test-support")))]
fn recovered_inputs_descriptors_equal(
    lhs: &RecoveredSingleUseInputs,
    rhs: &RecoveredSingleUseInputs,
) -> bool {
    lhs.raw_wrappers.len() == rhs.raw_wrappers.len()
        && lhs.deployment_allocations.len() == rhs.deployment_allocations.len()
        && lhs.issuance_secrets.len() == rhs.issuance_secrets.len()
        && lhs.signed_intents.len() == rhs.signed_intents.len()
        && lhs.claim_vouchers.len() == rhs.claim_vouchers.len()
        && lhs
            .raw_wrappers
            .iter()
            .zip(rhs.raw_wrappers.iter())
            .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
        && lhs
            .deployment_allocations
            .iter()
            .zip(rhs.deployment_allocations.iter())
            .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
        && lhs
            .issuance_secrets
            .iter()
            .zip(rhs.issuance_secrets.iter())
            .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
        && lhs
            .signed_intents
            .iter()
            .zip(rhs.signed_intents.iter())
            .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
        && lhs
            .claim_vouchers
            .iter()
            .zip(rhs.claim_vouchers.iter())
            .all(|(a, b)| a.slot_index == b.slot_index && a.slot_form == b.slot_form)
}

impl Debug for PaymentReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PaymentPort(err) => f.debug_tuple("PaymentPort").field(err).finish(),
            Self::IdempotencyStore(err) => f.debug_tuple("IdempotencyStore").field(err).finish(),
            Self::CompositionRefusal(err) => {
                f.debug_tuple("CompositionRefusal").field(err).finish()
            }
            Self::Declaration(err) => f.debug_tuple("Declaration").field(err).finish(),
            Self::IdempotencyPrimitive(err) => {
                f.debug_tuple("IdempotencyPrimitive").field(err).finish()
            }
            Self::IdempotencyDeclaration(err) => {
                f.debug_tuple("IdempotencyDeclaration").field(err).finish()
            }
            Self::UnknownEscalationReasonName { unrecognized_name } => f
                .debug_struct("UnknownEscalationReasonName")
                .field("unrecognized_name", unrecognized_name)
                .finish(),
            Self::UnknownEscalationReasonWireCode { wire_code } => f
                .debug_struct("UnknownEscalationReasonWireCode")
                .field("wire_code", wire_code)
                .finish(),
            Self::UnselectedMember { identifier } => f
                .debug_struct("UnselectedMember")
                .field("identifier", identifier)
                .finish(),
            Self::InvalidReconcileTimestamp {
                observed_at_unix_seconds,
                reconciled_at_unix_millis,
                key_issued_at_unix_millis,
            } => f
                .debug_struct("InvalidReconcileTimestamp")
                .field("observed_at_unix_seconds", observed_at_unix_seconds)
                .field("reconciled_at_unix_millis", reconciled_at_unix_millis)
                .field("key_issued_at_unix_millis", key_issued_at_unix_millis)
                .finish(),
            Self::InvalidExpectedOutcomeForm { expected_version } => f
                .debug_struct("InvalidExpectedOutcomeForm")
                .field("expected_version", expected_version)
                .finish(),
            Self::StoreOutputArmMismatch {
                expected_operation,
                actual_operation,
            } => f
                .debug_struct("StoreOutputArmMismatch")
                .field("expected_operation", expected_operation)
                .field("actual_operation", actual_operation)
                .finish(),
            Self::MalformedLockSnapshot {
                lock_id,
                lifecycle_state,
                rejected_slot,
            } => f
                .debug_struct("MalformedLockSnapshot")
                .field("lock_id", lock_id)
                .field("lifecycle_state", lifecycle_state)
                .field("rejected_slot", rejected_slot)
                .finish(),
            Self::NonConformantSettlementOutput {
                lock_id,
                rejected_slot,
            } => f
                .debug_struct("NonConformantSettlementOutput")
                .field("lock_id", lock_id)
                .field("rejected_slot", rejected_slot)
                .finish(),
            Self::NonConformantReleasedCustody {
                lock_id,
                released_inputs,
            } => f
                .debug_struct("NonConformantReleasedCustody")
                .field("lock_id", lock_id)
                .field("released_inputs", released_inputs)
                .finish(),
        }
    }
}

impl Display for PaymentReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PaymentPort(err) => write!(f, "payment port call failed: {err}"),
            Self::IdempotencyStore(err) => write!(f, "idempotency store call failed: {err}"),
            Self::CompositionRefusal(err) => {
                write!(f, "payment reconciliation composition refused: {err}")
            }
            Self::Declaration(err) => write!(f, "payment declaration error: {err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive error: {err}"),
            Self::IdempotencyDeclaration(err) => write!(f, "idempotency declaration error: {err}"),
            Self::UnknownEscalationReasonName { unrecognized_name } => write!(
                f,
                "unknown payment reconcile escalation reason spelling: {unrecognized_name:?}"
            ),
            Self::UnknownEscalationReasonWireCode { wire_code } => write!(
                f,
                "unknown payment reconcile escalation reason wire code: {wire_code}"
            ),
            Self::UnselectedMember { identifier } => write!(
                f,
                "payment reconcile member {} is not registered or miskeyed",
                identifier.name()
            ),
            Self::InvalidReconcileTimestamp {
                observed_at_unix_seconds,
                reconciled_at_unix_millis,
                key_issued_at_unix_millis,
            } => write!(
                f,
                "invalid payment reconcile timestamps \
                 (observed_s={observed_at_unix_seconds}, \
                 reconciled_ms={reconciled_at_unix_millis}, \
                 key_issued_ms={key_issued_at_unix_millis})"
            ),
            Self::InvalidExpectedOutcomeForm { expected_version } => write!(
                f,
                "expected outcome form must be multi-use OutputProducts compatible with version {}",
                expected_version.name()
            ),
            Self::StoreOutputArmMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "idempotency store output arm mismatch: expected {}, actual {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::MalformedLockSnapshot {
                lifecycle_state,
                rejected_slot,
                ..
            } => write!(
                f,
                "malformed payment lock snapshot (lifecycle_state={}, rejected_slot={})",
                lifecycle_state.name(),
                rejected_slot.name()
            ),
            Self::NonConformantSettlementOutput { rejected_slot, .. } => write!(
                f,
                "non-conformant payment settlement output (rejected_slot={})",
                rejected_slot.name()
            ),
            Self::NonConformantReleasedCustody {
                released_inputs, ..
            } => write!(
                f,
                "non-conformant released single-use custody from store \
                 settlement ({released_inputs})"
            ),
        }
    }
}

impl PartialEq for PaymentReconcileError {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Self::PaymentPort(lhs) => matches!(other, Self::PaymentPort(rhs) if lhs == rhs),
            Self::IdempotencyStore(lhs) => {
                matches!(other, Self::IdempotencyStore(rhs) if lhs == rhs)
            }
            Self::CompositionRefusal(lhs) => {
                matches!(other, Self::CompositionRefusal(rhs) if lhs == rhs)
            }
            Self::Declaration(lhs) => matches!(other, Self::Declaration(rhs) if lhs == rhs),
            Self::IdempotencyPrimitive(lhs) => {
                matches!(other, Self::IdempotencyPrimitive(rhs) if lhs == rhs)
            }
            Self::IdempotencyDeclaration(lhs) => {
                matches!(other, Self::IdempotencyDeclaration(rhs) if lhs == rhs)
            }
            Self::UnknownEscalationReasonName {
                unrecognized_name: lhs,
            } => matches!(
                other,
                Self::UnknownEscalationReasonName {
                    unrecognized_name: rhs
                } if lhs == rhs
            ),
            Self::UnknownEscalationReasonWireCode { wire_code: lhs } => matches!(
                other,
                Self::UnknownEscalationReasonWireCode { wire_code: rhs } if lhs == rhs
            ),
            Self::UnselectedMember { identifier: lhs } => matches!(
                other,
                Self::UnselectedMember { identifier: rhs } if lhs == rhs
            ),
            Self::InvalidReconcileTimestamp {
                observed_at_unix_seconds: lhs_obs,
                reconciled_at_unix_millis: lhs_rec,
                key_issued_at_unix_millis: lhs_iss,
            } => matches!(
                other,
                Self::InvalidReconcileTimestamp {
                    observed_at_unix_seconds: rhs_obs,
                    reconciled_at_unix_millis: rhs_rec,
                    key_issued_at_unix_millis: rhs_iss,
                } if lhs_obs == rhs_obs && lhs_rec == rhs_rec && lhs_iss == rhs_iss
            ),
            Self::InvalidExpectedOutcomeForm {
                expected_version: lhs,
            } => matches!(
                other,
                Self::InvalidExpectedOutcomeForm {
                    expected_version: rhs
                } if lhs == rhs
            ),
            Self::StoreOutputArmMismatch {
                expected_operation: lhs_exp,
                actual_operation: lhs_act,
            } => matches!(
                other,
                Self::StoreOutputArmMismatch {
                    expected_operation: rhs_exp,
                    actual_operation: rhs_act,
                } if lhs_exp == rhs_exp && lhs_act == rhs_act
            ),
            Self::MalformedLockSnapshot {
                lock_id: lhs_id,
                lifecycle_state: lhs_state,
                rejected_slot: lhs_slot,
            } => matches!(
                other,
                Self::MalformedLockSnapshot {
                    lock_id: rhs_id,
                    lifecycle_state: rhs_state,
                    rejected_slot: rhs_slot,
                } if lhs_id == rhs_id && lhs_state == rhs_state && lhs_slot == rhs_slot
            ),
            Self::NonConformantSettlementOutput {
                lock_id: lhs_id,
                rejected_slot: lhs_slot,
            } => matches!(
                other,
                Self::NonConformantSettlementOutput {
                    lock_id: rhs_id,
                    rejected_slot: rhs_slot,
                } if lhs_id == rhs_id && lhs_slot == rhs_slot
            ),
            Self::NonConformantReleasedCustody {
                lock_id: lhs_id,
                released_inputs: lhs_inputs,
            } => {
                if let Self::NonConformantReleasedCustody {
                    lock_id: rhs_id,
                    released_inputs: rhs_inputs,
                } = other
                {
                    if lhs_id != rhs_id {
                        return false;
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        lhs_inputs == rhs_inputs
                    }
                    #[cfg(not(any(test, feature = "test-support")))]
                    {
                        recovered_inputs_descriptors_equal(lhs_inputs, rhs_inputs)
                    }
                } else {
                    false
                }
            }
        }
    }
}

impl Eq for PaymentReconcileError {}

impl Error for PaymentReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PaymentPort(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::CompositionRefusal(err) => Some(err.as_ref()),
            Self::Declaration(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IdempotencyDeclaration(err) => Some(err),
            Self::UnknownEscalationReasonName { .. }
            | Self::UnknownEscalationReasonWireCode { .. }
            | Self::UnselectedMember { .. }
            | Self::InvalidReconcileTimestamp { .. }
            | Self::InvalidExpectedOutcomeForm { .. }
            | Self::StoreOutputArmMismatch { .. }
            | Self::MalformedLockSnapshot { .. }
            | Self::NonConformantSettlementOutput { .. }
            | Self::NonConformantReleasedCustody { .. } => None,
        }
    }
}

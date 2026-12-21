//! Move-only single-use recovery, call-envelope/output projections, secret-free `Debug`/`Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use protocol_products::deployment_identity::PaymentAssetId;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};
#[cfg(any(test, feature = "test-support"))]
use subtle::ConstantTimeEq;

use super::interface::{
    CheckedPaymentAmount, PaymentCallEnvelope, PaymentDeclarationError, PaymentFreshInput,
    PaymentInputFormDescriptor, PaymentLockId, PaymentLockLifecycleState, PaymentOperationKind,
    PaymentOutputFormDescriptor, PaymentSettlementOutput, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams,
};

impl UnconsumedPaymentInputs {
    /// Moves `params.signed_intent` into private single-use recovery custody with zero cloning or byte inspection.
    #[must_use]
    pub fn from_signed_intent(params: UnconsumedPaymentInputsConstructorParams) -> Self {
        Self {
            signed_intent: params.signed_intent,
        }
    }

    /// Returns the closed [`SignedIntentFormDescriptor`] of the held single-use intent.
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.signed_intent.form_descriptor()
    }

    /// Borrows the held move-only [`SignedIntentProduct`] without consuming `self`.
    #[must_use]
    pub const fn signed_intent(&self) -> &SignedIntentProduct {
        &self.signed_intent
    }

    /// Consumes `self` and returns the intact move-only [`SignedIntentProduct`].
    #[must_use]
    pub fn into_signed_intent(self) -> SignedIntentProduct {
        self.signed_intent
    }
}

impl Debug for UnconsumedPaymentInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnconsumedPaymentInputs")
            .field("signed_intent_form", &self.signed_intent.form_descriptor())
            .finish()
    }
}

impl Display for UnconsumedPaymentInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "UnconsumedPaymentInputs(signed_intent_form={})",
            self.signed_intent.form_descriptor().name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnconsumedPaymentInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.signed_intent.ct_eq(&other.signed_intent))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnconsumedPaymentInputs {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnconsumedPaymentInputsConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.signed_intent.ct_eq(&other.signed_intent))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnconsumedPaymentInputsConstructorParams {}

impl PaymentFreshInput {
    /// Projects the closed [`PaymentInputFormDescriptor`] of this fresh settlement input.
    #[must_use]
    pub const fn input_form(&self) -> PaymentInputFormDescriptor {
        match self {
            Self::Lock(req) => req.input_form,
            Self::Release(req) => req.input_form,
            Self::Refund(req) => req.input_form,
        }
    }

    /// Projects the validated [`PaymentLockId`] targeted by this fresh settlement input.
    #[must_use]
    pub const fn lock_id(&self) -> PaymentLockId {
        match self {
            Self::Lock(req) => req.lock_id,
            Self::Release(req) => req.lock_id,
            Self::Refund(req) => req.lock_id,
        }
    }

    /// Borrows the [`PaymentAssetId`] carried by this fresh settlement input.
    #[must_use]
    pub const fn payment_asset_id(&self) -> &PaymentAssetId {
        match self {
            Self::Lock(req) => &req.payment_asset_id,
            Self::Release(req) => &req.payment_asset_id,
            Self::Refund(req) => &req.payment_asset_id,
        }
    }

    /// Projects the validated [`CheckedPaymentAmount`] carried by this fresh settlement input.
    #[must_use]
    pub const fn amount(&self) -> CheckedPaymentAmount {
        match self {
            Self::Lock(req) => req.amount,
            Self::Release(req) => req.amount,
            Self::Refund(req) => req.amount,
        }
    }

    /// Borrows the move-only [`SignedIntentProduct`] carried by this fresh settlement input.
    #[must_use]
    pub const fn signed_intent(&self) -> &SignedIntentProduct {
        match self {
            Self::Lock(req) => &req.buyer_signed_intent,
            Self::Release(req) => &req.release_signed_intent,
            Self::Refund(req) => &req.refund_signed_intent,
        }
    }

    /// Consumes `self` and moves its [`SignedIntentProduct`] unchanged into [`UnconsumedPaymentInputs`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> UnconsumedPaymentInputs {
        let signed_intent = match self {
            Self::Lock(req) => req.buyer_signed_intent,
            Self::Release(req) => req.release_signed_intent,
            Self::Refund(req) => req.refund_signed_intent,
        };
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent,
        })
    }
}

impl PaymentCallEnvelope {
    /// Projects the closed [`PaymentOperationKind`] of this call envelope.
    #[must_use]
    pub fn operation_kind(&self) -> PaymentOperationKind {
        match self {
            Self::Fresh(fresh) => fresh.input_form().operation_kind(),
            Self::ResumeByKey(resume) => resume.operation_kind,
        }
    }

    /// Projects the validated [`PaymentLockId`] of this call envelope.
    #[must_use]
    pub fn lock_id(&self) -> PaymentLockId {
        match self {
            Self::Fresh(fresh) => fresh.lock_id(),
            Self::ResumeByKey(resume) => resume.lock_id,
        }
    }

    /// Consumes `self`, returning `Some(UnconsumedPaymentInputs)` on `Fresh` and `None` on `ResumeByKey`.
    #[must_use]
    pub fn try_into_unconsumed_inputs(self) -> Option<UnconsumedPaymentInputs> {
        match self {
            Self::Fresh(fresh) => Some(fresh.into_unconsumed_inputs()),
            Self::ResumeByKey(_) => None,
        }
    }
}

impl PaymentSettlementOutput {
    /// Projects the closed [`PaymentOutputFormDescriptor`] of this settlement output receipt.
    #[must_use]
    pub fn output_form(&self) -> PaymentOutputFormDescriptor {
        match self {
            Self::Locked(receipt) => receipt.output_form,
            Self::Released(receipt) => receipt.output_form,
            Self::Refunded(receipt) => receipt.output_form,
        }
    }

    /// Projects the validated [`PaymentLockId`] of this settlement output receipt.
    #[must_use]
    pub fn lock_id(&self) -> PaymentLockId {
        match self {
            Self::Locked(receipt) => receipt.lock_id,
            Self::Released(receipt) => receipt.lock_id,
            Self::Refunded(receipt) => receipt.lock_id,
        }
    }

    /// Projects the closed [`PaymentLockLifecycleState`] via [`PaymentOutputFormDescriptor::resulting_state`].
    #[must_use]
    pub fn lifecycle_state(&self) -> PaymentLockLifecycleState {
        self.output_form().resulting_state()
    }

    /// Borrows the data-only [`SettlementOutcomeEnvelope`] of this settlement output receipt.
    #[must_use]
    pub fn outcome_envelope(&self) -> &SettlementOutcomeEnvelope {
        match self {
            Self::Locked(receipt) => &receipt.outcome_envelope,
            Self::Released(receipt) => &receipt.outcome_envelope,
            Self::Refunded(receipt) => &receipt.outcome_envelope,
        }
    }
}

impl Display for PaymentDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling: {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code: {wire_code}", domain.name())
            }
            Self::ZeroPaymentAmount => {
                write!(f, "payment amount must be strictly positive (>= 1)")
            }
            Self::AmountArithmeticOverflow => write!(f, "payment amount arithmetic overflowed"),
            Self::AmountArithmeticUnderflow => write!(f, "payment amount arithmetic underflowed"),
            Self::ZeroPaymentLockId => write!(f, "payment lock identifier must be non-zero"),
            Self::ZeroExpiryTimestamp => {
                write!(
                    f,
                    "published lock creation and expiry timestamps must be non-zero"
                )
            }
            Self::ExpiryNotAfterCreation {
                created_at_unix_seconds,
                expires_at_unix_seconds,
            } => write!(
                f,
                "lock expiry {expires_at_unix_seconds} must exceed creation {created_at_unix_seconds}"
            ),
            Self::ExpiryWindowBelowMinimum {
                duration_seconds,
                min_seconds,
            } => write!(
                f,
                "lock expiry duration {duration_seconds}s is below minimum {min_seconds}s"
            ),
            Self::ExpiryWindowExceedsMaximum {
                duration_seconds,
                max_seconds,
            } => write!(
                f,
                "lock expiry duration {duration_seconds}s exceeds maximum {max_seconds}s"
            ),
            Self::SponsoredPaidAcquisitionRefused { funding_mode } => write!(
                f,
                "paid settlement refuses funding mode {}",
                funding_mode.name()
            ),
            Self::PaymentAssetFormMismatch {
                payment_identifier,
                expected_form,
                actual_form,
            } => write!(
                f,
                "payment member {} requires asset form {}, got {}",
                payment_identifier.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::ChainGeometryMismatch {
                chain_namespace,
                principal_form,
                entitlement_form,
                signed_intent_form,
            } => write!(
                f,
                "chain geometry mismatch for {}: principal={}, entitlement={}, signed_intent={}",
                chain_namespace.name(),
                principal_form.name(),
                entitlement_form.name(),
                signed_intent_form.name()
            ),
            Self::DeliveryProofFormMismatch {
                statement_form,
                expected_proof_form,
                actual_proof_form,
            } => write!(
                f,
                "delivery statement {} requires proof {}, got {}",
                statement_form.name(),
                expected_proof_form.name(),
                actual_proof_form.name()
            ),
            Self::FreezeCutoverUnsupportedOnNamespace { chain_namespace } => write!(
                f,
                "freeze_cutover expiry trigger is unsupported on namespace {}",
                chain_namespace.name()
            ),
            Self::OutputLifecycleStateMismatch {
                operation_kind,
                expected_state,
                actual_state,
            } => write!(
                f,
                "operation {} output requires lifecycle state {}, got {}",
                operation_kind.name(),
                expected_state.name(),
                actual_state.name()
            ),
            Self::CallDeadlineOutOfBounds {
                deadline_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call deadline {deadline_millis}ms outside [{min_millis}ms, {max_millis}ms]"
            ),
            Self::EmptyDeclarationSet { domain } => {
                write!(
                    f,
                    "member declaration set {} must not be empty",
                    domain.name()
                )
            }
            Self::AdmittedPaymentAssetCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "admitted payment asset count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ZeroAdmittedPaymentAssetKey => {
                write!(f, "admitted payment asset map key must be non-zero")
            }
            Self::AdmittedPaymentAssetKeyMismatch => {
                write!(
                    f,
                    "admitted payment asset map key disagrees with decoded CAIP-19 asset_id"
                )
            }
            Self::UnsupportedChainNamespace { chain_namespace } => write!(
                f,
                "chain namespace {} is not supported by member declaration",
                chain_namespace.name()
            ),
            Self::MemberIdentifierMismatch {
                expected_member,
                actual_member,
            } => write!(
                f,
                "expected payment member {}, got {}",
                expected_member.name(),
                actual_member.name()
            ),
            Self::MissingExpectedOutputForm {
                expected_output_form,
            } => write!(
                f,
                "member declaration omits expected output form for {} on {}",
                expected_output_form.operation_kind().name(),
                expected_output_form.chain_namespace().name()
            ),
            Self::UnsupportedOutcomeRecordVersion { version } => write!(
                f,
                "outcome record version {} is not supported by member declaration",
                version.name()
            ),
            Self::IncompleteFinalityDeclaration { operation_kind } => write!(
                f,
                "member declaration omits finality mode for {}",
                operation_kind.name()
            ),
            Self::FinalityModeMismatch {
                operation_kind,
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "operation {} requires finality {}, got {}",
                operation_kind.name(),
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::MissingCompensableLifecyclePairing => write!(
                f,
                "compensable create_lock declaration requires both release_on_delivery and refund_on_expiry"
            ),
            Self::IncompleteCrashRepetitionDeclaration { operation_kind } => write!(
                f,
                "member declaration omits crash-repetition policy for {}",
                operation_kind.name()
            ),
            Self::NonIrreversiblePaymentMemberRefused => {
                write!(
                    f,
                    "payment-port member must declare performs_irreversible_effect = true"
                )
            }
            Self::MissingPostAdmissionRefusalDeclaration => write!(
                f,
                "payment-port member must declare can_raise_post_admission_refusal = true"
            ),
            Self::PostEffectRefusalDisallowed => {
                write!(
                    f,
                    "payment-port member must declare refusal_can_follow_own_effect = false"
                )
            }
        }
    }
}

impl Error for PaymentDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeploymentIdentity(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::ZeroPaymentAmount
            | Self::AmountArithmeticOverflow
            | Self::AmountArithmeticUnderflow
            | Self::ZeroPaymentLockId
            | Self::ZeroExpiryTimestamp
            | Self::ExpiryNotAfterCreation { .. }
            | Self::ExpiryWindowBelowMinimum { .. }
            | Self::ExpiryWindowExceedsMaximum { .. }
            | Self::SponsoredPaidAcquisitionRefused { .. }
            | Self::PaymentAssetFormMismatch { .. }
            | Self::ChainGeometryMismatch { .. }
            | Self::DeliveryProofFormMismatch { .. }
            | Self::FreezeCutoverUnsupportedOnNamespace { .. }
            | Self::OutputLifecycleStateMismatch { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::EmptyDeclarationSet { .. }
            | Self::AdmittedPaymentAssetCountExceedsMaximum { .. }
            | Self::ZeroAdmittedPaymentAssetKey
            | Self::AdmittedPaymentAssetKeyMismatch
            | Self::UnsupportedChainNamespace { .. }
            | Self::MemberIdentifierMismatch { .. }
            | Self::MissingExpectedOutputForm { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::IncompleteFinalityDeclaration { .. }
            | Self::FinalityModeMismatch { .. }
            | Self::MissingCompensableLifecyclePairing
            | Self::IncompleteCrashRepetitionDeclaration { .. }
            | Self::NonIrreversiblePaymentMemberRefused
            | Self::MissingPostAdmissionRefusalDeclaration
            | Self::PostEffectRefusalDisallowed => None,
        }
    }
}

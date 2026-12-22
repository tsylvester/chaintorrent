//! Secret-free [`Display`] and [`Error`] implementations for [`SubmissionCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor};

use super::interface::SubmissionCompositionRefusal;

impl Display for SubmissionCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidReplayKeyingMode { actual_mode } => write!(
                f,
                "invalid replay keying mode {} (expected intent_counter)",
                actual_mode.name()
            ),
            Self::TlsZeroRttMustBeDisabled => {
                f.write_str("TLS 1.3 0-RTT early data must be disabled")
            }
            Self::TlsProfileFormPlanMismatch {
                plan_form,
                input_form,
            } => write!(
                f,
                "TLS profile form mismatch: plan expects {}, input provided {}",
                plan_form.name(),
                input_form.name()
            ),
            Self::TlsProfileFormNotAccepted { form_descriptor } => write!(
                f,
                "TLS profile form {} is not accepted by member declaration",
                form_descriptor.name()
            ),
            Self::NonzeroPaidRequiresSelfFunded {
                funding_mode,
                payment_class,
            } => write!(
                f,
                "nonzero paid payment class {} requires self_funded routing (member funding mode is {})",
                payment_class.name(),
                funding_mode.name()
            ),
            Self::FundingModeMismatch {
                declaration_mode,
                plan_mode,
            } => write!(
                f,
                "funding mode mismatch: member declares {}, plan requests {}",
                declaration_mode.name(),
                plan_mode.name()
            ),
            Self::PaymentClassNotAccepted { payment_class } => write!(
                f,
                "payment class {} is not accepted by member declaration",
                payment_class.name()
            ),
            Self::UnsponsorableActionRefused { action_kind } => write!(
                f,
                "intent action {} is not sponsorable on the free path",
                action_kind.name()
            ),
            Self::IntentActionNotAccepted { action_kind } => write!(
                f,
                "intent action {} is not accepted by member declaration",
                action_kind.name()
            ),
            Self::ChainNamespaceNotAccepted { namespace } => write!(
                f,
                "CAIP-2 chain namespace {} is not accepted by member declaration",
                namespace.name()
            ),
            Self::SignedIntentFormPlanMismatch {
                plan_form,
                input_form,
            } => write!(
                f,
                "signed intent form mismatch: plan expects {}, input provided {}",
                plan_form.name(),
                input_form.name()
            ),
            Self::SignedIntentFormNotAccepted { form_descriptor } => write!(
                f,
                "signed intent form {} is not accepted by member declaration",
                form_descriptor.name()
            ),
            Self::MissingSingleUseSignedIntentSlot => f.write_str(
                "submit_intent requires a move-only single-use signed_intent slot descriptor",
            ),
            Self::SignedIntentSingleUseFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "signed intent single-use form mismatch: expected {expected_form}, got {actual_form}"
            ),
            Self::UnexpectedSingleUseSignedIntentSlot {
                operation_kind,
                actual_form,
            } => write!(
                f,
                "operation {} forbids single-use signed_intent slot descriptor {actual_form}",
                operation_kind.name()
            ),
            Self::SelfFundedForbidsSponsorship => f.write_str(
                "self_funded route forbids sponsorship_envelope and quota_allowance input slots",
            ),
            Self::SponsorUnitsExceedDeclaration {
                plan_units,
                declaration_max_units,
            } => write!(
                f,
                "planned sponsor units {plan_units} exceed member declaration ceiling {declaration_max_units}"
            ),
            Self::SponsorshipEnvelopeFormNotAccepted { form_descriptor } => write!(
                f,
                "sponsorship envelope form {} is not accepted by member declaration",
                form_descriptor.name()
            ),
            Self::QuotaAllowanceFormNotAccepted { form_descriptor } => write!(
                f,
                "quota allowance form {} is not accepted by member declaration",
                form_descriptor.name()
            ),
            Self::SponsorshipEnvelopeSlotPlanMismatch {
                plan_form,
                input_form,
            } => write!(
                f,
                "sponsorship envelope slot mismatch: plan expects {}, input provided {}",
                plan_form.map_or("none", SponsorshipEnvelopeFormDescriptor::name),
                input_form.map_or("none", SponsorshipEnvelopeFormDescriptor::name)
            ),
            Self::QuotaAllowanceSlotPlanMismatch {
                plan_form,
                input_form,
            } => write!(
                f,
                "quota allowance slot mismatch: plan expects {}, input provided {}",
                plan_form.map_or("none", QuotaAllowanceFormDescriptor::name),
                input_form.map_or("none", QuotaAllowanceFormDescriptor::name)
            ),
            Self::UnexpectedSponsorshipSlotForOperation {
                operation_kind,
                slot,
            } => write!(
                f,
                "operation {} forbids populated {} input slot",
                operation_kind.name(),
                slot.name()
            ),
            Self::CallPayloadBoundExceedsDeclaration {
                plan_max_bytes,
                declaration_max_bytes,
            } => write!(
                f,
                "planned call payload bound {plan_max_bytes}B exceeds member declaration ceiling {declaration_max_bytes}B"
            ),
            Self::ConfirmationTierNotSupported { tier } => write!(
                f,
                "settlement confirmation tier {} is not supported by member declaration",
                tier.name()
            ),
            Self::OperationNotSupported { operation_kind } => write!(
                f,
                "submission operation {} is not supported by member declaration",
                operation_kind.name()
            ),
            Self::MemberFinalityMismatch {
                declaration_mode,
                plan_mode,
            } => write!(
                f,
                "member finality mismatch: member declares {}, plan requests {}",
                declaration_mode.name(),
                plan_mode.name()
            ),
        }
    }
}

impl Error for SubmissionCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

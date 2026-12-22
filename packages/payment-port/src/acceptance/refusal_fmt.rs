//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`PaymentCompositionRefusal`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::PaymentOperationKind;

use super::interface::PaymentCompositionRefusal;

const fn format_optional_operation(operation: Option<PaymentOperationKind>) -> &'static str {
    match operation {
        Some(op) => op.name(),
        None => "none",
    }
}

impl Display for PaymentCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => write!(f, "payment declaration refusal: {inner}"),
            Self::UnknownPostureName { unrecognized_name } => {
                write!(
                    f,
                    "unknown downstream refusal posture name: {unrecognized_name:?}"
                )
            }
            Self::UnknownPostureWireCode { wire_code } => {
                write!(
                    f,
                    "unknown downstream refusal posture wire code: {wire_code}"
                )
            }
            Self::PlanMemberMismatch {
                declaration_member,
                plan_member,
            } => write!(
                f,
                "stage plan member `{}` disagrees with declaration member `{}`",
                plan_member.name(),
                declaration_member.name()
            ),
            Self::UnsupportedChainNamespace {
                member_id,
                chain_namespace,
            } => write!(
                f,
                "chain namespace `{}` is not supported by payment member `{}`",
                chain_namespace.name(),
                member_id.name()
            ),
            Self::UnadmittedPaymentAsset {
                member_id,
                payment_asset_id,
            } => write!(
                f,
                "payment asset form `{:?}` is not admitted by payment member `{}`",
                payment_asset_id.form_descriptor(),
                member_id.name()
            ),
            Self::ExpiryWindowExceedsDeclarationCap {
                plan_max_seconds,
                declaration_max_seconds,
            } => write!(
                f,
                "stage plan max lock expiry window {plan_max_seconds}s exceeds declaration cap {declaration_max_seconds}s"
            ),
            Self::CallDeadlineExceedsDeclarationCap {
                plan_deadline_millis,
                declaration_max_millis,
            } => write!(
                f,
                "stage plan call deadline {plan_deadline_millis}ms exceeds declaration cap {declaration_max_millis}ms"
            ),
            Self::InvertedAmountBounds {
                min_payment_amount,
                max_payment_amount,
            } => write!(
                f,
                "inverted payment amount bounds: min {} exceeds max {}",
                min_payment_amount.minor_units(),
                max_payment_amount.minor_units()
            ),
            Self::DeclaredAmountBelowMinimum {
                declared_amount,
                min_payment_amount,
            } => write!(
                f,
                "declared payment amount {} is below stage minimum {}",
                declared_amount.minor_units(),
                min_payment_amount.minor_units()
            ),
            Self::DeclaredAmountExceedsMaximum {
                declared_amount,
                max_payment_amount,
            } => write!(
                f,
                "declared payment amount {} exceeds stage maximum {}",
                declared_amount.minor_units(),
                max_payment_amount.minor_units()
            ),
            Self::InputFormMemberMismatch {
                declaration_member,
                input_member,
            } => write!(
                f,
                "input form member `{}` disagrees with declaration member `{}`",
                input_member.name(),
                declaration_member.name()
            ),
            Self::InputFormOperationMismatch {
                plan_operation,
                input_operation,
            } => write!(
                f,
                "input form operation `{}` disagrees with plan operation `{}`",
                input_operation.name(),
                plan_operation.name()
            ),
            Self::InputFormChainNamespaceMismatch {
                plan_namespace,
                input_namespace,
            } => write!(
                f,
                "input form chain namespace `{}` disagrees with plan namespace `{}`",
                input_namespace.name(),
                plan_namespace.name()
            ),
            Self::InputFormTierBelowPlanMinimum {
                plan_minimum_tier,
                input_tier,
            } => write!(
                f,
                "input form settlement tier `{}` is below plan minimum `{}`",
                input_tier.name(),
                plan_minimum_tier.name()
            ),
            Self::UnacceptedInputForm {
                member_id,
                input_form,
            } => write!(
                f,
                "input form for operation `{}` on namespace `{}` is not accepted by payment member `{}`",
                input_form.operation_kind().name(),
                input_form.chain_namespace().name(),
                member_id.name()
            ),
            Self::InvalidCompensableFinalizer {
                operation_kind,
                wired_finalizer,
            } => write!(
                f,
                "compensable payment operation `{}` requires `release_on_delivery` finalizer, got `{}`",
                operation_kind.name(),
                format_optional_operation(*wired_finalizer)
            ),
            Self::InvalidCompensableCompensation {
                operation_kind,
                wired_compensation,
            } => write!(
                f,
                "compensable payment operation `{}` requires `refund_on_expiry` compensation, got `{}`",
                operation_kind.name(),
                format_optional_operation(*wired_compensation)
            ),
            Self::TerminalWiringDisallowed {
                operation_kind,
                wired_finalizer,
                wired_compensation,
            } => write!(
                f,
                "terminal payment operation `{}` disallows finalizer (`{}`) and compensation (`{}`) wiring",
                operation_kind.name(),
                format_optional_operation(*wired_finalizer),
                format_optional_operation(*wired_compensation)
            ),
            Self::TerminalPrecedesRefusalCapableStage { operation_kind } => write!(
                f,
                "terminal payment operation `{}` cannot precede a refusal-capable stage",
                operation_kind.name()
            ),
        }
    }
}

impl Error for PaymentCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::UnknownPostureName { .. }
            | Self::UnknownPostureWireCode { .. }
            | Self::PlanMemberMismatch { .. }
            | Self::UnsupportedChainNamespace { .. }
            | Self::UnadmittedPaymentAsset { .. }
            | Self::ExpiryWindowExceedsDeclarationCap { .. }
            | Self::CallDeadlineExceedsDeclarationCap { .. }
            | Self::InvertedAmountBounds { .. }
            | Self::DeclaredAmountBelowMinimum { .. }
            | Self::DeclaredAmountExceedsMaximum { .. }
            | Self::InputFormMemberMismatch { .. }
            | Self::InputFormOperationMismatch { .. }
            | Self::InputFormChainNamespaceMismatch { .. }
            | Self::InputFormTierBelowPlanMinimum { .. }
            | Self::UnacceptedInputForm { .. }
            | Self::InvalidCompensableFinalizer { .. }
            | Self::InvalidCompensableCompensation { .. }
            | Self::TerminalWiringDisallowed { .. }
            | Self::TerminalPrecedesRefusalCapableStage { .. } => None,
        }
    }
}

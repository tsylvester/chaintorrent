//! `#[cfg(any(test, feature = "test-support"))]` closed contract identifier methods and secret-free `Debug`/`Display`/`Error` formatting for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface_contract::{
    DeliveryStageContractDeps, DeliveryStageContractError, DeliveryStageContractSection,
    DeliveryStageOutputDefect,
};

impl DeliveryStageContractSection {
    /// Complete ordered array of all `4` closed [`DeliveryStageContractSection`] variants in derived `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Accepted,
        Self::BoundAdmitted,
        Self::RefusedForm,
        Self::ValueRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this contract section.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::BoundAdmitted => "bound_admitted",
            Self::RefusedForm => "refused_form",
            Self::ValueRefusal => "value_refusal",
        }
    }
}

impl DeliveryStageOutputDefect {
    /// Complete ordered array of all `16` closed [`DeliveryStageOutputDefect`] variants in derived `Ord` order.
    pub const ALL: [Self; 16] = [
        Self::OutputArmMismatch,
        Self::EnvelopeReceiptInvalid,
        Self::StatementReceiptInvalid,
        Self::ProofReceiptInvalid,
        Self::IntervalReceiptInvalid,
        Self::PaymentAssetMismatch,
        Self::SettlementTierBelowMinimum,
        Self::PqAnchorReceiptInvalid,
        Self::CommitReceiptsMismatch,
        Self::ArchiveChannelMismatch,
        Self::SidecarRootReceiptInvalid,
        Self::HandedOverSecretReceiptInvalid,
        Self::RetiredParameterSetReceiptInvalid,
        Self::OutcomeEnvelopeNonConformant,
        Self::SagaHookReceiptMismatch,
        Self::DiagnosticSecretLeak,
    ];

    /// Total canonical lowercase snake-case spelling for this output defect.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutputArmMismatch => "output_arm_mismatch",
            Self::EnvelopeReceiptInvalid => "envelope_receipt_invalid",
            Self::StatementReceiptInvalid => "statement_receipt_invalid",
            Self::ProofReceiptInvalid => "proof_receipt_invalid",
            Self::IntervalReceiptInvalid => "interval_receipt_invalid",
            Self::PaymentAssetMismatch => "payment_asset_mismatch",
            Self::SettlementTierBelowMinimum => "settlement_tier_below_minimum",
            Self::PqAnchorReceiptInvalid => "pq_anchor_receipt_invalid",
            Self::CommitReceiptsMismatch => "commit_receipts_mismatch",
            Self::ArchiveChannelMismatch => "archive_channel_mismatch",
            Self::SidecarRootReceiptInvalid => "sidecar_root_receipt_invalid",
            Self::HandedOverSecretReceiptInvalid => "handed_over_secret_receipt_invalid",
            Self::RetiredParameterSetReceiptInvalid => "retired_parameter_set_receipt_invalid",
            Self::OutcomeEnvelopeNonConformant => "outcome_envelope_non_conformant",
            Self::SagaHookReceiptMismatch => "saga_hook_receipt_mismatch",
            Self::DiagnosticSecretLeak => "diagnostic_secret_leak",
        }
    }
}

impl Debug for DeliveryStageContractDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryStageContractDeps")
            .field("call_deps", self.call_deps)
            .finish()
    }
}

impl Display for DeliveryStageContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySection { section } => {
                write!(
                    f,
                    "delivery stage contract section '{}' is empty",
                    section.name()
                )
            }
            Self::UnregisteredMember { identifier } => write!(
                f,
                "delivery stage member '{}' is not registered in DeliveryStageCallDeps",
                identifier.name()
            ),
            Self::PortPlanParamsMismatch {
                section,
                case_index,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} failed port/plan/finality alignment",
                section.name()
            ),
            Self::MissingDeclaredFormCoverage { missing_form } => write!(
                f,
                "delivery stage producer contract omitted declared form for operation '{}' on chain '{}'",
                missing_form.operation_kind().name(),
                missing_form.chain_forms().name()
            ),
            Self::MissingEntitlementScopeGrantRefusalCoverage => write!(
                f,
                "delivery stage consumer contract omitted required runtime entitlement-scope refusal for '{}'",
                crate::declaration::DeliveryStageOperationKind::AssetScopeGrant.name()
            ),
            Self::ProducerAcceptanceRefused {
                case_index,
                refusal,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} failed acceptance: {refusal}",
                DeliveryStageContractSection::Accepted.name()
            ),
            Self::ProducerCallFailed { case_index, error } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} call failed with disposition '{}' and capability '{}'",
                DeliveryStageContractSection::Accepted.name(),
                error.disposition().name(),
                error.failed_capability().name()
            ),
            Self::ProducerOutputDefect { case_index, defect } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} emitted output defect '{}'",
                DeliveryStageContractSection::Accepted.name(),
                defect.name()
            ),
            Self::BoundAdmittedAcceptanceRefused {
                case_index,
                refusal,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} failed acceptance: {refusal}",
                DeliveryStageContractSection::BoundAdmitted.name()
            ),
            Self::BoundAdmittedCallFailed { case_index, error } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} call failed with disposition '{}' and capability '{}'",
                DeliveryStageContractSection::BoundAdmitted.name(),
                error.disposition().name(),
                error.failed_capability().name()
            ),
            Self::BoundAdmittedOutputDefect { case_index, defect } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} emitted output defect '{}'",
                DeliveryStageContractSection::BoundAdmitted.name(),
                defect.name()
            ),
            Self::RefusedFormUnexpectedlyAdmitted {
                case_index,
                output_forms,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} was unexpectedly admitted for operation '{}'",
                DeliveryStageContractSection::RefusedForm.name(),
                output_forms.operation_kind.name()
            ),
            Self::RefusedFormPayloadMismatch { case_index } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} payload or refusal expectation disagreed with input forms",
                DeliveryStageContractSection::RefusedForm.name()
            ),
            Self::RefusedFormCallSucceeded { case_index } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} unexpectedly succeeded at runtime",
                DeliveryStageContractSection::RefusedForm.name()
            ),
            Self::ValueRefusalAcceptanceRefused {
                case_index,
                refusal,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} failed pre-call acceptance: {refusal}",
                DeliveryStageContractSection::ValueRefusal.name()
            ),
            Self::ValueRefusalCallSucceeded { case_index } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} unexpectedly succeeded at runtime",
                DeliveryStageContractSection::ValueRefusal.name()
            ),
            Self::UnexpectedErrorDisposition {
                section,
                case_index,
                expected_disposition,
                error,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} returned disposition '{}' instead of '{}'",
                section.name(),
                error.disposition().name(),
                expected_disposition.name()
            ),
            Self::UnexpectedRefusalDetail {
                section,
                case_index,
                error,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} returned unexpected refusal detail for disposition '{}'",
                section.name(),
                error.disposition().name()
            ),
            Self::SingleUseRecoveryMismatch {
                section,
                case_index,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} failed single-use move recovery verification",
                section.name()
            ),
            Self::ErrorDiagnosticSecretLeak {
                section,
                case_index,
            } => write!(
                f,
                "delivery stage contract section '{}' case {case_index} leaked secret bytes in error diagnostics",
                section.name()
            ),
        }
    }
}

impl Error for DeliveryStageContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerAcceptanceRefused { refusal, .. }
            | Self::BoundAdmittedAcceptanceRefused { refusal, .. }
            | Self::ValueRefusalAcceptanceRefused { refusal, .. } => Some(refusal.as_ref()),
            Self::ProducerCallFailed { error, .. }
            | Self::BoundAdmittedCallFailed { error, .. }
            | Self::UnexpectedErrorDisposition { error, .. }
            | Self::UnexpectedRefusalDetail { error, .. } => Some(error.as_ref()),
            Self::EmptySection { .. }
            | Self::UnregisteredMember { .. }
            | Self::PortPlanParamsMismatch { .. }
            | Self::MissingDeclaredFormCoverage { .. }
            | Self::MissingEntitlementScopeGrantRefusalCoverage
            | Self::ProducerOutputDefect { .. }
            | Self::BoundAdmittedOutputDefect { .. }
            | Self::RefusedFormUnexpectedlyAdmitted { .. }
            | Self::RefusedFormPayloadMismatch { .. }
            | Self::RefusedFormCallSucceeded { .. }
            | Self::ValueRefusalCallSucceeded { .. }
            | Self::SingleUseRecoveryMismatch { .. }
            | Self::ErrorDiagnosticSecretLeak { .. } => None,
        }
    }
}

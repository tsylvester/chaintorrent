//! Canonical `ALL` arrays, spellings, secret-free `Debug` implementations, and `Display`/`Error` formatting for contract types in [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface_contract::{
    ConsumptionStageConformanceDefect, ConsumptionStageConsumerBaselineUnwrap,
    ConsumptionStageConsumerContractPayload, ConsumptionStageContractCheck,
    ConsumptionStageContractDeps, ConsumptionStageContractError, ConsumptionStageProducerCase,
    ConsumptionStageProducerContractPayload,
};

impl ConsumptionStageContractCheck {
    /// All closed [`ConsumptionStageContractCheck`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::AcceptedOperationCoverage,
        Self::ProducerAcceptanceAdmission,
        Self::ProducerOutputFormConformance,
        Self::ProducerSecretFreeDiagnostics,
        Self::ConsumerAcceptedCaseExecution,
        Self::ConsumerUnacceptedVariantRefusal,
        Self::ConsumerDeclaredBoundEnforcement,
        Self::ConsumerMalformedEncodingValueRefusal,
        Self::ConsumerSingleUseMoveRecovery,
        Self::ConsumerOperationMismatchAndPairwiseRefusal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedOperationCoverage => "accepted_operation_coverage",
            Self::ProducerAcceptanceAdmission => "producer_acceptance_admission",
            Self::ProducerOutputFormConformance => "producer_output_form_conformance",
            Self::ProducerSecretFreeDiagnostics => "producer_secret_free_diagnostics",
            Self::ConsumerAcceptedCaseExecution => "consumer_accepted_case_execution",
            Self::ConsumerUnacceptedVariantRefusal => "consumer_unaccepted_variant_refusal",
            Self::ConsumerDeclaredBoundEnforcement => "consumer_declared_bound_enforcement",
            Self::ConsumerMalformedEncodingValueRefusal => {
                "consumer_malformed_encoding_value_refusal"
            }
            Self::ConsumerSingleUseMoveRecovery => "consumer_single_use_move_recovery",
            Self::ConsumerOperationMismatchAndPairwiseRefusal => {
                "consumer_operation_mismatch_and_pairwise_refusal"
            }
        }
    }
}

impl ConsumptionStageConformanceDefect {
    /// All closed [`ConsumptionStageConformanceDefect`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 14] = [
        Self::AuthorizationPageOffsetMismatch,
        Self::AuthorizationResultCountExceedsLimit,
        Self::AuthorizationContextBindingMismatch,
        Self::AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice,
        Self::AuthorizedDecisionBelowMinimumTier,
        Self::DecryptDeploymentIdReceiptInvalid,
        Self::DecryptDeploymentOrGroupBindingMismatch,
        Self::DecryptPieceRangeCountMismatch,
        Self::DecryptPlaintextDisclosureModeMismatch,
        Self::DecryptPlaintextSliceReceiptInvalid,
        Self::DecryptPlaintextRootBindingMismatch,
        Self::IntervalZeroizationActionMismatch,
        Self::IntervalRetainedSingleUseFormsMismatch,
        Self::SecretMaterialLeakedInDiagnostics,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this conformance defect.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuthorizationPageOffsetMismatch => "authorization_page_offset_mismatch",
            Self::AuthorizationResultCountExceedsLimit => {
                "authorization_result_count_exceeds_limit"
            }
            Self::AuthorizationContextBindingMismatch => "authorization_context_binding_mismatch",
            Self::AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice => {
                "authorized_decision_without_agreed_quorum_or_fresh_device"
            }
            Self::AuthorizedDecisionBelowMinimumTier => "authorized_decision_below_minimum_tier",
            Self::DecryptDeploymentIdReceiptInvalid => "decrypt_deployment_id_receipt_invalid",
            Self::DecryptDeploymentOrGroupBindingMismatch => {
                "decrypt_deployment_or_group_binding_mismatch"
            }
            Self::DecryptPieceRangeCountMismatch => "decrypt_piece_range_count_mismatch",
            Self::DecryptPlaintextDisclosureModeMismatch => {
                "decrypt_plaintext_disclosure_mode_mismatch"
            }
            Self::DecryptPlaintextSliceReceiptInvalid => "decrypt_plaintext_slice_receipt_invalid",
            Self::DecryptPlaintextRootBindingMismatch => "decrypt_plaintext_root_binding_mismatch",
            Self::IntervalZeroizationActionMismatch => "interval_zeroization_action_mismatch",
            Self::IntervalRetainedSingleUseFormsMismatch => {
                "interval_retained_single_use_forms_mismatch"
            }
            Self::SecretMaterialLeakedInDiagnostics => "secret_material_leaked_in_diagnostics",
        }
    }
}

impl Debug for ConsumptionStageContractDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStageContractDeps")
            .field(
                "declaration_identifier",
                &self.declaration.identifier().name(),
            )
            .field("call_deps", &self.call_deps)
            .finish()
    }
}

impl Debug for ConsumptionStageProducerCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStageProducerCase")
            .field("operation", &self.plan_params.operation().name())
            .field("payload", &self.payload)
            .finish()
    }
}

impl Debug for ConsumptionStageProducerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let operations: Vec<&'static str> = self
            .cases
            .iter()
            .map(|c| c.plan_params.operation().name())
            .collect();
        f.debug_struct("ConsumptionStageProducerContractPayload")
            .field("case_count", &self.cases.len())
            .field("case_operations", &operations)
            .finish()
    }
}

impl Debug for ConsumptionStageConsumerBaselineUnwrap {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStageConsumerBaselineUnwrap")
            .field("operation", &self.plan_params.operation().name())
            .field(
                "attempt_context_forms",
                &self.attempt_context.form_summary(),
            )
            .field("hash_card_form", &self.hash_card.form_descriptor())
            .field(
                "compatibility_statement_form",
                &self.compatibility_statement.form_descriptor(),
            )
            .field(
                "release_compatibility_set_form",
                &self.release_compatibility_set.form_descriptor(),
            )
            .field("piece_geometry_form", &self.piece_geometry.form())
            .field("group_index_form", &self.group_index.form())
            .field("ciphertext_slice_form", &self.ciphertext_slice.form())
            .field("sidecar_slice_form", &self.sidecar_slice.form())
            .field("plaintext_root_form", &self.plaintext_root.form())
            .field(
                "plaintext_outboard_form",
                &self.plaintext_outboard.as_ref().map(|p| p.form()),
            )
            .field(
                "verification_secret_form",
                &self.verification_secret.as_ref().map(|p| p.form()),
            )
            .field("ciphertext_locator_form", &self.ciphertext_locator.form())
            .field("sidecar_locator_form", &self.sidecar_locator.form())
            .field("parameter_set_form", &self.parameter_set.form_descriptor())
            .field("envelope_form", &self.envelope.form_descriptor())
            .field(
                "envelope_secret_key_form",
                &self.envelope_secret_key.form_descriptor(),
            )
            .field("sidecar_entry_form", &self.sidecar_entry.form_descriptor())
            .field("piece_range_count", &self.piece_range_count)
            .finish()
    }
}

impl Debug for ConsumptionStageConsumerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let operations: Vec<&'static str> = self
            .accepted_cases
            .iter()
            .map(|c| c.plan_params.operation().name())
            .collect();
        f.debug_struct("ConsumptionStageConsumerContractPayload")
            .field("accepted_case_count", &self.accepted_cases.len())
            .field("accepted_case_operations", &operations)
            .field("has_baseline_unwrap", &self.baseline_unwrap.is_some())
            .finish()
    }
}

impl Display for ConsumptionStageContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyContractCases => {
                f.write_str("consumption-stage contract requires at least one test case")
            }
            Self::InvalidSampleCount {
                actual_samples,
                min_samples,
                max_samples,
            } => write!(
                f,
                "invalid malformed sample budget per slot: actual={actual_samples}, allowed=[{min_samples}..={max_samples}]"
            ),
            Self::MissingAcceptedOperationCoverage { missing_operation } => write!(
                f,
                "contract cases omit declared accepted operation {}",
                missing_operation.name()
            ),
            Self::MissingBaselineUnwrapForConsumerContract => f.write_str(
                "consumer contract requires baseline_unwrap when UnwrapCredentialAndDecryptGroup is accepted",
            ),
            Self::UnselectedContractIdentifier { identifier } => write!(
                f,
                "contract target identifier {} is not registered or disagrees with declaration",
                identifier.name()
            ),
            Self::ProducerInputRejectedByAcceptance {
                case_index,
                refusal,
            } => write!(
                f,
                "producer case {case_index} rejected by acceptance: {refusal}"
            ),
            Self::ConsumerBaselineRejectedByAcceptance { refusal } => {
                write!(f, "consumer baseline_unwrap rejected by acceptance: {refusal}")
            }
            Self::ProducerCallFailed {
                case_index,
                disposition,
                refusal_detail,
                has_member_source,
            } => {
                let detail_kind = match refusal_detail {
                    Some(detail) => detail.kind().name(),
                    None => "none",
                };
                write!(
                    f,
                    "producer case {case_index} call failed: disposition={}, refusal_detail_kind={detail_kind}, has_member_source={has_member_source}",
                    disposition.name()
                )
            }
            Self::ProducerOutputOperationMismatch {
                case_index,
                expected_operation,
            } => write!(
                f,
                "producer case {case_index} output arm disagreed with expected operation {}",
                expected_operation.name()
            ),
            Self::ProducerOutputConformanceViolation {
                case_index,
                check,
                defect,
            } => write!(
                f,
                "producer case {case_index} violated check {}: defect={}",
                check.name(),
                defect.name()
            ),
            Self::ConsumerAcceptedCaseFailed {
                case_index,
                disposition,
                refusal_detail,
                has_member_source,
            } => {
                let detail_kind = match refusal_detail {
                    Some(detail) => detail.kind().name(),
                    None => "none",
                };
                write!(
                    f,
                    "consumer accepted case {case_index} failed: disposition={}, refusal_detail_kind={detail_kind}, has_member_source={has_member_source}",
                    disposition.name()
                )
            }
            Self::UnacceptedVariantAdmitted { check, slot } => write!(
                f,
                "check {} detected unaccepted closed descriptor variant admitted on slot {}",
                check.name(),
                slot.name()
            ),
            Self::DeclaredBoundAdmittanceViolation { check, slot } => write!(
                f,
                "check {} detected refusal at declared bound on slot {}",
                check.name(),
                slot.name()
            ),
            Self::DeclaredBoundRefusalViolation { check, slot } => write!(
                f,
                "check {} detected admission outside declared bound on slot {}",
                check.name(),
                slot.name()
            ),
            Self::MalformedEncodingAccepted { slot, sample_index } => write!(
                f,
                "malformed encoding sample {sample_index} on slot {} was accepted instead of refused",
                slot.name()
            ),
            Self::MalformedEncodingWrongDisposition {
                slot,
                sample_index,
                actual_disposition,
            } => write!(
                f,
                "malformed encoding sample {sample_index} on slot {} returned disposition {} instead of value_refusal",
                slot.name(),
                actual_disposition.name()
            ),
            Self::SingleUseMoveRecoveryViolation {
                slot,
                expected_count,
                actual_count,
            } => write!(
                f,
                "single-use move recovery violated on slot {}: expected_count={expected_count}, actual_count={actual_count}",
                slot.name()
            ),
            Self::DiagnosticSecretLeakDetected { check } => write!(
                f,
                "check {} detected raw MemoryOnly secret material in diagnostic rendering",
                check.name()
            ),
            Self::OperationMismatchOrPairwiseAccepted { slot } => write!(
                f,
                "operation-mismatch or Q17g pairwise-envelope probe on slot {} was not refused with value_refusal",
                slot.name()
            ),
        }
    }
}

impl Error for ConsumptionStageContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerInputRejectedByAcceptance { refusal, .. }
            | Self::ConsumerBaselineRejectedByAcceptance { refusal } => Some(refusal),
            Self::EmptyContractCases
            | Self::InvalidSampleCount { .. }
            | Self::MissingAcceptedOperationCoverage { .. }
            | Self::MissingBaselineUnwrapForConsumerContract
            | Self::UnselectedContractIdentifier { .. }
            | Self::ProducerCallFailed { .. }
            | Self::ProducerOutputOperationMismatch { .. }
            | Self::ProducerOutputConformanceViolation { .. }
            | Self::ConsumerAcceptedCaseFailed { .. }
            | Self::UnacceptedVariantAdmitted { .. }
            | Self::DeclaredBoundAdmittanceViolation { .. }
            | Self::DeclaredBoundRefusalViolation { .. }
            | Self::MalformedEncodingAccepted { .. }
            | Self::MalformedEncodingWrongDisposition { .. }
            | Self::SingleUseMoveRecoveryViolation { .. }
            | Self::DiagnosticSecretLeakDetected { .. }
            | Self::OperationMismatchOrPairwiseAccepted { .. } => None,
        }
    }
}

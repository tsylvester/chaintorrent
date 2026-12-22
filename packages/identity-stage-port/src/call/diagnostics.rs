//! Secret-free `Debug`, `Display`, `std::error::Error`, and closed-set `ALL`/`name()` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{IdentityStageCallDeps, IdentityStageCallOutputMismatchError};
#[cfg(any(test, feature = "test-support"))]
use super::interface_contract::{
    IdentityStageConformanceDefect, IdentityStageConsumerBaselines,
    IdentityStageConsumerContractPayload, IdentityStageContractCase, IdentityStageContractCheck,
    IdentityStageContractDeps, IdentityStageContractError, IdentityStagePairingBaseline,
    IdentityStageProducerContractPayload,
};

impl Debug for IdentityStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("IdentityStageCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

impl Display for IdentityStageCallOutputMismatchError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DescriptorOperation {
                expected_operation,
                actual_output_form,
            } => write!(
                f,
                "identity stage output form mismatch: expected operation {}, received output form {}",
                expected_operation.name(),
                actual_output_form.name(),
            ),
            Self::BundleOperation {
                expected_operation,
                actual_bundle_operation,
            } => write!(
                f,
                "identity stage output bundle operation mismatch: expected {}, received {}",
                expected_operation.name(),
                actual_bundle_operation.name(),
            ),
            Self::PrincipalForm {
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "identity stage output principal form mismatch: expected {}, received {}",
                expected_principal_form.name(),
                actual_principal_form.name(),
            ),
        }
    }
}

impl Error for IdentityStageCallOutputMismatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

#[cfg(any(test, feature = "test-support"))]
impl IdentityStageContractCheck {
    /// Complete closed set of all 9 contract checks in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::AcceptedOperationCoverage,
        Self::ProducerAcceptanceAdmission,
        Self::ProducerOutputFormConformance,
        Self::ProducerOutputReceiptDecoding,
        Self::ProducerSecretFreeDiagnostics,
        Self::ConsumerAcceptedCaseExecution,
        Self::ConsumerUnacceptedVariantRefusal,
        Self::ConsumerDeclaredBoundEnforcement,
        Self::ConsumerMalformedEncodingAndSingleUseRecovery,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedOperationCoverage => "accepted_operation_coverage",
            Self::ProducerAcceptanceAdmission => "producer_acceptance_admission",
            Self::ProducerOutputFormConformance => "producer_output_form_conformance",
            Self::ProducerOutputReceiptDecoding => "producer_output_receipt_decoding",
            Self::ProducerSecretFreeDiagnostics => "producer_secret_free_diagnostics",
            Self::ConsumerAcceptedCaseExecution => "consumer_accepted_case_execution",
            Self::ConsumerUnacceptedVariantRefusal => "consumer_unaccepted_variant_refusal",
            Self::ConsumerDeclaredBoundEnforcement => "consumer_declared_bound_enforcement",
            Self::ConsumerMalformedEncodingAndSingleUseRecovery => {
                "consumer_malformed_encoding_and_single_use_recovery"
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl IdentityStageConformanceDefect {
    /// Complete closed set of all 12 conformance defects in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 12] = [
        Self::OutputOperationMismatch,
        Self::OutputFormBundleMismatch,
        Self::PrincipalReceiptDecodeFailed,
        Self::HandshakeCommitmentReceiptDecodeFailed,
        Self::PqKeyCommitmentReceiptDecodeFailed,
        Self::DidAnchorReceiptDecodeFailed,
        Self::EnvelopePublicKeyReceiptDecodeFailed,
        Self::PairwiseSyncEnvelopeReceiptDecodeFailed,
        Self::PreservedAuthorityBindingReceiptDecodeFailed,
        Self::DeviceMutationInvariantMismatch,
        Self::CustodyUpgradeOrPurgeInvariantMismatch,
        Self::DiagnosticSecretLeak,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutputOperationMismatch => "output_operation_mismatch",
            Self::OutputFormBundleMismatch => "output_form_bundle_mismatch",
            Self::PrincipalReceiptDecodeFailed => "principal_receipt_decode_failed",
            Self::HandshakeCommitmentReceiptDecodeFailed => {
                "handshake_commitment_receipt_decode_failed"
            }
            Self::PqKeyCommitmentReceiptDecodeFailed => "pq_key_commitment_receipt_decode_failed",
            Self::DidAnchorReceiptDecodeFailed => "did_anchor_receipt_decode_failed",
            Self::EnvelopePublicKeyReceiptDecodeFailed => {
                "envelope_public_key_receipt_decode_failed"
            }
            Self::PairwiseSyncEnvelopeReceiptDecodeFailed => {
                "pairwise_sync_envelope_receipt_decode_failed"
            }
            Self::PreservedAuthorityBindingReceiptDecodeFailed => {
                "preserved_authority_binding_receipt_decode_failed"
            }
            Self::DeviceMutationInvariantMismatch => "device_mutation_invariant_mismatch",
            Self::CustodyUpgradeOrPurgeInvariantMismatch => {
                "custody_upgrade_or_purge_invariant_mismatch"
            }
            Self::DiagnosticSecretLeak => "diagnostic_secret_leak",
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IdentityStageContractDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStageContractDeps")
            .field(
                "declaration_identifier",
                &self.declaration.identifier().name(),
            )
            .field("call_deps", self.call_deps)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IdentityStageContractCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStageContractCase")
            .field("operation", &self.plan_params.operation_kind().name())
            .field("chain_forms", &self.plan_params.chain_forms().name())
            .field("payload", &self.payload)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IdentityStageProducerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStageProducerContractPayload")
            .field("fresh_cases", &self.fresh_cases)
            .field("resume_cases", &self.resume_cases)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IdentityStagePairingBaseline {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStagePairingBaseline")
            .field("operation", &self.plan_params.operation_kind().name())
            .field("principal_form", &self.principal.form_descriptor())
            .field(
                "pairwise_public_key_form",
                &self.pairwise_public_key.form_descriptor(),
            )
            .field("pairwise_pop_form", &self.pairwise_pop.form_descriptor())
            .field(
                "recipient_envelope_secret_form",
                &self.recipient_envelope_secret.form_descriptor(),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IdentityStageConsumerBaselines {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStageConsumerBaselines")
            .field("has_bind_identity", &self.bind_identity.is_some())
            .field(
                "has_register_envelope_keys",
                &self.register_envelope_keys.is_some(),
            )
            .field("coordinate_q17g_pairing", &self.coordinate_q17g_pairing)
            .field("has_rotate_authority", &self.rotate_authority.is_some())
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IdentityStageConsumerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStageConsumerContractPayload")
            .field("accepted_cases", &self.accepted_cases)
            .field("accepted_resume_cases", &self.accepted_resume_cases)
            .field("baselines", &self.baselines)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Display for IdentityStageContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFreshCases => {
                f.write_str("identity stage contract payload carries an empty fresh_cases list")
            }
            Self::UnexpectedEnvelopeKind {
                case_index,
                expected_resume,
            } => write!(
                f,
                "identity stage contract case {case_index} carried unexpected envelope kind (expected_resume={expected_resume})",
            ),
            Self::InvalidSampleCount {
                actual_samples,
                min_samples,
                max_samples,
            } => write!(
                f,
                "invalid malformed_samples_per_slot {actual_samples}: must lie in {min_samples}..={max_samples}",
            ),
            Self::MissingAcceptedOperationCoverage { missing_operation } => write!(
                f,
                "contract cases omitted accepted operation {}",
                missing_operation.name(),
            ),
            Self::MissingConsumerBaseline { operation } => write!(
                f,
                "consumer contract baselines omitted required baseline for {}",
                operation.name(),
            ),
            Self::UnselectedContractIdentifier { identifier } => write!(
                f,
                "contract identifier {} is unselected or mismatched against declaration",
                identifier.name(),
            ),
            Self::ProducerInputRejectedByAcceptance {
                case_index,
                refusal,
            } => write!(
                f,
                "producer contract fresh case {case_index} rejected by acceptance: {refusal}",
            ),
            Self::ConsumerBaselineRejectedByAcceptance { operation, refusal } => write!(
                f,
                "consumer contract baseline for {} rejected by acceptance: {refusal}",
                operation.name(),
            ),
            Self::ProducerCallFailed {
                case_index,
                disposition,
                refusal_detail,
                has_member_source,
            } => write!(
                f,
                "producer contract fresh case {case_index} failed (disposition={}, refusal_detail_kind={}, has_member_source={has_member_source})",
                disposition.name(),
                refusal_detail
                    .as_ref()
                    .map_or("none", |detail| detail.kind().name()),
            ),
            Self::ResumeCallFailed {
                case_index,
                disposition,
                refusal_detail,
                has_member_source,
            } => write!(
                f,
                "contract resume case {case_index} failed (disposition={}, refusal_detail_kind={}, has_member_source={has_member_source})",
                disposition.name(),
                refusal_detail
                    .as_ref()
                    .map_or("none", |detail| detail.kind().name()),
            ),
            Self::OutputConformanceViolation {
                case_index,
                check,
                defect,
            } => write!(
                f,
                "output conformance violation at case {case_index} (check={}, defect={})",
                check.name(),
                defect.name(),
            ),
            Self::ConsumerAcceptedCaseFailed {
                case_index,
                disposition,
                refusal_detail,
                has_member_source,
            } => write!(
                f,
                "consumer accepted case {case_index} failed (disposition={}, refusal_detail_kind={}, has_member_source={has_member_source})",
                disposition.name(),
                refusal_detail
                    .as_ref()
                    .map_or("none", |detail| detail.kind().name()),
            ),
            Self::UnacceptedVariantAdmitted { check, slot } => write!(
                f,
                "unaccepted descriptor variant admitted (check={}, slot={})",
                check.name(),
                slot.name(),
            ),
            Self::DeclaredBoundAdmittanceViolation { check, slot } => write!(
                f,
                "declared bound admittance failed (check={}, slot={})",
                check.name(),
                slot.name(),
            ),
            Self::DeclaredBoundRefusalViolation { check, slot } => write!(
                f,
                "out-of-bound input admitted (check={}, slot={})",
                check.name(),
                slot.name(),
            ),
            Self::MalformedEncodingAccepted { slot, sample_index } => write!(
                f,
                "malformed encoding accepted (slot={}, sample_index={sample_index})",
                slot.name(),
            ),
            Self::MalformedEncodingWrongDisposition {
                slot,
                sample_index,
                actual_disposition,
            } => write!(
                f,
                "malformed encoding returned wrong disposition {} (slot={}, sample_index={sample_index})",
                actual_disposition.name(),
                slot.name(),
            ),
            Self::SingleUseMoveRecoveryViolation {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "single-use move recovery violated (slot={}, expected_form={expected_form:?}, actual_form={actual_form:?})",
                slot.name(),
            ),
            Self::OperationMismatchAccepted { expected_operation } => write!(
                f,
                "mismatched operation probe was not refused with ValueRefusal (expected_operation={})",
                expected_operation.name(),
            ),
            Self::DiagnosticSecretLeakDetected { check } => write!(
                f,
                "raw secret bytes leaked into diagnostic formatting (check={})",
                check.name(),
            ),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for IdentityStageContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerInputRejectedByAcceptance { refusal, .. }
            | Self::ConsumerBaselineRejectedByAcceptance { refusal, .. } => Some(refusal),
            Self::EmptyFreshCases
            | Self::UnexpectedEnvelopeKind { .. }
            | Self::InvalidSampleCount { .. }
            | Self::MissingAcceptedOperationCoverage { .. }
            | Self::MissingConsumerBaseline { .. }
            | Self::UnselectedContractIdentifier { .. }
            | Self::ProducerCallFailed { .. }
            | Self::ResumeCallFailed { .. }
            | Self::OutputConformanceViolation { .. }
            | Self::ConsumerAcceptedCaseFailed { .. }
            | Self::UnacceptedVariantAdmitted { .. }
            | Self::DeclaredBoundAdmittanceViolation { .. }
            | Self::DeclaredBoundRefusalViolation { .. }
            | Self::MalformedEncodingAccepted { .. }
            | Self::MalformedEncodingWrongDisposition { .. }
            | Self::SingleUseMoveRecoveryViolation { .. }
            | Self::OperationMismatchAccepted { .. }
            | Self::DiagnosticSecretLeakDetected { .. } => None,
        }
    }
}

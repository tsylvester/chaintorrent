//! Closed enum `ALL`/`name` implementations, secret-free `Debug` diagnostics, and [`FirstFinderStageContractViolation`] `Display` + `std::error::Error` for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface_contract::{
    FirstFinderStageConsumerContractPayload, FirstFinderStageContractDeps,
    FirstFinderStageContractSection, FirstFinderStageContractViolation,
    FirstFinderStageEmittedProductSlot, FirstFinderStageMalformedInputCase,
    FirstFinderStageProducerContractCase, FirstFinderStageProducerContractPayload,
    FirstFinderStageUnacceptedFormCase, FirstFinderStageUnacceptedInvocation,
};

impl FirstFinderStageContractSection {
    /// All closed [`FirstFinderStageContractSection`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::ProducerAccepted,
        Self::ConsumerAccepted,
        Self::ConsumerUnaccepted,
        Self::ConsumerBoundPairs,
        Self::ConsumerMalformed,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAccepted => "producer_accepted",
            Self::ConsumerAccepted => "consumer_accepted",
            Self::ConsumerUnaccepted => "consumer_unaccepted",
            Self::ConsumerBoundPairs => "consumer_bound_pairs",
            Self::ConsumerMalformed => "consumer_malformed",
        }
    }
}

impl FirstFinderStageEmittedProductSlot {
    /// All closed [`FirstFinderStageEmittedProductSlot`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 10] = [
        Self::ForegroundPlaintextRoot,
        Self::BootstrapDeploymentId,
        Self::BootstrapHashCard,
        Self::BootstrapCiphertextRoot,
        Self::BootstrapSidecarRoot,
        Self::BootstrapCiphertextLocator,
        Self::BootstrapSidecarLocator,
        Self::BootstrapSelfGrantEnvelope,
        Self::BootstrapSelfGrantInterval,
        Self::CheckpointFencingToken,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForegroundPlaintextRoot => "foreground_plaintext_root",
            Self::BootstrapDeploymentId => "bootstrap_deployment_id",
            Self::BootstrapHashCard => "bootstrap_hash_card",
            Self::BootstrapCiphertextRoot => "bootstrap_ciphertext_root",
            Self::BootstrapSidecarRoot => "bootstrap_sidecar_root",
            Self::BootstrapCiphertextLocator => "bootstrap_ciphertext_locator",
            Self::BootstrapSidecarLocator => "bootstrap_sidecar_locator",
            Self::BootstrapSelfGrantEnvelope => "bootstrap_self_grant_envelope",
            Self::BootstrapSelfGrantInterval => "bootstrap_self_grant_interval",
            Self::CheckpointFencingToken => "checkpoint_fencing_token",
        }
    }
}

impl Debug for FirstFinderStageContractDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageContractDeps")
            .field("call_deps", self.call_deps)
            .finish()
    }
}

impl Debug for FirstFinderStageProducerContractCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageProducerContractCase")
            .field("plan_parameters", &self.plan_parameters)
            .field("target_phase", &self.target_phase.name())
            .field("lifecycle_action", &self.lifecycle_action.name())
            .field("input_forms", &self.input_forms)
            .field("invocation_kind", &self.payload.invocation_kind().name())
            .finish()
    }
}

impl Debug for FirstFinderStageProducerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageProducerContractPayload")
            .field("case_count", &self.cases.len())
            .finish()
    }
}

impl Debug for FirstFinderStageUnacceptedInvocation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageUnacceptedInvocation")
            .field("target_phase", &self.target_phase.name())
            .field("lifecycle_action", &self.lifecycle_action.name())
            .field("invocation_kind", &self.payload.invocation_kind().name())
            .finish()
    }
}

impl Debug for FirstFinderStageUnacceptedFormCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageUnacceptedFormCase")
            .field("plan_parameters", &self.plan_parameters)
            .field("input_forms", &self.input_forms)
            .field(
                "has_collaborators_override",
                &self.collaborators_override.is_some(),
            )
            .field(
                "has_finality_wiring_override",
                &self.finality_wiring_override.is_some(),
            )
            .field("runtime_invocation", &self.runtime_invocation)
            .finish()
    }
}

impl Debug for FirstFinderStageMalformedInputCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageMalformedInputCase")
            .field("plan_parameters", &self.plan_parameters)
            .field("target_phase", &self.target_phase.name())
            .field("lifecycle_action", &self.lifecycle_action.name())
            .field("input_forms", &self.input_forms)
            .field("invocation_kind", &self.payload.invocation_kind().name())
            .finish()
    }
}

impl Debug for FirstFinderStageConsumerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageConsumerContractPayload")
            .field("accepted_case_count", &self.accepted_cases.len())
            .field(
                "unaccepted_form_case_count",
                &self.unaccepted_form_cases.len(),
            )
            .field(
                "boundary_bound_case_count",
                &self.boundary_bound_cases.len(),
            )
            .field(
                "malformed_value_case_count",
                &self.malformed_value_cases.len(),
            )
            .finish()
    }
}

impl Display for FirstFinderStageContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCaseBatch { section } => {
                write!(
                    f,
                    "contract case batch is empty for section {}",
                    section.name()
                )
            }
            Self::CaseBatchExceedsMaximum {
                section,
                actual_count,
                max_count,
            } => write!(
                f,
                "contract case batch for section {} has {actual_count} cases exceeding maximum {max_count}",
                section.name()
            ),
            Self::InvalidPortParams {
                section,
                case_index,
                error,
            } => write!(
                f,
                "invalid port params in section {} case {case_index}: {error}",
                section.name()
            ),
            Self::AcceptedCaseRefused {
                section,
                case_index,
                refusal,
            } => write!(
                f,
                "accepted case refused in section {} case {case_index}: {refusal}",
                section.name()
            ),
            Self::PayloadFormBundleMismatch {
                section,
                case_index,
                slot_kind,
            } => write!(
                f,
                "payload form bundle mismatch in section {} case {case_index} at slot {}",
                section.name(),
                slot_kind.name()
            ),
            Self::AcceptedInvocationFailed {
                section,
                case_index,
                disposition,
                phase,
                failed_capability,
                cause_kind,
            } => write!(
                f,
                "accepted invocation failed in section {} case {case_index}: disposition={} phase={} capability={} cause_kind={}",
                section.name(),
                disposition.name(),
                phase.name(),
                failed_capability.name(),
                cause_kind.name()
            ),
            Self::EmittedOutputFormDisagreement {
                section,
                case_index,
                expected_form,
                actual_form,
            } => write!(
                f,
                "emitted output form disagreement in section {} case {case_index}: expected={expected_form:?} actual={actual_form:?}",
                section.name()
            ),
            Self::EmittedProductConformanceFailed {
                section,
                case_index,
                product_slot,
            } => write!(
                f,
                "emitted product receipt conformance failed in section {} case {case_index} at slot {}",
                section.name(),
                product_slot.name()
            ),
            Self::UnacceptedFormAdmitted { case_index } => {
                write!(
                    f,
                    "unaccepted form case {case_index} was erroneously admitted"
                )
            }
            Self::UnacceptedRuntimeSucceeded {
                case_index,
                output_kind,
            } => write!(
                f,
                "unaccepted runtime invocation case {case_index} erroneously succeeded with output {}",
                output_kind.name()
            ),
            Self::UnacceptedRuntimeWrongDisposition {
                case_index,
                actual_disposition,
            } => write!(
                f,
                "unaccepted runtime invocation case {case_index} returned disposition {} instead of value_refusal",
                actual_disposition.name()
            ),
            Self::UnacceptedRuntimeNotReceiptFormRefusal {
                case_index,
                actual_cause_kind,
            } => write!(
                f,
                "unaccepted runtime invocation case {case_index} lacked ReceiptFormRefusal (cause_kind={})",
                actual_cause_kind.name()
            ),
            Self::AtBoundFormRefused {
                case_index,
                refusal,
            } => write!(
                f,
                "at-bound form pair case {case_index} was erroneously refused: {refusal}"
            ),
            Self::OutOfBoundFormAdmitted { case_index } => {
                write!(
                    f,
                    "out-of-bound form pair case {case_index} was erroneously admitted"
                )
            }
            Self::MalformedInputSucceeded {
                case_index,
                output_kind,
            } => write!(
                f,
                "malformed input case {case_index} erroneously succeeded with output {}",
                output_kind.name()
            ),
            Self::MalformedInputWrongDisposition {
                case_index,
                actual_disposition,
            } => write!(
                f,
                "malformed input case {case_index} returned disposition {} instead of value_refusal",
                actual_disposition.name()
            ),
            Self::MissingSingleUseRecovery {
                section,
                case_index,
            } => write!(
                f,
                "missing single-use input recovery in section {} case {case_index}",
                section.name()
            ),
            Self::SingleUseRecoverySummaryMismatch {
                section,
                case_index,
                expected_summary,
                actual_summary,
            } => write!(
                f,
                "single-use recovery summary mismatch in section {} case {case_index}: expected={expected_summary:?} actual={actual_summary:?}",
                section.name()
            ),
        }
    }
}

impl Error for FirstFinderStageContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPortParams { error, .. } => Some(error.as_ref()),
            Self::AcceptedCaseRefused { refusal, .. }
            | Self::AtBoundFormRefused { refusal, .. } => Some(refusal.as_ref()),
            Self::EmptyCaseBatch { .. }
            | Self::CaseBatchExceedsMaximum { .. }
            | Self::PayloadFormBundleMismatch { .. }
            | Self::AcceptedInvocationFailed { .. }
            | Self::EmittedOutputFormDisagreement { .. }
            | Self::EmittedProductConformanceFailed { .. }
            | Self::UnacceptedFormAdmitted { .. }
            | Self::UnacceptedRuntimeSucceeded { .. }
            | Self::UnacceptedRuntimeWrongDisposition { .. }
            | Self::UnacceptedRuntimeNotReceiptFormRefusal { .. }
            | Self::OutOfBoundFormAdmitted { .. }
            | Self::MalformedInputSucceeded { .. }
            | Self::MalformedInputWrongDisposition { .. }
            | Self::MissingSingleUseRecovery { .. }
            | Self::SingleUseRecoverySummaryMismatch { .. } => None,
        }
    }
}

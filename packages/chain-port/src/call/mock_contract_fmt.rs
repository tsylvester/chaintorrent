//! `#[cfg(any(test, feature = "test-support"))]` closed contract-runner identifier admissions, secret-free [`ChainContractFailure`] `Display`/`Error` formatting, and borrow-preserving [`OwnedChainCallSample`] projection helpers for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, SignedIntentReceiptParams,
};

use crate::declaration::ChainOperation;
use crate::port::ResourceEstimationTarget;

use super::interface::{
    ChainCallDepsBuildError, ChainCallDomain, ChainCallInput, ChainInvocationEnvelope,
};
use super::interface_contract::{
    ChainContractFailure, ChainContractRunnerSuite, ChainContractRunnerSuiteAdmissionReturn,
    ChainContractVerificationCategory, ChainContractVerificationCategoryAdmissionReturn,
    OwnedChainCallInput, OwnedChainCallSample, OwnedResourceEstimationTarget,
};

impl ChainContractRunnerSuite {
    /// Complete ordered array of all closed [`ChainContractRunnerSuite`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ProducerEmission, Self::ConsumerBoundary];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerEmission => "producer_emission",
            Self::ConsumerBoundary => "consumer_boundary",
        }
    }

    /// Admits boundary text into [`ChainContractRunnerSuite`], refusing unrecognized spellings fail-closed without retaining untrusted text.
    pub fn try_from_name(name: &str) -> ChainContractRunnerSuiteAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ChainCallDepsBuildError::UnknownDomainSpelling {
            domain: ChainCallDomain::RunnerSuite,
        })
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProducerEmission => 1_u8,
            Self::ConsumerBoundary => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainContractRunnerSuite`], refusing `0_u8` and out-of-range discriminants fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> ChainContractRunnerSuiteAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ProducerEmission),
            2_u8 => Ok(Self::ConsumerBoundary),
            0_u8 | 3_u8..=u8::MAX => Err(ChainCallDepsBuildError::UnrecognizedWireTag {
                domain: ChainCallDomain::RunnerSuite,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainContractRunnerSuite {
    type Error = ChainCallDepsBuildError;

    fn try_from(value: &str) -> ChainContractRunnerSuiteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainContractRunnerSuite {
    type Error = ChainCallDepsBuildError;

    fn try_from(value: u8) -> ChainContractRunnerSuiteAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ChainContractVerificationCategory {
    /// Complete ordered array of all closed [`ChainContractVerificationCategory`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::AcceptedFormExecution,
        Self::UnacceptedDescriptorRejection,
        Self::DeclaredBoundInclusivePass,
        Self::OutOfBoundsAdjacentRejection,
        Self::MalformedEncodingValueRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormExecution => "accepted_form_execution",
            Self::UnacceptedDescriptorRejection => "unaccepted_descriptor_rejection",
            Self::DeclaredBoundInclusivePass => "declared_bound_inclusive_pass",
            Self::OutOfBoundsAdjacentRejection => "out_of_bounds_adjacent_rejection",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
        }
    }

    /// Admits boundary text into [`ChainContractVerificationCategory`], refusing unrecognized spellings fail-closed without retaining untrusted text.
    pub fn try_from_name(name: &str) -> ChainContractVerificationCategoryAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ChainCallDepsBuildError::UnknownDomainSpelling {
            domain: ChainCallDomain::VerificationCategory,
        })
    }

    /// Distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcceptedFormExecution => 1_u8,
            Self::UnacceptedDescriptorRejection => 2_u8,
            Self::DeclaredBoundInclusivePass => 3_u8,
            Self::OutOfBoundsAdjacentRejection => 4_u8,
            Self::MalformedEncodingValueRefusal => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`ChainContractVerificationCategory`], refusing `0_u8` and out-of-range discriminants fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> ChainContractVerificationCategoryAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::AcceptedFormExecution),
            2_u8 => Ok(Self::UnacceptedDescriptorRejection),
            3_u8 => Ok(Self::DeclaredBoundInclusivePass),
            4_u8 => Ok(Self::OutOfBoundsAdjacentRejection),
            5_u8 => Ok(Self::MalformedEncodingValueRefusal),
            0_u8 | 6_u8..=u8::MAX => Err(ChainCallDepsBuildError::UnrecognizedWireTag {
                domain: ChainCallDomain::VerificationCategory,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ChainContractVerificationCategory {
    type Error = ChainCallDepsBuildError;

    fn try_from(value: &str) -> ChainContractVerificationCategoryAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ChainContractVerificationCategory {
    type Error = ChainCallDepsBuildError;

    fn try_from(value: u8) -> ChainContractVerificationCategoryAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl Display for ChainContractFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyOperationCoverage => {
                write!(
                    f,
                    "chain contract runner requires at least one post-admission operation"
                )
            }
            Self::PreFoldOperationDisallowed { operation } => write!(
                f,
                "chain contract runner refuses pre-fold operation {}",
                operation.name()
            ),
            Self::ZeroSeededCaseCount => {
                write!(
                    f,
                    "chain contract runner requires seeded_cases_per_operation >= 1"
                )
            }
            Self::UnconfiguredTargetEndpoint {
                identifier,
                endpoint_ordinal,
            } => write!(
                f,
                "target endpoint {}[{}] is not configured in ChainCallDeps",
                identifier.name(),
                endpoint_ordinal.index()
            ),
            Self::AcceptanceComputationFailed { operation, refusal } => write!(
                f,
                "accept_chain failed while computing expected output forms for {}: {refusal}",
                operation.name()
            ),
            Self::AcceptedSampleRejected {
                category,
                operation,
                disposition,
            } => write!(
                f,
                "accepted {} sample for {} was rejected with disposition {}",
                category.name(),
                operation.name(),
                disposition.name()
            ),
            Self::EmittedOutputViolatedForm {
                operation,
                output_slot,
            } => write!(
                f,
                "emitted output for {} violated declared form on output slot {}",
                operation.name(),
                output_slot.name()
            ),
            Self::UnacceptedDescriptorPermitted { operation, slot } => write!(
                f,
                "unaccepted closed form descriptor was permitted for {} on slot {}",
                operation.name(),
                slot.slot_name()
            ),
            Self::BoundaryViolationPermitted { operation, slot } => write!(
                f,
                "out-of-bounds adjacent value was permitted for {} on slot {}",
                operation.name(),
                slot.slot_name()
            ),
            Self::MalformedSampleMisclassified {
                operation,
                actual_disposition,
            } => match actual_disposition {
                Some(disposition) => write!(
                    f,
                    "malformed sample for {} was misclassified with disposition {}",
                    operation.name(),
                    disposition.name()
                ),
                None => write!(
                    f,
                    "malformed sample for {} unexpectedly succeeded instead of ValueRefusal",
                    operation.name()
                ),
            },
        }
    }
}

impl Error for ChainContractFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AcceptanceComputationFailed { refusal, .. } => Some(refusal),
            Self::EmptyOperationCoverage
            | Self::PreFoldOperationDisallowed { .. }
            | Self::ZeroSeededCaseCount
            | Self::UnconfiguredTargetEndpoint { .. }
            | Self::AcceptedSampleRejected { .. }
            | Self::EmittedOutputViolatedForm { .. }
            | Self::UnacceptedDescriptorPermitted { .. }
            | Self::BoundaryViolationPermitted { .. }
            | Self::MalformedSampleMisclassified { .. } => None,
        }
    }
}

impl OwnedResourceEstimationTarget {
    /// Materializes a borrowed [`ResourceEstimationTarget`] without consuming single-use custody.
    #[must_use]
    pub fn as_borrowed(&self) -> ResourceEstimationTarget<'_> {
        match self {
            Self::UnsignedIntentCall {
                action_kind,
                caip2_chain_id,
                acting_principal,
                target_contract,
                intent_nonce,
                call_payload_bytes,
            } => ResourceEstimationTarget::UnsignedIntentCall {
                action_kind: *action_kind,
                caip2_chain_id: caip2_chain_id.clone(),
                acting_principal: acting_principal.clone(),
                target_contract: target_contract.clone(),
                intent_nonce: *intent_nonce,
                call_payload_bytes: call_payload_bytes.clone(),
            },
            Self::DeliveryStatementBundle {
                action_kind,
                statement,
                proof,
            } => ResourceEstimationTarget::DeliveryStatementBundle {
                action_kind: *action_kind,
                statement: statement.clone(),
                proof: proof.clone(),
            },
            Self::SignedIntentOwned { signed_intent } => {
                ResourceEstimationTarget::SignedIntentBorrow { signed_intent }
            }
            Self::ClaimVoucherOwned { claim_voucher } => {
                ResourceEstimationTarget::ClaimVoucherBorrow { claim_voucher }
            }
        }
    }
}

impl OwnedChainCallInput {
    /// Projects the post-admission [`ChainOperation`] owned by `self`.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        match self {
            Self::CurrentSettlementReference { .. } => ChainOperation::CurrentSettlementReference,
            Self::InspectReferenceTier { .. } => ChainOperation::InspectReferenceTier,
            Self::EvaluateAuthorization { .. } => ChainOperation::EvaluateAuthorization,
            Self::EvaluateAuthorizationBatch { .. } => ChainOperation::EvaluateAuthorizationBatch,
            Self::ReadDeploymentAndLocators { .. } => ChainOperation::ReadDeploymentAndLocators,
            Self::ReadAssetSupplyAndParameterSets { .. } => {
                ChainOperation::ReadAssetSupplyAndParameterSets
            }
            Self::ReadEntitlementTransitionsAndLocks { .. } => {
                ChainOperation::ReadEntitlementTransitionsAndLocks
            }
            Self::ReadGrantRequestsBatch { .. } => ChainOperation::ReadGrantRequestsBatch,
            Self::ReadAccountAndEnvelopeKeys { .. } => ChainOperation::ReadAccountAndEnvelopeKeys,
            Self::VerifyStateAndEventProofs { .. } => ChainOperation::VerifyStateAndEventProofs,
            Self::RecoverArchiveEnvelope { .. } => ChainOperation::RecoverArchiveEnvelope,
            Self::EstimateFeeAndResources { .. } => ChainOperation::EstimateFeeAndResources,
        }
    }

    /// Materializes a fresh [`ChainInvocationEnvelope`] borrowing any single-use wrappers without consuming custody.
    #[must_use]
    pub fn as_fresh_envelope(&self) -> ChainInvocationEnvelope<'_> {
        let input = match self {
            Self::CurrentSettlementReference { target_tier } => {
                ChainCallInput::CurrentSettlementReference {
                    target_tier: *target_tier,
                }
            }
            Self::InspectReferenceTier {
                checkpoint,
                observed_now_unix_seconds,
            } => ChainCallInput::InspectReferenceTier {
                checkpoint: *checkpoint,
                observed_now_unix_seconds: *observed_now_unix_seconds,
            },
            Self::EvaluateAuthorization {
                reference,
                attempt_context,
            } => ChainCallInput::EvaluateAuthorization {
                reference: *reference,
                attempt_context: attempt_context.clone(),
            },
            Self::EvaluateAuthorizationBatch { batch_request } => {
                ChainCallInput::EvaluateAuthorizationBatch {
                    batch_request: batch_request.clone(),
                }
            }
            Self::ReadDeploymentAndLocators {
                reference,
                deployment_id,
            } => ChainCallInput::ReadDeploymentAndLocators {
                reference: *reference,
                deployment_id: deployment_id.clone(),
            },
            Self::ReadAssetSupplyAndParameterSets { reference, query } => {
                ChainCallInput::ReadAssetSupplyAndParameterSets {
                    reference: *reference,
                    query: query.clone(),
                }
            }
            Self::ReadEntitlementTransitionsAndLocks {
                reference,
                entitlement_contract,
                entitlement_id,
                target_interval,
            } => ChainCallInput::ReadEntitlementTransitionsAndLocks {
                reference: *reference,
                entitlement_contract: entitlement_contract.clone(),
                entitlement_id: entitlement_id.clone(),
                target_interval: target_interval.clone(),
            },
            Self::ReadGrantRequestsBatch {
                include_closed_requests,
                reference,
                asset_root,
                requester_filter,
                page_offset,
                max_page_items,
            } => ChainCallInput::ReadGrantRequestsBatch {
                include_closed_requests: *include_closed_requests,
                reference: *reference,
                asset_root: *asset_root,
                requester_filter: requester_filter.clone(),
                page_offset: *page_offset,
                max_page_items: *max_page_items,
            },
            Self::ReadAccountAndEnvelopeKeys {
                suite_filter,
                reference,
                account_principal,
            } => ChainCallInput::ReadAccountAndEnvelopeKeys {
                suite_filter: suite_filter.clone(),
                reference: *reference,
                account_principal: account_principal.clone(),
            },
            Self::VerifyStateAndEventProofs {
                reference,
                state_slot_queries,
                event_log_queries,
                supplied_proof_bundle,
            } => ChainCallInput::VerifyStateAndEventProofs {
                reference: *reference,
                state_slot_queries: state_slot_queries.clone(),
                event_log_queries: event_log_queries.clone(),
                supplied_proof_bundle: supplied_proof_bundle.clone(),
            },
            Self::RecoverArchiveEnvelope {
                minimum_reference,
                lookup_key,
            } => ChainCallInput::RecoverArchiveEnvelope {
                minimum_reference: *minimum_reference,
                lookup_key: lookup_key.clone(),
            },
            Self::EstimateFeeAndResources {
                input_form,
                is_priced_settlement,
                reference,
                target,
            } => ChainCallInput::EstimateFeeAndResources {
                input_form: *input_form,
                is_priced_settlement: *is_priced_settlement,
                reference: *reference,
                target: target.as_borrowed(),
            },
        };
        ChainInvocationEnvelope::Fresh(Box::new(input))
    }
}

impl OwnedChainCallSample {
    /// Projects the post-admission [`ChainOperation`] of this sample.
    #[must_use]
    pub const fn operation(&self) -> ChainOperation {
        self.input.operation()
    }

    /// Confirms that any borrowed single-use product carried by `self` remains intact and readable without consumption.
    #[must_use]
    pub fn verify_single_use_intact(&self, expect_valid_decode: bool) -> bool {
        match &self.input {
            OwnedChainCallInput::EstimateFeeAndResources {
                target: OwnedResourceEstimationTarget::SignedIntentOwned { signed_intent },
                ..
            } => {
                if signed_intent.expose_for_custody().is_err() {
                    return false;
                }
                if expect_valid_decode {
                    signed_intent
                        .decode_receipt(SignedIntentReceiptParams {
                            accepted_form: signed_intent.form_descriptor(),
                        })
                        .is_ok()
                } else {
                    true
                }
            }
            OwnedChainCallInput::EstimateFeeAndResources {
                target: OwnedResourceEstimationTarget::ClaimVoucherOwned { claim_voucher },
                ..
            } => {
                if claim_voucher.expose_for_custody().is_err() {
                    return false;
                }
                if expect_valid_decode {
                    claim_voucher
                        .decode_receipt(ClaimVoucherReceiptParams {
                            accepted_form: claim_voucher.form_descriptor(),
                        })
                        .is_ok()
                } else {
                    true
                }
            }
            OwnedChainCallInput::CurrentSettlementReference { .. }
            | OwnedChainCallInput::InspectReferenceTier { .. }
            | OwnedChainCallInput::EvaluateAuthorization { .. }
            | OwnedChainCallInput::EvaluateAuthorizationBatch { .. }
            | OwnedChainCallInput::ReadDeploymentAndLocators { .. }
            | OwnedChainCallInput::ReadAssetSupplyAndParameterSets { .. }
            | OwnedChainCallInput::ReadEntitlementTransitionsAndLocks { .. }
            | OwnedChainCallInput::ReadGrantRequestsBatch { .. }
            | OwnedChainCallInput::ReadAccountAndEnvelopeKeys { .. }
            | OwnedChainCallInput::VerifyStateAndEventProofs { .. }
            | OwnedChainCallInput::RecoverArchiveEnvelope { .. }
            | OwnedChainCallInput::EstimateFeeAndResources {
                target:
                    OwnedResourceEstimationTarget::UnsignedIntentCall { .. }
                    | OwnedResourceEstimationTarget::DeliveryStatementBundle { .. },
                ..
            } => true,
        }
    }
}

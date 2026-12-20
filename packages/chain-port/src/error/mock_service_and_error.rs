//! Reusable `test-support` builders for pre-fold [`ServiceDeclarationRefusal`], post-admission proof values, and [`ChainError`] across `Base` and `Chain_PQ`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_observed_service_settlement, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    ChainAccessScope, ChainAccessScopeOverrides, ChainInputSlot, ChainOperation,
    MIN_QUORUM_ENDPOINT_COUNT, REQUIRED_QUORUM_AGREEMENT_COUNT, build_chain_access_scope,
};
use crate::ledger_views::{ChainIdentifier, ChainReadObservationContext};

use super::interface::{
    ChainDisposition, ChainErrorInvariantViolation, ChainPreEffectDisposition, ChainReceiptSlot,
};
use super::interface_chain_error::{
    ChainAccessScopeTarget, ChainCauseInput, ChainError, ChainErrorBuildError,
    ChainErrorConstructorParams, ChainFailureOutcomeRecord,
    ChainFailureOutcomeRecordConstructorParams, ChainMismatchedFingerprints,
    ChainMismatchedFingerprintsConstructorParams, ChainRecoveredSingleUseInput, ChainRefusalDetail,
    ChainValidErrorParams, ChainValidFailureEnvelope, ChainVerifiedScopeRejection,
    ChainVerifiedScopeRejectionConstructorParams, ChainVerifiedScopeRejectionParts,
};
use super::interface_service::{
    OpaqueChainMemberSource, ServiceDeclarationFailureDetail, ServiceDeclarationRefusal,
    ServiceDeclarationRefusalConstructorParams, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams, ValidUnreachableEndpointsParams,
    VerifiedQuorumReadinessDeficit, VerifiedQuorumReadinessDeficitConstructorParams,
    VerifiedUnreachableEndpoints, VerifiedUnreachableEndpointsConstructorParams,
    ZeroAgreeingQuorumReadinessParams,
};
use super::mock::{
    SampleChainMemberErrorOverrides, build_sample_chain_member_error,
    default_nonzero_quorum_endpoints,
};

/// Optional field overrides for [`build_valid_unreachable_endpoints_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidUnreachableEndpointsParamsOverrides {
    /// Optional replacement nonzero configured endpoint count.
    pub configured_endpoint_count: Option<NonZeroU8>,
}

/// Builds valid [`ValidUnreachableEndpointsParams`].
#[must_use]
pub fn build_valid_unreachable_endpoints_params(
    overrides: ValidUnreachableEndpointsParamsOverrides,
) -> ValidUnreachableEndpointsParams {
    ValidUnreachableEndpointsParams {
        configured_endpoint_count: overrides
            .configured_endpoint_count
            .unwrap_or_else(default_nonzero_quorum_endpoints),
    }
}

/// Optional field overrides for [`build_verified_unreachable_endpoints_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedUnreachableEndpointsConstructorParamsOverrides {
    /// Optional replacement configured endpoint count.
    pub configured_endpoint_count: Option<u8>,
    /// Optional replacement reachable endpoint count.
    pub reachable_endpoint_count: Option<u8>,
}

/// Builds valid [`VerifiedUnreachableEndpointsConstructorParams`].
#[must_use]
pub fn build_verified_unreachable_endpoints_constructor_params(
    overrides: VerifiedUnreachableEndpointsConstructorParamsOverrides,
) -> VerifiedUnreachableEndpointsConstructorParams {
    VerifiedUnreachableEndpointsConstructorParams {
        configured_endpoint_count: overrides
            .configured_endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
        reachable_endpoint_count: overrides.reachable_endpoint_count.unwrap_or(0_u8),
    }
}

/// Optional field overrides for [`build_verified_unreachable_endpoints`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedUnreachableEndpointsOverrides {
    /// Optional replacement configured endpoint count.
    pub configured_endpoint_count: Option<u8>,
    /// Optional replacement reachable endpoint count.
    pub reachable_endpoint_count: Option<u8>,
}

/// Builds a validated [`VerifiedUnreachableEndpoints`].
#[must_use]
pub fn build_verified_unreachable_endpoints(
    overrides: VerifiedUnreachableEndpointsOverrides,
) -> VerifiedUnreachableEndpoints {
    VerifiedUnreachableEndpoints::try_new(build_verified_unreachable_endpoints_constructor_params(
        VerifiedUnreachableEndpointsConstructorParamsOverrides {
            configured_endpoint_count: overrides.configured_endpoint_count,
            reachable_endpoint_count: overrides.reachable_endpoint_count,
        },
    ))
    .expect("built VerifiedUnreachableEndpointsConstructorParams satisfy reachability bounds")
}

/// Optional field overrides for [`build_zero_agreeing_quorum_readiness_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ZeroAgreeingQuorumReadinessParamsOverrides {
    /// Optional replacement configured endpoint count.
    pub configured_endpoint_count: Option<u8>,
}

/// Builds valid [`ZeroAgreeingQuorumReadinessParams`].
#[must_use]
pub fn build_zero_agreeing_quorum_readiness_params(
    overrides: ZeroAgreeingQuorumReadinessParamsOverrides,
) -> ZeroAgreeingQuorumReadinessParams {
    ZeroAgreeingQuorumReadinessParams {
        configured_endpoint_count: overrides
            .configured_endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
    }
}

/// Optional field overrides for [`build_verified_quorum_readiness_deficit_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedQuorumReadinessDeficitConstructorParamsOverrides {
    /// Optional replacement configured endpoint count.
    pub configured_endpoint_count: Option<u8>,
    /// Optional replacement agreeing endpoint count.
    pub agreeing_endpoint_count: Option<u8>,
    /// Optional replacement required endpoint count.
    pub required_endpoint_count: Option<u8>,
}

/// Builds valid [`VerifiedQuorumReadinessDeficitConstructorParams`].
#[must_use]
pub fn build_verified_quorum_readiness_deficit_constructor_params(
    overrides: VerifiedQuorumReadinessDeficitConstructorParamsOverrides,
) -> VerifiedQuorumReadinessDeficitConstructorParams {
    VerifiedQuorumReadinessDeficitConstructorParams {
        configured_endpoint_count: overrides
            .configured_endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
        agreeing_endpoint_count: overrides.agreeing_endpoint_count.unwrap_or(1_u8),
        required_endpoint_count: overrides
            .required_endpoint_count
            .unwrap_or(REQUIRED_QUORUM_AGREEMENT_COUNT),
    }
}

/// Optional field overrides for [`build_verified_quorum_readiness_deficit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedQuorumReadinessDeficitOverrides {
    /// Optional replacement configured endpoint count.
    pub configured_endpoint_count: Option<u8>,
    /// Optional replacement agreeing endpoint count.
    pub agreeing_endpoint_count: Option<u8>,
    /// Optional replacement required endpoint count.
    pub required_endpoint_count: Option<u8>,
}

/// Builds a validated [`VerifiedQuorumReadinessDeficit`].
#[must_use]
pub fn build_verified_quorum_readiness_deficit(
    overrides: VerifiedQuorumReadinessDeficitOverrides,
) -> VerifiedQuorumReadinessDeficit {
    VerifiedQuorumReadinessDeficit::try_new(
        build_verified_quorum_readiness_deficit_constructor_params(
            VerifiedQuorumReadinessDeficitConstructorParamsOverrides {
                configured_endpoint_count: overrides.configured_endpoint_count,
                agreeing_endpoint_count: overrides.agreeing_endpoint_count,
                required_endpoint_count: overrides.required_endpoint_count,
            },
        ),
    )
    .expect("built VerifiedQuorumReadinessDeficitConstructorParams satisfy deficit bounds")
}

/// Optional field overrides for [`build_service_declaration_refusal_constructor_params`].
#[derive(Debug, Default)]
pub struct ServiceDeclarationRefusalConstructorParamsOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ServiceDeclarationFailureDetail`].
    pub failure_detail: Option<ServiceDeclarationFailureDetail>,
    /// Optional replacement `Option<OpaqueChainMemberSource>`.
    pub member_source: Option<Option<OpaqueChainMemberSource>>,
}

/// Builds valid [`ServiceDeclarationRefusalConstructorParams`] across `Base` and `ChainPq`.
#[must_use]
pub fn build_service_declaration_refusal_constructor_params(
    overrides: ServiceDeclarationRefusalConstructorParamsOverrides,
) -> ServiceDeclarationRefusalConstructorParams {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ServiceDeclarationRefusalConstructorParams {
        chain_identifier,
        failure_detail: overrides.failure_detail.unwrap_or(
            ServiceDeclarationFailureDetail::TlsProfileRejected {
                expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
        ),
        member_source: overrides.member_source.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_valid_service_declaration_refusal_params`].
#[derive(Debug, Default)]
pub struct ValidServiceDeclarationRefusalParamsOverrides {
    /// Optional replacement [`ValidServiceDeclarationFailure`].
    pub failure: Option<ValidServiceDeclarationFailure>,
    /// Optional replacement `Option<OpaqueChainMemberSource>`.
    pub member_source: Option<Option<OpaqueChainMemberSource>>,
}

/// Builds valid [`ValidServiceDeclarationRefusalParams`].
#[must_use]
pub fn build_valid_service_declaration_refusal_params(
    overrides: ValidServiceDeclarationRefusalParamsOverrides,
) -> ValidServiceDeclarationRefusalParams {
    ValidServiceDeclarationRefusalParams {
        failure: overrides
            .failure
            .unwrap_or(ValidServiceDeclarationFailure::TlsProfileRejected {
                chain_identifier: ChainIdentifier::Base,
                expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            }),
        member_source: overrides.member_source.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_service_declaration_refusal`].
#[derive(Debug, Default)]
pub struct ServiceDeclarationRefusalOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ServiceDeclarationFailureDetail`].
    pub failure_detail: Option<ServiceDeclarationFailureDetail>,
    /// Optional replacement `Option<OpaqueChainMemberSource>`.
    pub member_source: Option<Option<OpaqueChainMemberSource>>,
}

/// Builds a validated [`ServiceDeclarationRefusal`] across `Base` and `ChainPq`.
#[must_use]
pub fn build_service_declaration_refusal(
    overrides: ServiceDeclarationRefusalOverrides,
) -> ServiceDeclarationRefusal {
    ServiceDeclarationRefusal::try_new(build_service_declaration_refusal_constructor_params(
        ServiceDeclarationRefusalConstructorParamsOverrides {
            chain_identifier: overrides.chain_identifier,
            failure_detail: overrides.failure_detail,
            member_source: overrides.member_source,
        },
    ))
    .expect("built ServiceDeclarationRefusalConstructorParams satisfy pre-fold invariants")
}

/// Optional field overrides for [`build_chain_failure_outcome_record_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainFailureOutcomeRecordConstructorParamsOverrides {
    /// Optional replacement [`SettlementOutcomeEnvelope`] carrying `ObservedServiceSettlement`.
    pub outcome: Option<SettlementOutcomeEnvelope>,
}

/// Builds valid [`ChainFailureOutcomeRecordConstructorParams`].
#[must_use]
pub fn build_chain_failure_outcome_record_constructor_params(
    overrides: ChainFailureOutcomeRecordConstructorParamsOverrides,
) -> ChainFailureOutcomeRecordConstructorParams {
    ChainFailureOutcomeRecordConstructorParams {
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
                payload: Some(SettlementOutcomePayload::ObservedSettlement(
                    build_observed_service_settlement(
                        ObservedServiceSettlementConstructorParamsOverrides::default(),
                    ),
                )),
                ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_chain_failure_outcome_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainFailureOutcomeRecordOverrides {
    /// Optional replacement [`SettlementOutcomeEnvelope`].
    pub outcome: Option<SettlementOutcomeEnvelope>,
}

/// Builds a validated [`ChainFailureOutcomeRecord`].
#[must_use]
pub fn build_chain_failure_outcome_record(
    overrides: ChainFailureOutcomeRecordOverrides,
) -> ChainFailureOutcomeRecord {
    ChainFailureOutcomeRecord::try_new(build_chain_failure_outcome_record_constructor_params(
        ChainFailureOutcomeRecordConstructorParamsOverrides {
            outcome: overrides.outcome,
        },
    ))
    .expect("built ChainFailureOutcomeRecordConstructorParams carry ObservedServiceSettlement")
}

/// Optional field overrides for [`build_chain_mismatched_fingerprints_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainMismatchedFingerprintsConstructorParamsOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement recorded [`InputFingerprint`].
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement presented [`InputFingerprint`].
    pub presented_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`ChainMismatchedFingerprintsConstructorParams`] with distinct fingerprints.
#[must_use]
pub fn build_chain_mismatched_fingerprints_constructor_params(
    overrides: ChainMismatchedFingerprintsConstructorParamsOverrides,
) -> ChainMismatchedFingerprintsConstructorParams {
    ChainMismatchedFingerprintsConstructorParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        recorded_fingerprint: overrides.recorded_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([0xA1_u8; 64]),
                })),
            })
        }),
        presented_fingerprint: overrides.presented_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([0xB2_u8; 64]),
                })),
            })
        }),
    }
}

/// Optional field overrides for [`build_chain_mismatched_fingerprints`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainMismatchedFingerprintsOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement recorded [`InputFingerprint`].
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement presented [`InputFingerprint`].
    pub presented_fingerprint: Option<InputFingerprint>,
}

/// Builds a validated [`ChainMismatchedFingerprints`].
#[must_use]
pub fn build_chain_mismatched_fingerprints(
    overrides: ChainMismatchedFingerprintsOverrides,
) -> ChainMismatchedFingerprints {
    ChainMismatchedFingerprints::try_new(build_chain_mismatched_fingerprints_constructor_params(
        ChainMismatchedFingerprintsConstructorParamsOverrides {
            idempotency_key: overrides.idempotency_key,
            recorded_fingerprint: overrides.recorded_fingerprint,
            presented_fingerprint: overrides.presented_fingerprint,
        },
    ))
    .expect("built ChainMismatchedFingerprintsConstructorParams carry distinct fingerprints")
}

/// Optional field overrides for [`build_chain_verified_scope_rejection_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainVerifiedScopeRejectionConstructorParamsOverrides {
    /// Optional replacement [`ChainAccessScope`].
    pub active_scope: Option<ChainAccessScope>,
    /// Optional replacement [`ChainAccessScopeTarget`].
    pub target: Option<ChainAccessScopeTarget>,
}

/// Builds valid [`ChainVerifiedScopeRejectionConstructorParams`] rejecting `EstimateFeeAndResources`.
#[must_use]
pub fn build_chain_verified_scope_rejection_constructor_params(
    overrides: ChainVerifiedScopeRejectionConstructorParamsOverrides,
) -> ChainVerifiedScopeRejectionConstructorParams {
    let active_scope = overrides.active_scope.unwrap_or_else(|| {
        build_chain_access_scope(ChainAccessScopeOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
            namespace_scope: Some(
                crate::declaration::ChainNamespaceTargetScope::NoAliasNamespaceReads,
            ),
            permits_archive_history_reads: Some(false),
            ..ChainAccessScopeOverrides::default()
        })
    });
    ChainVerifiedScopeRejectionConstructorParams {
        active_scope,
        target: overrides
            .target
            .unwrap_or(ChainAccessScopeTarget::DisallowedOperation(
                ChainOperation::EstimateFeeAndResources,
            )),
    }
}

/// Optional field overrides for [`build_chain_verified_scope_rejection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainVerifiedScopeRejectionOverrides {
    /// Optional replacement [`ChainAccessScope`].
    pub active_scope: Option<ChainAccessScope>,
    /// Optional replacement [`ChainAccessScopeTarget`].
    pub target: Option<ChainAccessScopeTarget>,
}

/// Builds a validated [`ChainVerifiedScopeRejection`].
#[must_use]
pub fn build_chain_verified_scope_rejection(
    overrides: ChainVerifiedScopeRejectionOverrides,
) -> ChainVerifiedScopeRejection {
    ChainVerifiedScopeRejection::try_new(build_chain_verified_scope_rejection_constructor_params(
        ChainVerifiedScopeRejectionConstructorParamsOverrides {
            active_scope: overrides.active_scope,
            target: overrides.target,
        },
    ))
    .expect("built ChainVerifiedScopeRejectionConstructorParams reject target")
}

/// Optional field overrides for [`build_chain_verified_scope_rejection_parts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainVerifiedScopeRejectionPartsOverrides {
    /// Optional replacement [`ChainAccessScope`].
    pub active_scope: Option<ChainAccessScope>,
    /// Optional replacement [`ChainAccessScopeTarget`].
    pub target: Option<ChainAccessScopeTarget>,
}

/// Builds validated [`ChainVerifiedScopeRejectionParts`].
#[must_use]
pub fn build_chain_verified_scope_rejection_parts(
    overrides: ChainVerifiedScopeRejectionPartsOverrides,
) -> ChainVerifiedScopeRejectionParts {
    build_chain_verified_scope_rejection(ChainVerifiedScopeRejectionOverrides {
        active_scope: overrides.active_scope,
        target: overrides.target,
    })
    .into_parts()
}

/// Optional field overrides for [`build_chain_error_constructor_params`].
#[derive(Debug, Default)]
pub struct ChainErrorConstructorParamsOverrides {
    /// Optional replacement [`ChainDisposition`].
    pub disposition: Option<ChainDisposition>,
    /// Optional replacement `Option<ChainIdentifier>`.
    pub member: Option<Option<ChainIdentifier>>,
    /// Optional replacement [`ChainOperation`].
    pub operation: Option<ChainOperation>,
    /// Optional replacement [`ChainCauseInput`].
    pub cause: Option<ChainCauseInput>,
    /// Optional replacement `Option<ChainReadObservationContext>`.
    pub observation_context: Option<Option<ChainReadObservationContext>>,
    /// Optional replacement recovered single-use inputs.
    pub unconsumed_single_use_inputs: Option<Vec<ChainRecoveredSingleUseInput>>,
}

/// Builds valid [`ChainErrorConstructorParams`] across `Base` and `ChainPq`.
#[must_use]
pub fn build_chain_error_constructor_params(
    overrides: ChainErrorConstructorParamsOverrides,
) -> ChainErrorConstructorParams {
    let member = overrides.member.unwrap_or(Some(ChainIdentifier::Base));
    let operation = overrides
        .operation
        .unwrap_or(ChainOperation::EvaluateAuthorization);
    ChainErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ChainDisposition::ValueRefusal),
        member,
        operation,
        cause: overrides.cause.unwrap_or_else(|| {
            ChainCauseInput::RefusalDetail(Box::new(ChainRefusalDetail::ReceiptFormRefusal {
                slot: ChainReceiptSlot::Input(ChainInputSlot::SingleAttemptContext),
                declaration_error: None,
            }))
        }),
        observation_context: overrides.observation_context.unwrap_or(None),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_chain_valid_error_params`].
#[derive(Debug, Default)]
pub struct ChainValidErrorParamsOverrides {
    /// Optional replacement [`ChainValidFailureEnvelope`].
    pub envelope: Option<ChainValidFailureEnvelope>,
    /// Optional replacement `Option<ChainReadObservationContext>`.
    pub observation_context: Option<Option<ChainReadObservationContext>>,
}

/// Builds valid [`ChainValidErrorParams`].
#[must_use]
pub fn build_chain_valid_error_params(
    overrides: ChainValidErrorParamsOverrides,
) -> ChainValidErrorParams {
    ChainValidErrorParams {
        envelope: overrides.envelope.unwrap_or_else(|| {
            ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::PreEffectFailure,
                member: ChainIdentifier::Base,
                operation: ChainOperation::EvaluateAuthorization,
                source: Box::new(build_sample_chain_member_error(
                    SampleChainMemberErrorOverrides::default(),
                )),
                recovered_input: None,
            }
        }),
        observation_context: overrides.observation_context.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_chain_error`].
#[derive(Debug, Default)]
pub struct ChainErrorOverrides {
    /// Optional replacement [`ChainDisposition`].
    pub disposition: Option<ChainDisposition>,
    /// Optional replacement `Option<ChainIdentifier>`.
    pub member: Option<Option<ChainIdentifier>>,
    /// Optional replacement [`ChainOperation`].
    pub operation: Option<ChainOperation>,
    /// Optional replacement [`ChainCauseInput`].
    pub cause: Option<ChainCauseInput>,
    /// Optional replacement `Option<ChainReadObservationContext>`.
    pub observation_context: Option<Option<ChainReadObservationContext>>,
    /// Optional replacement recovered single-use inputs.
    pub unconsumed_single_use_inputs: Option<Vec<ChainRecoveredSingleUseInput>>,
}

/// Builds a validated move-only [`ChainError`] across `Base` and `ChainPq`.
#[must_use]
pub fn build_chain_error(overrides: ChainErrorOverrides) -> ChainError {
    ChainError::try_new(build_chain_error_constructor_params(
        ChainErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            member: overrides.member,
            operation: overrides.operation,
            cause: overrides.cause,
            observation_context: overrides.observation_context,
            unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs,
        },
    ))
    .expect("built ChainErrorConstructorParams satisfy post-admission ChainError invariants")
}

/// Optional field overrides for [`build_chain_error_build_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainErrorBuildErrorOverrides {
    /// Optional replacement [`ChainErrorInvariantViolation`].
    pub violation: Option<ChainErrorInvariantViolation>,
    /// Optional replacement preserved single-use recovery inputs.
    pub unconsumed_single_use_inputs: Option<Vec<ChainRecoveredSingleUseInput>>,
}

/// Builds a move-only [`ChainErrorBuildError`] preserving `unconsumed_single_use_inputs`.
#[must_use]
pub fn build_chain_error_build_error(
    overrides: ChainErrorBuildErrorOverrides,
) -> ChainErrorBuildError {
    ChainErrorBuildError {
        violation: overrides
            .violation
            .unwrap_or(ChainErrorInvariantViolation::MemberSourceRequiresChainIdentifier),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

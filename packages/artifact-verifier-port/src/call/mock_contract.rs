//! Reusable `test-support` contract-case and contract-runner `*Overrides`, `build_*` builders, and standalone contract-runner function mocks for [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::declaration::{
    ArtifactVerifierExecutionContext, ArtifactVerifierExecutionContextConstructorParamsOverrides,
    ArtifactVerifierIdentifier, ArtifactVerifierInput, ArtifactVerifierInputOverrides,
    ArtifactVerifierInputSlot, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    build_artifact_verifier_execution_context, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle,
};

use super::interface::ArtifactVerifierCallDeps;
use super::interface_contract::{
    ArtifactVerifierAcceptedContractCase, ArtifactVerifierConsumerContractDeps,
    ArtifactVerifierConsumerContractFuture, ArtifactVerifierConsumerContractParams,
    ArtifactVerifierConsumerContractPayload, ArtifactVerifierConsumerContractSuccessReturn,
    ArtifactVerifierProducerContractDeps, ArtifactVerifierProducerContractFuture,
    ArtifactVerifierProducerContractParams, ArtifactVerifierProducerContractPayload,
    ArtifactVerifierProducerContractSuccessReturn, ArtifactVerifierUnacceptedFormContractCase,
    ArtifactVerifierValueRefusalContractCase,
};
use super::mock::{
    ArtifactVerifierCallDepsConstructorParamsOverrides, DEFAULT_COHERENT_SIGNER_COMMITMENT_BYTE,
    DEFAULT_COHERENT_SUITE_DIGEST_BYTE, build_artifact_verifier_call_deps,
};

/// Optional field overrides for [`build_artifact_verifier_accepted_contract_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierAcceptedContractCaseOverrides {
    /// Optional replacement [`ArtifactVerifierPlanParams`].
    pub plan_params: Option<ArtifactVerifierPlanParams>,
    /// Optional replacement [`ArtifactVerifierExecutionContext`].
    pub execution_context: Option<ArtifactVerifierExecutionContext>,
    /// Optional replacement move-only [`ArtifactVerifierInput`].
    pub input: Option<ArtifactVerifierInput>,
}

/// Builds a valid move-only [`ArtifactVerifierAcceptedContractCase`] matching the default `Sigstore` Linux profile.
#[must_use]
pub fn build_artifact_verifier_accepted_contract_case(
    overrides: ArtifactVerifierAcceptedContractCaseOverrides,
) -> ArtifactVerifierAcceptedContractCase {
    ArtifactVerifierAcceptedContractCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                compatibility_suite: Some(build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_compatibility_suite_id_view(
                            CompatibilitySuiteIdViewOverrides {
                                bytes: Some(
                                    [DEFAULT_COHERENT_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
                                ),
                            },
                        )),
                    },
                )),
                signer_key_commitment: Some(build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_handshake_key_commitment_view(
                            HandshakeKeyCommitmentViewOverrides {
                                scheme_id: None,
                                commitment: Some(
                                    [DEFAULT_COHERENT_SIGNER_COMMITMENT_BYTE;
                                        BYTES64_IDENTIFIER_BYTES],
                                ),
                            },
                        )),
                    },
                )),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_unaccepted_form_contract_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierUnacceptedFormContractCaseOverrides {
    /// Optional replacement [`ArtifactVerifierPlanParams`].
    pub plan_params: Option<ArtifactVerifierPlanParams>,
    /// Optional replacement [`ArtifactVerifierExecutionContext`].
    pub execution_context: Option<ArtifactVerifierExecutionContext>,
    /// Optional replacement move-only [`ArtifactVerifierInput`].
    pub input: Option<ArtifactVerifierInput>,
    /// Optional replacement expected offending input slot (`Option<Option<...>>` so `Some(None)` overrides to stage-level refusal).
    pub expected_offending_slot: Option<Option<ArtifactVerifierInputSlot>>,
}

/// Builds a valid move-only [`ArtifactVerifierUnacceptedFormContractCase`] defaulting to an `AuthenticodeSignedBinary` bundle sent to a `Sigstore` Linux plan.
#[must_use]
pub fn build_artifact_verifier_unaccepted_form_contract_case(
    overrides: ArtifactVerifierUnacceptedFormContractCaseOverrides,
) -> ArtifactVerifierUnacceptedFormContractCase {
    let input = overrides.input.unwrap_or_else(|| {
        build_artifact_verifier_input(ArtifactVerifierInputOverrides {
            signed_bundle: Some(build_signed_artifact_bundle(
                SignedArtifactBundleConstructorParamsOverrides {
                    form_descriptor: Some(
                        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                    ),
                    view: None,
                },
            )),
            ..Default::default()
        })
    });
    ArtifactVerifierUnacceptedFormContractCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        input,
        expected_offending_slot: overrides
            .expected_offending_slot
            .unwrap_or(Some(ArtifactVerifierInputSlot::SignedBundle)),
    }
}

/// Optional field overrides for [`build_artifact_verifier_value_refusal_contract_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierValueRefusalContractCaseOverrides {
    /// Optional replacement [`ArtifactVerifierPlanParams`].
    pub plan_params: Option<ArtifactVerifierPlanParams>,
    /// Optional replacement [`ArtifactVerifierExecutionContext`].
    pub execution_context: Option<ArtifactVerifierExecutionContext>,
    /// Optional replacement move-only [`ArtifactVerifierInput`].
    pub input: Option<ArtifactVerifierInput>,
}

/// Builds a valid move-only [`ArtifactVerifierValueRefusalContractCase`] defaulting to a stage `max_artifact_bytes` ceiling below the default bundle's `65_536`-byte artifact length.
#[must_use]
pub fn build_artifact_verifier_value_refusal_contract_case(
    overrides: ArtifactVerifierValueRefusalContractCaseOverrides,
) -> ArtifactVerifierValueRefusalContractCase {
    ArtifactVerifierValueRefusalContractCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    max_artifact_bytes: Some(1_024),
                    ..Default::default()
                },
            )
        }),
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                compatibility_suite: Some(build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_compatibility_suite_id_view(
                            CompatibilitySuiteIdViewOverrides {
                                bytes: Some(
                                    [DEFAULT_COHERENT_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
                                ),
                            },
                        )),
                    },
                )),
                signer_key_commitment: Some(build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_handshake_key_commitment_view(
                            HandshakeKeyCommitmentViewOverrides {
                                scheme_id: None,
                                commitment: Some(
                                    [DEFAULT_COHERENT_SIGNER_COMMITMENT_BYTE;
                                        BYTES64_IDENTIFIER_BYTES],
                                ),
                            },
                        )),
                    },
                )),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct ArtifactVerifierProducerContractDepsOverrides {
    /// Optional replacement [`ArtifactVerifierCallDeps`].
    pub call_deps: Option<ArtifactVerifierCallDeps>,
}

/// Builds valid [`ArtifactVerifierProducerContractDeps`] defaulting to empty `call_deps`.
#[must_use]
pub fn build_artifact_verifier_producer_contract_deps(
    overrides: ArtifactVerifierProducerContractDepsOverrides,
) -> ArtifactVerifierProducerContractDeps {
    ArtifactVerifierProducerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierProducerContractParamsOverrides {
    /// Optional replacement target [`ArtifactVerifierIdentifier`].
    pub verifier: Option<ArtifactVerifierIdentifier>,
}

/// Builds valid [`ArtifactVerifierProducerContractParams`] defaulting to `Sigstore`.
#[must_use]
pub fn build_artifact_verifier_producer_contract_params(
    overrides: ArtifactVerifierProducerContractParamsOverrides,
) -> ArtifactVerifierProducerContractParams {
    ArtifactVerifierProducerContractParams {
        verifier: overrides
            .verifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
    }
}

/// Optional field overrides for [`build_artifact_verifier_producer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierProducerContractPayloadOverrides {
    /// Optional replacement accepted-case vector.
    pub cases: Option<Vec<ArtifactVerifierAcceptedContractCase>>,
}

/// Builds valid move-only [`ArtifactVerifierProducerContractPayload`] defaulting to one accepted case.
#[must_use]
pub fn build_artifact_verifier_producer_contract_payload(
    overrides: ArtifactVerifierProducerContractPayloadOverrides,
) -> ArtifactVerifierProducerContractPayload {
    ArtifactVerifierProducerContractPayload {
        cases: overrides.cases.unwrap_or_else(|| {
            vec![build_artifact_verifier_accepted_contract_case(
                ArtifactVerifierAcceptedContractCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierProducerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub verified_case_count: Option<usize>,
    /// Optional replacement committed single-use ticket count.
    pub committed_single_use_ticket_count: Option<usize>,
}

/// Builds valid [`ArtifactVerifierProducerContractSuccessReturn`] defaulting to `(1, 0)`.
#[must_use]
pub fn build_artifact_verifier_producer_contract_success_return(
    overrides: ArtifactVerifierProducerContractSuccessReturnOverrides,
) -> ArtifactVerifierProducerContractSuccessReturn {
    ArtifactVerifierProducerContractSuccessReturn {
        verified_case_count: overrides.verified_case_count.unwrap_or(1),
        committed_single_use_ticket_count: overrides.committed_single_use_ticket_count.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_artifact_verifier_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct ArtifactVerifierConsumerContractDepsOverrides {
    /// Optional replacement [`ArtifactVerifierCallDeps`].
    pub call_deps: Option<ArtifactVerifierCallDeps>,
}

/// Builds valid [`ArtifactVerifierConsumerContractDeps`] defaulting to empty `call_deps`.
#[must_use]
pub fn build_artifact_verifier_consumer_contract_deps(
    overrides: ArtifactVerifierConsumerContractDepsOverrides,
) -> ArtifactVerifierConsumerContractDeps {
    ArtifactVerifierConsumerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierConsumerContractParamsOverrides {
    /// Optional replacement target [`ArtifactVerifierIdentifier`].
    pub verifier: Option<ArtifactVerifierIdentifier>,
}

/// Builds valid [`ArtifactVerifierConsumerContractParams`] defaulting to `Sigstore`.
#[must_use]
pub fn build_artifact_verifier_consumer_contract_params(
    overrides: ArtifactVerifierConsumerContractParamsOverrides,
) -> ArtifactVerifierConsumerContractParams {
    ArtifactVerifierConsumerContractParams {
        verifier: overrides
            .verifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
    }
}

/// Optional field overrides for [`build_artifact_verifier_consumer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierConsumerContractPayloadOverrides {
    /// Optional replacement accepted-case vector.
    pub accepted_cases: Option<Vec<ArtifactVerifierAcceptedContractCase>>,
    /// Optional replacement unaccepted-form case vector.
    pub unaccepted_form_cases: Option<Vec<ArtifactVerifierUnacceptedFormContractCase>>,
    /// Optional replacement boundary-refusal case vector.
    pub boundary_refusal_cases: Option<Vec<ArtifactVerifierValueRefusalContractCase>>,
    /// Optional replacement malformed-or-invalid-value case vector.
    pub malformed_or_invalid_value_cases: Option<Vec<ArtifactVerifierValueRefusalContractCase>>,
}

/// Builds valid move-only [`ArtifactVerifierConsumerContractPayload`] defaulting to one case in each of the four obligation groups.
#[must_use]
pub fn build_artifact_verifier_consumer_contract_payload(
    overrides: ArtifactVerifierConsumerContractPayloadOverrides,
) -> ArtifactVerifierConsumerContractPayload {
    ArtifactVerifierConsumerContractPayload {
        accepted_cases: overrides.accepted_cases.unwrap_or_else(|| {
            vec![build_artifact_verifier_accepted_contract_case(
                ArtifactVerifierAcceptedContractCaseOverrides::default(),
            )]
        }),
        unaccepted_form_cases: overrides.unaccepted_form_cases.unwrap_or_else(|| {
            vec![build_artifact_verifier_unaccepted_form_contract_case(
                ArtifactVerifierUnacceptedFormContractCaseOverrides::default(),
            )]
        }),
        boundary_refusal_cases: overrides.boundary_refusal_cases.unwrap_or_else(|| {
            vec![build_artifact_verifier_value_refusal_contract_case(
                ArtifactVerifierValueRefusalContractCaseOverrides::default(),
            )]
        }),
        malformed_or_invalid_value_cases: overrides
            .malformed_or_invalid_value_cases
            .unwrap_or_else(|| {
                vec![build_artifact_verifier_value_refusal_contract_case(
                    ArtifactVerifierValueRefusalContractCaseOverrides::default(),
                )]
            }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierConsumerContractSuccessReturnOverrides {
    /// Optional replacement accepted case count.
    pub accepted_case_count: Option<usize>,
    /// Optional replacement unaccepted-form case count.
    pub unaccepted_form_case_count: Option<usize>,
    /// Optional replacement boundary-refusal case count.
    pub boundary_refusal_case_count: Option<usize>,
    /// Optional replacement malformed-or-invalid case count.
    pub malformed_or_invalid_case_count: Option<usize>,
    /// Optional replacement recovered single-use ticket count.
    pub recovered_single_use_ticket_count: Option<usize>,
}

/// Builds valid [`ArtifactVerifierConsumerContractSuccessReturn`] defaulting to `(1, 1, 1, 1, 0)`.
#[must_use]
pub fn build_artifact_verifier_consumer_contract_success_return(
    overrides: ArtifactVerifierConsumerContractSuccessReturnOverrides,
) -> ArtifactVerifierConsumerContractSuccessReturn {
    ArtifactVerifierConsumerContractSuccessReturn {
        accepted_case_count: overrides.accepted_case_count.unwrap_or(1),
        unaccepted_form_case_count: overrides.unaccepted_form_case_count.unwrap_or(1),
        boundary_refusal_case_count: overrides.boundary_refusal_case_count.unwrap_or(1),
        malformed_or_invalid_case_count: overrides.malformed_or_invalid_case_count.unwrap_or(1),
        recovered_single_use_ticket_count: overrides.recovered_single_use_ticket_count.unwrap_or(0),
    }
}

/// Standalone function mock implementing [`super::RunArtifactVerifierProducerContractFn`] returning a ready `Send` summary.
pub fn mock_run_artifact_verifier_producer_contract<'a>(
    _deps: &'a ArtifactVerifierProducerContractDeps,
    _params: ArtifactVerifierProducerContractParams,
    _payload: ArtifactVerifierProducerContractPayload,
) -> ArtifactVerifierProducerContractFuture<'a> {
    Box::pin(async {
        Ok(build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides::default(),
        ))
    })
}

/// Standalone function mock implementing [`super::RunArtifactVerifierConsumerContractFn`] returning a ready `Send` summary.
pub fn mock_run_artifact_verifier_consumer_contract<'a>(
    _deps: &'a ArtifactVerifierConsumerContractDeps,
    _params: ArtifactVerifierConsumerContractParams,
    _payload: ArtifactVerifierConsumerContractPayload,
) -> ArtifactVerifierConsumerContractFuture<'a> {
    Box::pin(async {
        Ok(build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides::default(),
        ))
    })
}

//! Reusable `test-support` port-contract runner `*Overrides`, `build_*` builders, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::call::{
    ArtifactVerifierAcceptedContractCase, ArtifactVerifierAcceptedContractCaseOverrides,
    ArtifactVerifierCallDeps, ArtifactVerifierConsumerContractPayload,
    ArtifactVerifierConsumerContractPayloadOverrides,
    ArtifactVerifierConsumerContractSuccessReturn,
    ArtifactVerifierConsumerContractSuccessReturnOverrides,
    ArtifactVerifierUnacceptedFormContractCaseOverrides, ArtifactVerifierValueRefusalContractCase,
    ArtifactVerifierValueRefusalContractCaseOverrides,
    build_artifact_verifier_accepted_contract_case,
    build_artifact_verifier_consumer_contract_payload,
    build_artifact_verifier_consumer_contract_success_return,
    build_artifact_verifier_unaccepted_form_contract_case,
    build_artifact_verifier_value_refusal_contract_case,
};
use crate::declaration::{
    ArtifactVerifierExecutionContext, ArtifactVerifierIdentifier, ArtifactVerifierInput,
    ArtifactVerifierInputSlot, ArtifactVerifierPlanParams, SignedArtifactBundleFormDescriptor,
    SingleUseTicketRequirement,
};

use super::interface::{ArtifactVerifierSubstituteServiceMode, KeyFingerprintTrackingExpectation};
use super::interface_contract::{
    ArtifactVerifierKeyReplayContractCase, ArtifactVerifierPortContractDeps,
    ArtifactVerifierPortContractFuture, ArtifactVerifierPortContractParams,
    ArtifactVerifierPortContractPayload, ArtifactVerifierPortContractSuccessReturn,
    ArtifactVerifierPreEffectFailureContractCase,
};
use super::mock::{
    ArtifactVerifierSubstituteConstructorParamsOverrides, DEFAULT_MINT_SUITE_DIGEST_BYTE,
    MintSignedArtifactParamsOverrides, build_in_memory_artifact_verifier_port_substitute,
};
use super::mock_fixtures::{
    HISTORICAL_SIGNED_AT_MILLIS, HISTORICAL_SIGNER_BYTE, REVOKED_SIGNER_BYTE,
    build_distinct_execution_context, build_minted_input, build_plan_for_verifier,
    build_verification_ticket, build_verifier_call_deps_for_mode, sample_malformed_bundle,
    tamper_signed_bundle_signature,
};

/// Optional field overrides for [`build_artifact_verifier_port_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct ArtifactVerifierPortContractDepsOverrides {
    /// Optional replacement operational [`ArtifactVerifierCallDeps`].
    pub call_deps: Option<ArtifactVerifierCallDeps>,
    /// Optional replacement outer-edge `PreEffectFailure` [`ArtifactVerifierCallDeps`].
    pub pre_effect_failure_call_deps: Option<ArtifactVerifierCallDeps>,
}

/// Builds valid [`ArtifactVerifierPortContractDeps`] registering operational substitutes across `ArtifactVerifierIdentifier::ALL` in `call_deps` and `VerifierRuntimeUnavailable` substitutes across `ArtifactVerifierIdentifier::ALL` in `pre_effect_failure_call_deps`.
#[must_use]
pub fn build_artifact_verifier_port_contract_deps(
    overrides: ArtifactVerifierPortContractDepsOverrides,
) -> ArtifactVerifierPortContractDeps {
    ArtifactVerifierPortContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_verifier_call_deps_for_mode(ArtifactVerifierSubstituteServiceMode::Operational)
        }),
        pre_effect_failure_call_deps: overrides.pre_effect_failure_call_deps.unwrap_or_else(|| {
            build_verifier_call_deps_for_mode(
                ArtifactVerifierSubstituteServiceMode::VerifierRuntimeUnavailable,
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierPortContractParamsOverrides {
    /// Optional replacement target [`ArtifactVerifierIdentifier`].
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement [`KeyFingerprintTrackingExpectation`].
    pub fingerprint_tracking: Option<KeyFingerprintTrackingExpectation>,
}

/// Builds valid [`ArtifactVerifierPortContractParams`] defaulting to `Sigstore` and `TracksSeenExecutionKeys`.
#[must_use]
pub fn build_artifact_verifier_port_contract_params(
    overrides: ArtifactVerifierPortContractParamsOverrides,
) -> ArtifactVerifierPortContractParams {
    ArtifactVerifierPortContractParams {
        verifier: overrides
            .verifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
        fingerprint_tracking: overrides
            .fingerprint_tracking
            .unwrap_or(KeyFingerprintTrackingExpectation::TracksSeenExecutionKeys),
    }
}

/// Optional field overrides for [`build_artifact_verifier_key_replay_contract_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierKeyReplayContractCaseOverrides {
    /// Optional replacement initial accepted call case.
    pub initial_accepted_case: Option<ArtifactVerifierAcceptedContractCase>,
    /// Optional replacement matching replay accepted call case.
    pub matching_replay_case: Option<ArtifactVerifierAcceptedContractCase>,
    /// Optional replacement conflicting-fingerprint refusal case (`Some(None)` overrides to `None`).
    pub conflicting_fingerprint_case: Option<Option<ArtifactVerifierValueRefusalContractCase>>,
}

/// Builds a valid move-only [`ArtifactVerifierKeyReplayContractCase`] with minted authentic `Sigstore` payloads, matching replay execution context, and a conflicting-fingerprint case carrying a `VerificationSecret` ticket.
#[must_use]
pub fn build_artifact_verifier_key_replay_contract_case(
    overrides: ArtifactVerifierKeyReplayContractCaseOverrides,
) -> ArtifactVerifierKeyReplayContractCase {
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let plan = build_plan_for_verifier(
        ArtifactVerifierIdentifier::Sigstore,
        SingleUseTicketRequirement::NotRequired,
        None,
    );
    let conflict_plan = build_plan_for_verifier(
        ArtifactVerifierIdentifier::Sigstore,
        SingleUseTicketRequirement::RequireVerificationSecret,
        None,
    );
    let shared_ctx = build_distinct_execution_context(0x61, 0x62);
    let conflict_ctx = build_distinct_execution_context(0x61, 0x63);
    ArtifactVerifierKeyReplayContractCase {
        initial_accepted_case: overrides.initial_accepted_case.unwrap_or_else(|| {
            build_artifact_verifier_accepted_contract_case(
                ArtifactVerifierAcceptedContractCaseOverrides {
                    plan_params: Some(plan.clone()),
                    execution_context: Some(shared_ctx),
                    input: Some(build_minted_input(
                        &substitute,
                        MintSignedArtifactParamsOverrides::default(),
                        None,
                    )),
                },
            )
        }),
        matching_replay_case: overrides.matching_replay_case.unwrap_or_else(|| {
            build_artifact_verifier_accepted_contract_case(
                ArtifactVerifierAcceptedContractCaseOverrides {
                    plan_params: Some(plan),
                    execution_context: Some(shared_ctx),
                    input: Some(build_minted_input(
                        &substitute,
                        MintSignedArtifactParamsOverrides::default(),
                        None,
                    )),
                },
            )
        }),
        conflicting_fingerprint_case: overrides.conflicting_fingerprint_case.unwrap_or_else(|| {
            Some(build_artifact_verifier_value_refusal_contract_case(
                ArtifactVerifierValueRefusalContractCaseOverrides {
                    plan_params: Some(conflict_plan),
                    execution_context: Some(conflict_ctx),
                    input: Some(build_minted_input(
                        &substitute,
                        MintSignedArtifactParamsOverrides::default(),
                        Some(build_verification_ticket(0x91)),
                    )),
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_pre_effect_failure_contract_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierPreEffectFailureContractCaseOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<ArtifactVerifierPlanParams>,
    /// Optional replacement execution context.
    pub execution_context: Option<ArtifactVerifierExecutionContext>,
    /// Optional replacement move-only input envelope.
    pub input: Option<ArtifactVerifierInput>,
}

/// Builds a valid move-only [`ArtifactVerifierPreEffectFailureContractCase`] with a minted `Sigstore` input carrying a recoverable `VerificationSecret` ticket.
#[must_use]
pub fn build_artifact_verifier_pre_effect_failure_contract_case(
    overrides: ArtifactVerifierPreEffectFailureContractCaseOverrides,
) -> ArtifactVerifierPreEffectFailureContractCase {
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    ArtifactVerifierPreEffectFailureContractCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_plan_for_verifier(
                ArtifactVerifierIdentifier::Sigstore,
                SingleUseTicketRequirement::RequireVerificationSecret,
                None,
            )
        }),
        execution_context: overrides
            .execution_context
            .unwrap_or_else(|| build_distinct_execution_context(0x71, 0x72)),
        input: overrides.input.unwrap_or_else(|| {
            build_minted_input(
                &substitute,
                MintSignedArtifactParamsOverrides::default(),
                Some(build_verification_ticket(0x92)),
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_port_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierPortContractPayloadOverrides {
    /// Optional replacement delegated consumer-contract payload.
    pub consumer_contract: Option<ArtifactVerifierConsumerContractPayload>,
    /// Optional replacement historical rotated-key cases.
    pub historical_rotated_key_cases: Option<Vec<ArtifactVerifierAcceptedContractCase>>,
    /// Optional replacement revoked or expired signer refusal cases.
    pub revoked_or_expired_signer_cases: Option<Vec<ArtifactVerifierValueRefusalContractCase>>,
    /// Optional replacement forged or tampered artifact refusal cases.
    pub forged_or_tampered_artifact_cases: Option<Vec<ArtifactVerifierValueRefusalContractCase>>,
    /// Optional replacement idempotent execution-key replay cases.
    pub idempotent_key_replay_cases: Option<Vec<ArtifactVerifierKeyReplayContractCase>>,
    /// Optional replacement outer-edge `PreEffectFailure` cases.
    pub pre_effect_failure_cases: Option<Vec<ArtifactVerifierPreEffectFailureContractCase>>,
}

/// Builds a complete valid move-only [`ArtifactVerifierPortContractPayload`] passing [`super::run_artifact_verifier_port_contract`] against [`build_artifact_verifier_port_contract_deps`] for `Sigstore` (`TracksSeenExecutionKeys`).
#[must_use]
pub fn build_artifact_verifier_port_contract_payload(
    overrides: ArtifactVerifierPortContractPayloadOverrides,
) -> ArtifactVerifierPortContractPayload {
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let plan_no_ticket = build_plan_for_verifier(
        ArtifactVerifierIdentifier::Sigstore,
        SingleUseTicketRequirement::NotRequired,
        None,
    );
    let plan_with_ticket = build_plan_for_verifier(
        ArtifactVerifierIdentifier::Sigstore,
        SingleUseTicketRequirement::RequireVerificationSecret,
        None,
    );

    let consumer_contract = overrides.consumer_contract.unwrap_or_else(|| {
        let accepted = build_artifact_verifier_accepted_contract_case(
            ArtifactVerifierAcceptedContractCaseOverrides {
                plan_params: Some(plan_with_ticket.clone()),
                execution_context: Some(build_distinct_execution_context(0x11, 0x12)),
                input: Some(build_minted_input(
                    &substitute,
                    MintSignedArtifactParamsOverrides::default(),
                    Some(build_verification_ticket(0x81)),
                )),
            },
        );
        let unaccepted = build_artifact_verifier_unaccepted_form_contract_case(
            ArtifactVerifierUnacceptedFormContractCaseOverrides {
                plan_params: Some(plan_no_ticket.clone()),
                execution_context: Some(build_distinct_execution_context(0x21, 0x22)),
                input: None,
                expected_offending_slot: Some(Some(ArtifactVerifierInputSlot::SignedBundle)),
            },
        );
        let boundary = build_artifact_verifier_value_refusal_contract_case(
            ArtifactVerifierValueRefusalContractCaseOverrides {
                plan_params: Some(build_plan_for_verifier(
                    ArtifactVerifierIdentifier::Sigstore,
                    SingleUseTicketRequirement::RequireVerificationSecret,
                    Some(1_024),
                )),
                execution_context: Some(build_distinct_execution_context(0x31, 0x32)),
                input: Some(build_minted_input(
                    &substitute,
                    MintSignedArtifactParamsOverrides::default(),
                    Some(build_verification_ticket(0x82)),
                )),
            },
        );
        let mut malformed_input = build_minted_input(
            &substitute,
            MintSignedArtifactParamsOverrides::default(),
            Some(build_verification_ticket(0x83)),
        );
        malformed_input.signed_bundle =
            sample_malformed_bundle(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle);
        let malformed = build_artifact_verifier_value_refusal_contract_case(
            ArtifactVerifierValueRefusalContractCaseOverrides {
                plan_params: Some(plan_with_ticket.clone()),
                execution_context: Some(build_distinct_execution_context(0x41, 0x42)),
                input: Some(malformed_input),
            },
        );
        build_artifact_verifier_consumer_contract_payload(
            ArtifactVerifierConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![accepted]),
                unaccepted_form_cases: Some(vec![unaccepted]),
                boundary_refusal_cases: Some(vec![boundary]),
                malformed_or_invalid_value_cases: Some(vec![malformed]),
            },
        )
    });

    let historical_rotated_key_cases =
        overrides.historical_rotated_key_cases.unwrap_or_else(|| {
            vec![build_artifact_verifier_accepted_contract_case(
                ArtifactVerifierAcceptedContractCaseOverrides {
                    plan_params: Some(plan_no_ticket.clone()),
                    execution_context: Some(build_distinct_execution_context(0x51, 0x52)),
                    input: Some(build_minted_input(
                        &substitute,
                        MintSignedArtifactParamsOverrides {
                            signer_key_commitment: Some(
                                [HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                            ),
                            signed_at_unix_millis: Some(HISTORICAL_SIGNED_AT_MILLIS),
                            ..Default::default()
                        },
                        None,
                    )),
                },
            )]
        });

    let revoked_or_expired_signer_cases =
        overrides
            .revoked_or_expired_signer_cases
            .unwrap_or_else(|| {
                vec![build_artifact_verifier_value_refusal_contract_case(
                    ArtifactVerifierValueRefusalContractCaseOverrides {
                        plan_params: Some(plan_with_ticket.clone()),
                        execution_context: Some(build_distinct_execution_context(0x53, 0x54)),
                        input: Some(build_minted_input(
                            &substitute,
                            MintSignedArtifactParamsOverrides {
                                signer_key_commitment: Some(
                                    [REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                ),
                                ..Default::default()
                            },
                            Some(build_verification_ticket(0x84)),
                        )),
                    },
                )]
            });

    let forged_or_tampered_artifact_cases = overrides
        .forged_or_tampered_artifact_cases
        .unwrap_or_else(|| {
            let mut forged_input = build_minted_input(
                &substitute,
                MintSignedArtifactParamsOverrides {
                    compatibility_suite_digest: Some(
                        [DEFAULT_MINT_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
                    ),
                    ..Default::default()
                },
                Some(build_verification_ticket(0x85)),
            );
            forged_input.signed_bundle =
                tamper_signed_bundle_signature(&forged_input.signed_bundle);
            vec![build_artifact_verifier_value_refusal_contract_case(
                ArtifactVerifierValueRefusalContractCaseOverrides {
                    plan_params: Some(plan_with_ticket),
                    execution_context: Some(build_distinct_execution_context(0x55, 0x56)),
                    input: Some(forged_input),
                },
            )]
        });

    let idempotent_key_replay_cases = overrides.idempotent_key_replay_cases.unwrap_or_else(|| {
        vec![build_artifact_verifier_key_replay_contract_case(
            ArtifactVerifierKeyReplayContractCaseOverrides::default(),
        )]
    });

    let pre_effect_failure_cases = overrides.pre_effect_failure_cases.unwrap_or_else(|| {
        vec![build_artifact_verifier_pre_effect_failure_contract_case(
            ArtifactVerifierPreEffectFailureContractCaseOverrides::default(),
        )]
    });

    ArtifactVerifierPortContractPayload {
        consumer_contract,
        historical_rotated_key_cases,
        revoked_or_expired_signer_cases,
        forged_or_tampered_artifact_cases,
        idempotent_key_replay_cases,
        pre_effect_failure_cases,
    }
}

/// Optional field overrides for [`build_artifact_verifier_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierPortContractSuccessReturnOverrides {
    /// Optional replacement delegated consumer-contract summary.
    pub consumer_summary: Option<ArtifactVerifierConsumerContractSuccessReturn>,
    /// Optional replacement historical rotated-key case count.
    pub historical_rotated_key_case_count: Option<usize>,
    /// Optional replacement revoked or expired signer case count.
    pub revoked_or_expired_signer_case_count: Option<usize>,
    /// Optional replacement forged or tampered artifact case count.
    pub forged_or_tampered_artifact_case_count: Option<usize>,
    /// Optional replacement idempotent key replay case count.
    pub idempotent_key_replay_case_count: Option<usize>,
    /// Optional replacement outer-edge `PreEffectFailure` case count.
    pub pre_effect_failure_case_count: Option<usize>,
    /// Optional replacement recovered port single-use ticket count.
    pub recovered_port_single_use_ticket_count: Option<usize>,
}

/// Builds a valid [`ArtifactVerifierPortContractSuccessReturn`].
#[must_use]
pub fn build_artifact_verifier_port_contract_success_return(
    overrides: ArtifactVerifierPortContractSuccessReturnOverrides,
) -> ArtifactVerifierPortContractSuccessReturn {
    ArtifactVerifierPortContractSuccessReturn {
        consumer_summary: overrides.consumer_summary.unwrap_or_else(|| {
            build_artifact_verifier_consumer_contract_success_return(
                ArtifactVerifierConsumerContractSuccessReturnOverrides::default(),
            )
        }),
        historical_rotated_key_case_count: overrides.historical_rotated_key_case_count.unwrap_or(1),
        revoked_or_expired_signer_case_count: overrides
            .revoked_or_expired_signer_case_count
            .unwrap_or(1),
        forged_or_tampered_artifact_case_count: overrides
            .forged_or_tampered_artifact_case_count
            .unwrap_or(1),
        idempotent_key_replay_case_count: overrides.idempotent_key_replay_case_count.unwrap_or(1),
        pre_effect_failure_case_count: overrides.pre_effect_failure_case_count.unwrap_or(1),
        recovered_port_single_use_ticket_count: overrides
            .recovered_port_single_use_ticket_count
            .unwrap_or(4),
    }
}

/// Standalone function mock implementing [`super::RunArtifactVerifierPortContractFn`] returning a ready `Send` summary.
pub fn mock_run_artifact_verifier_port_contract<'a>(
    _deps: &'a ArtifactVerifierPortContractDeps,
    _params: ArtifactVerifierPortContractParams,
    _payload: ArtifactVerifierPortContractPayload,
) -> ArtifactVerifierPortContractFuture<'a> {
    Box::pin(async {
        Ok(build_artifact_verifier_port_contract_success_return(
            ArtifactVerifierPortContractSuccessReturnOverrides::default(),
        ))
    })
}

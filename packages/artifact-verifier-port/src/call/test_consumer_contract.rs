//! Unit tests covering empty-group refusals, producer-obligation delegation, and four-group verification of [`super::run_artifact_verifier_consumer_contract`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    PqKeyCommitmentConstructorParamsOverrides, build_handshake_key_commitment,
    build_handshake_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::{
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundleConstructorParamsOverrides,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleViewOverrides,
    SignerKeyTrustRuleConstructorParamsOverrides, SignerKeyTrustRuleSpec,
    SingleUseTicketRequirement, TrustedSignerKeyIdConstructorParamsOverrides,
    arb_malformed_signed_artifact_bundle, build_artifact_verifier_execution_context,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signed_artifact_bundle, build_signed_artifact_bundle_view, build_signer_key_trust_rule,
    build_trusted_signer_key_id,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{
    ACTIVE_SIGNER_BYTE, ConfigurableTestPort, EXPECTED_SUITE_DIGEST_BYTE, RETIRED_SIGNER_BYTE,
    REVOKED_SIGNER_BYTE, TestPortFault, poll_send_future, sample_from_strategy,
};
use super::{
    ArtifactVerifierAcceptedContractCaseOverrides,
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierConsumerCaseGroup,
    ArtifactVerifierConsumerContractDepsOverrides, ArtifactVerifierConsumerContractError,
    ArtifactVerifierConsumerContractParamsOverrides,
    ArtifactVerifierConsumerContractPayloadOverrides,
    ArtifactVerifierConsumerContractSuccessReturnOverrides, ArtifactVerifierProducerContractError,
    ArtifactVerifierUnacceptedFormContractCaseOverrides,
    ArtifactVerifierValueRefusalContractCaseOverrides, RegisteredArtifactVerifierMemberOverrides,
    RunArtifactVerifierConsumerContractFn, build_artifact_verifier_accepted_contract_case,
    build_artifact_verifier_call_deps, build_artifact_verifier_consumer_contract_deps,
    build_artifact_verifier_consumer_contract_params,
    build_artifact_verifier_consumer_contract_payload,
    build_artifact_verifier_consumer_contract_success_return,
    build_artifact_verifier_unaccepted_form_contract_case,
    build_artifact_verifier_value_refusal_contract_case, build_registered_artifact_verifier_member,
    run_artifact_verifier_consumer_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CONSUMER-CONTRACT-EMPTY-GROUP-OR-PRODUCER-FAILURE
/// Contract: `run_artifact_verifier_consumer_contract` refuses vacuous omission of any of the four case groups with `EmptyCaseGroup` and wraps accepted-case failures in `ProducerObligation`.
/// Arrange: four payloads each omitting one mandatory case group, plus a default four-group payload against an unregistered verifier.
/// Act: execute `run_artifact_verifier_consumer_contract` via `RunArtifactVerifierConsumerContractFn` on all five cases.
/// Assert: each empty group yields `EmptyCaseGroup { group }`, and the unregistered verifier yields `ProducerObligation(UnregisteredVerifier)`.
#[test]
fn consumer_contract_refuses_empty_groups_and_wraps_producer_failures() {
    // Arrange
    let runner_fn: RunArtifactVerifierConsumerContractFn = run_artifact_verifier_consumer_contract;
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let cons_deps = build_artifact_verifier_consumer_contract_deps(
        ArtifactVerifierConsumerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            port,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let params = build_artifact_verifier_consumer_contract_params(
        ArtifactVerifierConsumerContractParamsOverrides::default(),
    );

    // Act
    let empty_errors: Vec<_> = ArtifactVerifierConsumerCaseGroup::ALL
        .into_iter()
        .map(|empty_group| {
            let payload = match empty_group {
                ArtifactVerifierConsumerCaseGroup::Accepted => {
                    build_artifact_verifier_consumer_contract_payload(
                        ArtifactVerifierConsumerContractPayloadOverrides {
                            accepted_cases: Some(Vec::new()),
                            ..Default::default()
                        },
                    )
                }
                ArtifactVerifierConsumerCaseGroup::UnacceptedForm => {
                    build_artifact_verifier_consumer_contract_payload(
                        ArtifactVerifierConsumerContractPayloadOverrides {
                            unaccepted_form_cases: Some(Vec::new()),
                            ..Default::default()
                        },
                    )
                }
                ArtifactVerifierConsumerCaseGroup::BoundaryRefusal => {
                    build_artifact_verifier_consumer_contract_payload(
                        ArtifactVerifierConsumerContractPayloadOverrides {
                            boundary_refusal_cases: Some(Vec::new()),
                            ..Default::default()
                        },
                    )
                }
                ArtifactVerifierConsumerCaseGroup::MalformedOrInvalidValue => {
                    build_artifact_verifier_consumer_contract_payload(
                        ArtifactVerifierConsumerContractPayloadOverrides {
                            malformed_or_invalid_value_cases: Some(Vec::new()),
                            ..Default::default()
                        },
                    )
                }
            };
            let err = poll_send_future(runner_fn(&cons_deps, params.clone(), payload))
                .expect_err("empty group must be refused");
            (empty_group, err)
        })
        .collect();
    let prod_err = poll_send_future(runner_fn(
        &cons_deps,
        build_artifact_verifier_consumer_contract_params(
            ArtifactVerifierConsumerContractParamsOverrides {
                verifier: Some(ArtifactVerifierIdentifier::Authenticode),
            },
        ),
        build_artifact_verifier_consumer_contract_payload(
            ArtifactVerifierConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("unregistered verifier must fail via ProducerObligation");

    // Assert
    for (empty_group, err) in empty_errors {
        assert_eq!(
            err,
            ArtifactVerifierConsumerContractError::EmptyCaseGroup { group: empty_group }
        );
    }
    assert_eq!(
        prod_err,
        ArtifactVerifierConsumerContractError::ProducerObligation(
            ArtifactVerifierProducerContractError::UnregisteredVerifier {
                verifier: ArtifactVerifierIdentifier::Authenticode,
            }
        )
    );
} // consumer_contract_refuses_empty_groups_and_wraps_producer_failures

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CONSUMER-CONTRACT-ALL-OBLIGATIONS-VERIFIED
/// Contract: `run_artifact_verifier_consumer_contract` verifies all four mandatory obligation groups and returns exact group counts alongside exact recovered single-use ticket count.
/// Arrange: conforming `Sigstore` deps and a four-group payload (`2` accepted, `2` unaccepted-form with `1` nonce ticket, `1` boundary refusal with `1` secret ticket, `2` malformed/revoked with `1` secret ticket).
/// Act: invoke `run_artifact_verifier_consumer_contract` and poll to completion.
/// Assert: result equals `Ok(ArtifactVerifierConsumerContractSuccessReturn { accepted_case_count: 2, unaccepted_form_case_count: 2, boundary_refusal_case_count: 1, malformed_or_invalid_case_count: 2, recovered_single_use_ticket_count: 3 })`.
#[test]
fn consumer_contract_verifies_all_four_groups_and_recovers_all_tickets() {
    // Arrange
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let cons_deps = build_artifact_verifier_consumer_contract_deps(
        ArtifactVerifierConsumerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            port,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let secret_ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let nonce_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let payload = build_artifact_verifier_consumer_contract_payload(
        ArtifactVerifierConsumerContractPayloadOverrides {
            accepted_cases: Some(vec![
                build_artifact_verifier_accepted_contract_case(
                    ArtifactVerifierAcceptedContractCaseOverrides {
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                single_use_ticket_policy: Some(
                                    SingleUseTicketRequirement::RequireVerificationSecret,
                                ),
                                ..Default::default()
                            },
                        )),
                        input: Some(build_artifact_verifier_input(
                            ArtifactVerifierInputOverrides {
                                compatibility_suite: Some(build_compatibility_suite_id(
                                    CompatibilitySuiteIdConstructorParamsOverrides {
                                        form_descriptor: None,
                                        view: Some(build_compatibility_suite_id_view(
                                            CompatibilitySuiteIdViewOverrides {
                                                bytes: Some([
                                                    EXPECTED_SUITE_DIGEST_BYTE;
                                                    BYTES64_IDENTIFIER_BYTES
                                                ]),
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
                                                commitment: Some([
                                                    ACTIVE_SIGNER_BYTE;
                                                    BYTES64_IDENTIFIER_BYTES
                                                ]),
                                            },
                                        )),
                                    },
                                )),
                                single_use_ticket: Some(Some(build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_ticket_form),
                                        material: None,
                                    },
                                ))),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ),
                build_artifact_verifier_accepted_contract_case(
                    ArtifactVerifierAcceptedContractCaseOverrides {
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                expected_artifact_role: Some(
                                    NativeArtifactRole::AtomicUpdatePackage,
                                ),
                                rotation_anchor_policy: Some(
                                    RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                                ),
                                trusted_signers: Some(BTreeMap::from([(
                                    build_trusted_signer_key_id(
                                        TrustedSignerKeyIdConstructorParamsOverrides {
                                            key_commitment: Some(
                                                [RETIRED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                            ),
                                            ..Default::default()
                                        },
                                    ),
                                    build_signer_key_trust_rule(
                                        SignerKeyTrustRuleConstructorParamsOverrides {
                                            spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                                                valid_from_unix_millis: 1_700_000_000_000,
                                                retired_at_unix_millis: 1_700_000_015_000,
                                            }),
                                        },
                                    ),
                                )])),
                                ..Default::default()
                            },
                        )),
                        execution_context: Some(build_artifact_verifier_execution_context(
                            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                                idempotency_key: Some(build_stage_idempotency_key(
                                    StageIdempotencyKeyConstructorParamsOverrides {
                                        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        )),
                        input: Some(build_artifact_verifier_input(
                            ArtifactVerifierInputOverrides {
                                signed_bundle: Some(build_signed_artifact_bundle(
                                    SignedArtifactBundleConstructorParamsOverrides {
                                        form_descriptor: None,
                                        view: Some(build_signed_artifact_bundle_view(
                                            SignedArtifactBundleViewOverrides {
                                                artifact_role: Some(
                                                    NativeArtifactRole::AtomicUpdatePackage,
                                                ),
                                                signer_key_commitment: Some(
                                                    [RETIRED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                                ),
                                                ..Default::default()
                                            },
                                        )),
                                    },
                                )),
                                compatibility_suite: Some(build_compatibility_suite_id(
                                    CompatibilitySuiteIdConstructorParamsOverrides {
                                        form_descriptor: None,
                                        view: Some(build_compatibility_suite_id_view(
                                            CompatibilitySuiteIdViewOverrides {
                                                bytes: Some([
                                                    EXPECTED_SUITE_DIGEST_BYTE;
                                                    BYTES64_IDENTIFIER_BYTES
                                                ]),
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
                                                    [RETIRED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                                ),
                                            },
                                        )),
                                    },
                                )),
                                rotation_anchor: Some(Some(build_pq_key_commitment(
                                    PqKeyCommitmentConstructorParamsOverrides::default(),
                                ))),
                                ..Default::default()
                            },
                        )),
                    },
                ),
            ]),
            unaccepted_form_cases: Some(vec![
                build_artifact_verifier_unaccepted_form_contract_case(
                    ArtifactVerifierUnacceptedFormContractCaseOverrides {
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                single_use_ticket_policy: Some(
                                    SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
                                ),
                                ..Default::default()
                            },
                        )),
                        input: Some(build_artifact_verifier_input(
                            ArtifactVerifierInputOverrides {
                                signed_bundle: Some(build_signed_artifact_bundle(
                                    SignedArtifactBundleConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                                        ),
                                        view: None,
                                    },
                                )),
                                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(nonce_ticket_form),
                                        material: None,
                                    },
                                ))),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ),
                build_artifact_verifier_unaccepted_form_contract_case(
                    ArtifactVerifierUnacceptedFormContractCaseOverrides {
                        execution_context: Some(build_artifact_verifier_execution_context(
                            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                                idempotency_key: Some(build_stage_idempotency_key(
                                    StageIdempotencyKeyConstructorParamsOverrides {
                                        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        )),
                        input: Some(build_artifact_verifier_input(
                            ArtifactVerifierInputOverrides::default(),
                        )),
                        expected_offending_slot: Some(None),
                        ..Default::default()
                    },
                ),
            ]),
            boundary_refusal_cases: Some(vec![
                build_artifact_verifier_value_refusal_contract_case(
                    ArtifactVerifierValueRefusalContractCaseOverrides {
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                max_artifact_bytes: Some(1_024),
                                single_use_ticket_policy: Some(
                                    SingleUseTicketRequirement::RequireVerificationSecret,
                                ),
                                ..Default::default()
                            },
                        )),
                        input: Some(build_artifact_verifier_input(
                            ArtifactVerifierInputOverrides {
                                single_use_ticket: Some(Some(build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_ticket_form),
                                        material: None,
                                    },
                                ))),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ),
            ]),
            malformed_or_invalid_value_cases: Some(vec![
                build_artifact_verifier_value_refusal_contract_case(
                    ArtifactVerifierValueRefusalContractCaseOverrides {
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                single_use_ticket_policy: Some(
                                    SingleUseTicketRequirement::RequireVerificationSecret,
                                ),
                                ..Default::default()
                            },
                        )),
                        input: Some(build_artifact_verifier_input(
                            ArtifactVerifierInputOverrides {
                                signed_bundle: Some(sample_from_strategy(
                                    arb_malformed_signed_artifact_bundle(
                                        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                                    ),
                                )),
                                single_use_ticket: Some(Some(build_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_ticket_form),
                                        material: None,
                                    },
                                ))),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ),
                build_artifact_verifier_value_refusal_contract_case(
                    ArtifactVerifierValueRefusalContractCaseOverrides {
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                trusted_signers: Some(BTreeMap::from([
                                    (
                                        build_trusted_signer_key_id(
                                            TrustedSignerKeyIdConstructorParamsOverrides::default(),
                                        ),
                                        build_signer_key_trust_rule(
                                            SignerKeyTrustRuleConstructorParamsOverrides::default(),
                                        ),
                                    ),
                                    (
                                        build_trusted_signer_key_id(
                                            TrustedSignerKeyIdConstructorParamsOverrides {
                                                key_commitment: Some(
                                                    [REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                                ),
                                                ..Default::default()
                                            },
                                        ),
                                        build_signer_key_trust_rule(
                                            SignerKeyTrustRuleConstructorParamsOverrides {
                                                spec: Some(SignerKeyTrustRuleSpec::Revoked {
                                                    revoked_at_unix_millis: 1_700_000_005_000,
                                                }),
                                            },
                                        ),
                                    ),
                                ])),
                                ..Default::default()
                            },
                        )),
                        input: Some(build_artifact_verifier_input(
                            ArtifactVerifierInputOverrides {
                                signed_bundle: Some(build_signed_artifact_bundle(
                                    SignedArtifactBundleConstructorParamsOverrides {
                                        form_descriptor: None,
                                        view: Some(build_signed_artifact_bundle_view(
                                            SignedArtifactBundleViewOverrides {
                                                signer_key_commitment: Some(
                                                    [REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                                ),
                                                ..Default::default()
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
                                                    [REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                                ),
                                            },
                                        )),
                                    },
                                )),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                ),
            ]),
        },
    );

    // Act
    let summary = poll_send_future(run_artifact_verifier_consumer_contract(
        &cons_deps,
        build_artifact_verifier_consumer_contract_params(
            ArtifactVerifierConsumerContractParamsOverrides::default(),
        ),
        payload,
    ))
    .expect("conforming consumer must pass all four obligation groups");

    // Assert
    assert_eq!(
        summary,
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides {
                accepted_case_count: Some(2),
                unaccepted_form_case_count: Some(2),
                boundary_refusal_case_count: Some(1),
                malformed_or_invalid_case_count: Some(2),
                recovered_single_use_ticket_count: Some(3),
            },
        )
    );
} // consumer_contract_verifies_all_four_groups_and_recovers_all_tickets

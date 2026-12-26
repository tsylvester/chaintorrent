//! Unit tests covering pre-call invalid arrangements and multi-case accepted verification of [`super::run_artifact_verifier_producer_contract`].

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
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParamsOverrides,
    CompatibilitySuiteIdViewOverrides, arb_malformed_compatibility_suite_id,
    build_compatibility_suite_id, build_compatibility_suite_id_receipt_params,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentReceiptParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParamsOverrides, arb_malformed_handshake_key_commitment,
    arb_malformed_pq_key_commitment, build_handshake_key_commitment,
    build_handshake_key_commitment_receipt_params, build_handshake_key_commitment_view,
    build_pq_key_commitment, build_pq_key_commitment_receipt_params,
};

use crate::acceptance::{
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, build_artifact_verifier_composition_refusal,
};
use crate::declaration::{
    ArtifactProvenanceBundleReceiptParamsOverrides, ArtifactProvenanceFormDescriptor,
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundleConstructorParamsOverrides,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParamsOverrides,
    SignedArtifactBundleViewOverrides, SignerKeyTrustRuleConstructorParamsOverrides,
    SignerKeyTrustRuleSpec, SingleUseTicketRequirement,
    TrustedSignerKeyIdConstructorParamsOverrides, arb_malformed_artifact_provenance_bundle,
    arb_malformed_signed_artifact_bundle, build_artifact_provenance_bundle_receipt_params,
    build_artifact_verifier_execution_context, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle,
    build_signed_artifact_bundle_receipt_params, build_signed_artifact_bundle_view,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{
    ACTIVE_SIGNER_BYTE, ConfigurableTestPort, EXPECTED_SUITE_DIGEST_BYTE, RETIRED_SIGNER_BYTE,
    TestPortFault, poll_send_future, sample_from_strategy,
};
use super::{
    ArtifactVerifierAcceptedContractCaseOverrides,
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierInputDecodeFailure,
    ArtifactVerifierProducerContractDepsOverrides, ArtifactVerifierProducerContractError,
    ArtifactVerifierProducerContractParamsOverrides,
    ArtifactVerifierProducerContractPayloadOverrides,
    ArtifactVerifierProducerContractSuccessReturnOverrides,
    RegisteredArtifactVerifierMemberOverrides, build_artifact_verifier_accepted_contract_case,
    build_artifact_verifier_call_deps, build_artifact_verifier_producer_contract_deps,
    build_artifact_verifier_producer_contract_params,
    build_artifact_verifier_producer_contract_payload,
    build_artifact_verifier_producer_contract_success_return,
    build_registered_artifact_verifier_member, run_artifact_verifier_producer_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PRODUCER-CONTRACT-CASE-ARRANGEMENT-INVALID
/// Contract: `run_artifact_verifier_producer_contract` halts ahead of `call_artifact_verifier` on acceptance refusal and on malformed pre-call input receipts across every product slot.
/// Arrange: `Sigstore` deps paired with an acceptance-rejected case (`SagaCompensation`) and five cases each corrupting one required or optional input product via its `arb_malformed_*` generator.
/// Act: execute `run_artifact_verifier_producer_contract` on each invalid arrangement.
/// Assert: port call count remains `0` across every run, returning the exact whole `CaseRejectedByAcceptance` or `InvalidAcceptedInput` error at `case_index == 0`.
#[test]
fn producer_contract_rejects_invalid_case_arrangement_before_calling_port() {
    // Arrange
    let port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let port_dyn: Arc<dyn IArtifactVerifierPort> = Arc::<ConfigurableTestPort>::clone(&port);
    let prod_deps = build_artifact_verifier_producer_contract_deps(
        ArtifactVerifierProducerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            port_dyn,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let params = build_artifact_verifier_producer_contract_params(
        ArtifactVerifierProducerContractParamsOverrides::default(),
    );

    let bad_scope_case = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            execution_context: Some(build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides {
                    idempotency_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let malformed_bundle = sample_from_strategy(arb_malformed_signed_artifact_bundle(
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
    ));
    let expected_bundle_err = malformed_bundle
        .decode_receipt(build_signed_artifact_bundle_receipt_params(
            SignedArtifactBundleReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed bundle fails decode_receipt");
    let bad_bundle = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(malformed_bundle),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let malformed_prov = sample_from_strategy(arb_malformed_artifact_provenance_bundle(
        ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
    ));
    let expected_prov_err = malformed_prov
        .decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed provenance fails decode_receipt");
    let bad_prov = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    provenance_bundle: Some(malformed_prov),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let malformed_suite = sample_from_strategy(arb_malformed_compatibility_suite_id(
        CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
    ));
    let expected_suite_err = malformed_suite
        .decode_receipt(build_compatibility_suite_id_receipt_params(
            CompatibilitySuiteIdReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed suite fails decode_receipt");
    let bad_suite = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    compatibility_suite: Some(malformed_suite),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let malformed_signer = sample_from_strategy(arb_malformed_handshake_key_commitment(
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
    ));
    let expected_signer_err = malformed_signer
        .decode_receipt(build_handshake_key_commitment_receipt_params(
            HandshakeKeyCommitmentReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed signer fails decode_receipt");
    let bad_signer = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signer_key_commitment: Some(malformed_signer),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let malformed_anchor = sample_from_strategy(arb_malformed_pq_key_commitment(
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    ));
    let expected_anchor_err = malformed_anchor
        .decode_receipt(build_pq_key_commitment_receipt_params(
            PqKeyCommitmentReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed anchor fails decode_receipt");
    let bad_anchor = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    rotation_anchor_policy: Some(
                        RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                    ),
                    ..Default::default()
                },
            )),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    rotation_anchor: Some(Some(malformed_anchor)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let scope_err = poll_send_future(run_artifact_verifier_producer_contract(
        &prod_deps,
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides {
                cases: Some(vec![bad_scope_case]),
            },
        ),
    ))
    .expect_err("bad scope refused");
    let bundle_err = poll_send_future(run_artifact_verifier_producer_contract(
        &prod_deps,
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides {
                cases: Some(vec![bad_bundle]),
            },
        ),
    ))
    .expect_err("malformed bundle refused");
    let prov_err = poll_send_future(run_artifact_verifier_producer_contract(
        &prod_deps,
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides {
                cases: Some(vec![bad_prov]),
            },
        ),
    ))
    .expect_err("malformed provenance refused");
    let suite_err = poll_send_future(run_artifact_verifier_producer_contract(
        &prod_deps,
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides {
                cases: Some(vec![bad_suite]),
            },
        ),
    ))
    .expect_err("malformed suite refused");
    let signer_err = poll_send_future(run_artifact_verifier_producer_contract(
        &prod_deps,
        params.clone(),
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides {
                cases: Some(vec![bad_signer]),
            },
        ),
    ))
    .expect_err("malformed signer refused");
    let anchor_err = poll_send_future(run_artifact_verifier_producer_contract(
        &prod_deps,
        params,
        build_artifact_verifier_producer_contract_payload(
            ArtifactVerifierProducerContractPayloadOverrides {
                cases: Some(vec![bad_anchor]),
            },
        ),
    ))
    .expect_err("malformed anchor refused");

    // Assert
    assert_eq!(port.call_count(), 0);
    assert_eq!(
        scope_err,
        ArtifactVerifierProducerContractError::CaseRejectedByAcceptance {
            case_index: 0,
            refusal: build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                            execution_scope: IdempotencyScopeKind::SagaCompensation,
                        },
                    ),
                },
            ),
        }
    );
    assert_eq!(
        bundle_err,
        ArtifactVerifierProducerContractError::InvalidAcceptedInput {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::SignedBundle(expected_bundle_err),
        }
    );
    assert_eq!(
        prov_err,
        ArtifactVerifierProducerContractError::InvalidAcceptedInput {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::ProvenanceBundle(expected_prov_err),
        }
    );
    assert_eq!(
        suite_err,
        ArtifactVerifierProducerContractError::InvalidAcceptedInput {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::CompatibilitySuite(expected_suite_err),
        }
    );
    assert_eq!(
        signer_err,
        ArtifactVerifierProducerContractError::InvalidAcceptedInput {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::SignerKeyCommitment(expected_signer_err),
        }
    );
    assert_eq!(
        anchor_err,
        ArtifactVerifierProducerContractError::InvalidAcceptedInput {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::RotationAnchor(expected_anchor_err),
        }
    );
} // producer_contract_rejects_invalid_case_arrangement_before_calling_port

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PRODUCER-CONTRACT-ALL-CASES-VERIFIED
/// Contract: `run_artifact_verifier_producer_contract` verifies multi-case accepted batches across `Active` and `RetiredHistorical` signers, optional `PqKeyCommitment` anchors, and both `VerificationSecret` and `PresenceConfirmationNonce` tickets, returning exact verified and committed counts.
/// Arrange: conforming `Sigstore` deps and three accepted cases (Active without ticket, RetiredHistorical with `PqKeyCommitment` and `VerificationSecret`, Active `AtomicUpdatePackage` with `PresenceConfirmationNonce`).
/// Act: invoke `run_artifact_verifier_producer_contract` and poll to completion.
/// Assert: port call count is `3` and result equals `Ok(ArtifactVerifierProducerContractSuccessReturn { verified_case_count: 3, committed_single_use_ticket_count: 2 })`.
#[test]
fn producer_contract_verifies_active_retired_anchor_and_ticket_cases() {
    // Arrange
    let port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let port_dyn: Arc<dyn IArtifactVerifierPort> = Arc::<ConfigurableTestPort>::clone(&port);
    let deps = build_artifact_verifier_producer_contract_deps(
        ArtifactVerifierProducerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            port_dyn,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let retired_case = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    expected_artifact_role: Some(NativeArtifactRole::SystemInstaller),
                    rotation_anchor_policy: Some(
                        RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                    ),
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    trusted_signers: Some(BTreeMap::from([(
                        build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                            key_commitment: Some([RETIRED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        }),
                        build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                            spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                                valid_from_unix_millis: 1_700_000_000_000,
                                retired_at_unix_millis: 1_700_000_015_000,
                            }),
                        }),
                    )])),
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
                                    artifact_role: Some(NativeArtifactRole::SystemInstaller),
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
                                    bytes: Some(
                                        [EXPECTED_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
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
                                        [RETIRED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                    ),
                                },
                            )),
                        },
                    )),
                    rotation_anchor: Some(Some(build_pq_key_commitment(
                        PqKeyCommitmentConstructorParamsOverrides::default(),
                    ))),
                    single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::VerificationSecret {
                                    declared_byte_length: 16,
                                },
                            }),
                            material: None,
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let upgrade_case = build_artifact_verifier_accepted_contract_case(
        ArtifactVerifierAcceptedContractCaseOverrides {
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    expected_artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                    rotation_anchor_policy: Some(
                        RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                    ),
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
                            form_descriptor: None,
                            view: Some(build_signed_artifact_bundle_view(
                                SignedArtifactBundleViewOverrides {
                                    artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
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
                                    bytes: Some(
                                        [EXPECTED_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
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
                                        [ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                    ),
                                },
                            )),
                        },
                    )),
                    rotation_anchor: Some(Some(build_pq_key_commitment(
                        PqKeyCommitmentConstructorParamsOverrides::default(),
                    ))),
                    single_use_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                                material_kind:
                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                declared_byte_length: 16,
                            }),
                            material: None,
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let payload = build_artifact_verifier_producer_contract_payload(
        ArtifactVerifierProducerContractPayloadOverrides {
            cases: Some(vec![
                build_artifact_verifier_accepted_contract_case(
                    ArtifactVerifierAcceptedContractCaseOverrides::default(),
                ),
                retired_case,
                upgrade_case,
            ]),
        },
    );

    // Act
    let summary = poll_send_future(run_artifact_verifier_producer_contract(
        &deps,
        build_artifact_verifier_producer_contract_params(
            ArtifactVerifierProducerContractParamsOverrides::default(),
        ),
        payload,
    ))
    .expect("conforming producer must pass all accepted cases");

    // Assert
    assert_eq!(port.call_count(), 3);
    assert_eq!(
        summary,
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides {
                verified_case_count: Some(3),
                committed_single_use_ticket_count: Some(2),
            },
        )
    );
} // producer_contract_verifies_active_retired_anchor_and_ticket_cases

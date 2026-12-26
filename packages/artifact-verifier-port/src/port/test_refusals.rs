//! Unit tests for tampered-digest and pre-parse size-ceiling refusals (`SI-04`), opaque member-source reference downcasting, and unconsumed `SingleUseWrapper` move recovery across [`super::IArtifactVerifierPort`] (`SI-04`, `S30`).

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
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
    ArtifactProvenanceBundleConstructorParamsOverrides, ArtifactProvenanceBundleViewOverrides,
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleViewOverrides,
    SingleUseTicketRequirement, build_artifact_provenance_bundle,
    build_artifact_provenance_bundle_view, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle,
    build_signed_artifact_bundle_view,
};
use crate::error::{
    ArtifactVerifierErrorCause, ArtifactVerifierErrorConstructorParamsOverrides,
    build_artifact_verifier_error,
};

use super::test_harness::{
    ACTIVE_SIGNER_COMMITMENT, BuiltMemberRefusalAssertion, EXPECTED_SUITE_DIGEST,
    PolicyEnforcingTestPort, TestAdapterMemberError, TestMemberFailureReason,
    VERIFICATION_SECRET_16_FORM, VERIFICATION_TICKET_16_FORM, assert_member_value_refusal,
};
use super::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    IArtifactVerifierPort, build_artifact_verifier_port_params,
    build_artifact_verifier_port_payload,
};

/// Covers: SI-04@v2, S30@v2
/// Contract: tampered bundle/suite digests and exceeded artifact, signature-bundle, or provenance byte ceilings are refused fail-closed with ValueRefusal, downcastable opaque member source, FetchAuthenticCompatibleArtifact recovery action, and exact unconsumed SingleUseWrapper recovery.
/// Arrange: a Box<dyn IArtifactVerifierPort> with tight byte ceilings (artifact 65_536, signature 64, provenance 64) and a five-case table covering tampered bundle_digest, tampered compatibility_suite_digest, oversized artifact_byte_length, oversized signature_bundle_bytes, and oversized provenance_payload_bytes.
/// Act: invoke verify_artifact for each case through assert_member_value_refusal, checking outer error equality, recovery_action, opaque member-source downcasting, and unconsumed SingleUseWrapper extraction.
/// Assert: each case equals its whole expected ArtifactVerifierError, reports FetchAuthenticCompatibleArtifact, downcasts to its expected TestAdapterMemberError, and splits out the exact unconsumed ticket by value.
#[test]
fn tampered_digest_and_size_ceiling_refusals_fail_closed_and_recover_ticket() {
    // Arrange
    let port: Box<dyn IArtifactVerifierPort> = Box::new(PolicyEnforcingTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
    ));
    let params = build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                max_artifact_bytes: Some(65_536),
                max_signature_bundle_bytes: Some(64),
                max_provenance_payload_bytes: Some(64),
                ..Default::default()
            },
        )),
    });
    let cases = [
        (
            "tampered_bundle_digest",
            None,
            Some(build_artifact_provenance_bundle(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            bundle_digest: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            )),
            0xB1_u8,
            TestMemberFailureReason::BundleDigestTampered,
        ),
        (
            "tampered_suite_digest",
            None,
            Some(build_artifact_provenance_bundle(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            compatibility_suite_digest: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            )),
            0xB2_u8,
            TestMemberFailureReason::CompatibilitySuiteDigestTampered,
        ),
        (
            "artifact_exceeds_ceiling",
            Some(build_signed_artifact_bundle(
                SignedArtifactBundleConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            artifact_byte_length: Some(65_537),
                            ..Default::default()
                        },
                    )),
                },
            )),
            None,
            0xB3_u8,
            TestMemberFailureReason::ArtifactExceedsCeiling,
        ),
        (
            "signature_bundle_exceeds_ceiling",
            Some(build_signed_artifact_bundle(
                SignedArtifactBundleConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            signature_bundle_bytes: Some(vec![0xAA_u8; 65]),
                            ..Default::default()
                        },
                    )),
                },
            )),
            None,
            0xB4_u8,
            TestMemberFailureReason::SignatureBundleExceedsCeiling,
        ),
        (
            "provenance_exceeds_ceiling",
            None,
            Some(build_artifact_provenance_bundle(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            provenance_payload_bytes: Some(vec![0xBB_u8; 65]),
                            ..Default::default()
                        },
                    )),
                },
            )),
            0xB5_u8,
            TestMemberFailureReason::ProvenanceExceedsCeiling,
        ),
    ];

    // Act
    let assertions: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, signed_bundle, provenance_bundle, ticket_byte, expected_reason)| {
                let expected_member = TestAdapterMemberError {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    reason: expected_reason,
                };
                BuiltMemberRefusalAssertion {
                    case_name,
                    params: params.clone(),
                    payload: build_artifact_verifier_port_payload(
                        ArtifactVerifierPortPayloadOverrides {
                            execution_context: None,
                            input: Some(build_artifact_verifier_input(
                                ArtifactVerifierInputOverrides {
                                    signed_bundle,
                                    provenance_bundle,
                                    compatibility_suite: Some(build_compatibility_suite_id(
                                        CompatibilitySuiteIdConstructorParamsOverrides {
                                            form_descriptor: None,
                                            view: Some(build_compatibility_suite_id_view(
                                                CompatibilitySuiteIdViewOverrides {
                                                    bytes: Some(EXPECTED_SUITE_DIGEST),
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
                                                    commitment: Some(ACTIVE_SIGNER_COMMITMENT),
                                                },
                                            )),
                                        },
                                    )),
                                    single_use_ticket: Some(Some(build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                            material: Some(SingleUseMaterial::Secret(
                                                build_secret_wrapper(
                                                    SecretWrapperConstructorParamsOverrides {
                                                        form_descriptor: Some(
                                                            VERIFICATION_SECRET_16_FORM,
                                                        ),
                                                        secret_bytes: Some(vec![ticket_byte; 16]),
                                                    },
                                                ),
                                            )),
                                        },
                                    ))),
                                    ..Default::default()
                                },
                            )),
                        },
                    ),
                    expected_error: build_artifact_verifier_error(
                        ArtifactVerifierErrorConstructorParamsOverrides {
                            disposition: None,
                            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                                verifier: ArtifactVerifierIdentifier::Sigstore,
                                source: Box::new(expected_member),
                            }),
                            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                                secret_bytes: Some(vec![ticket_byte; 16]),
                                            },
                                        ),
                                    )),
                                },
                            ))),
                        },
                    ),
                    expected_member,
                    expected_recovered_ticket: build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                    secret_bytes: Some(vec![ticket_byte; 16]),
                                },
                            ))),
                        },
                    ),
                }
            },
        )
        .collect();

    // Assert
    for assertion in assertions {
        assert_member_value_refusal(port.as_ref(), assertion);
    }
} // tampered_digest_and_size_ceiling_refusals_fail_closed_and_recover_ticket

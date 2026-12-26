//! Unit tests for `IArtifactVerifierPort::verify_artifact` slot receipt decoding and stage byte-ceiling refusals.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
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

use crate::call::ArtifactVerifierInputDecodeFailure;
use crate::declaration::{
    ArtifactProvenanceBundleReceiptParamsOverrides, ArtifactProvenanceFormDescriptor,
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    SignedArtifactBundleReceiptParamsOverrides, SingleUseTicketRequirement,
    arb_malformed_artifact_provenance_bundle, arb_malformed_signed_artifact_bundle,
    build_artifact_provenance_bundle_receipt_params, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle_receipt_params,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    build_artifact_verifier_error,
};
use crate::port::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    build_artifact_verifier_port_params, build_artifact_verifier_port_payload,
};

use super::test::{
    ACTIVE_SIGNER_BYTE, DEFAULT_SUITE_BYTE, VerifyMemberRefusalCheck, assert_verify_member_refusal,
    sample_from_strategy,
};
use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    MintSignedArtifactParamsOverrides, build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-VERIFY-RECEIPT-DECODE-VALUE-REFUSAL@v4
/// Contract: verify_artifact rejects malformed canonical encodings on required slots ahead of signature evaluation with ValueRefusal, exact SlotReceiptDecode member source, and unconsumed ticket.
/// Arrange: operational Sigstore substitute and two payloads replacing signed_bundle and provenance_bundle with deterministic malformed samples plus tickets.
/// Act: invoke verify_artifact on both malformed payloads.
/// Assert: both return exact whole ValueRefusal errors carrying exact downcastable SlotReceiptDecode(SignedBundle/ProvenanceBundle) and recover intact tickets by value.
#[test]
fn verify_artifact_refuses_malformed_slot_encodings_with_value_refusal() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let minted = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("mint succeeds");
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let signer = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        view: Some(build_handshake_key_commitment_view(
            HandshakeKeyCommitmentViewOverrides {
                commitment: Some([ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let malformed_bundle = sample_from_strategy(arb_malformed_signed_artifact_bundle(
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
    ));
    let expected_bundle_decode_err = malformed_bundle
        .decode_receipt(build_signed_artifact_bundle_receipt_params(
            SignedArtifactBundleReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed bundle fails decode_receipt");
    let malformed_prov = sample_from_strategy(arb_malformed_artifact_provenance_bundle(
        ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
    ));
    let expected_prov_decode_err = malformed_prov
        .decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed provenance fails decode_receipt");

    // Act & Assert
    for (case_name, input, reason, ticket_bytes) in [
        (
            "malformed_signed_bundle",
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                signed_bundle: Some(malformed_bundle),
                provenance_bundle: Some(minted.provenance_bundle),
                compatibility_suite: Some(suite.clone()),
                signer_key_commitment: Some(signer.clone()),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"BAD_BUNDLE_TK_05".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierSubstituteMemberReason::SlotReceiptDecode(
                ArtifactVerifierInputDecodeFailure::SignedBundle(expected_bundle_decode_err),
            ),
            *b"BAD_BUNDLE_TK_05",
        ),
        (
            "malformed_provenance_bundle",
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                signed_bundle: Some(minted.signed_bundle),
                provenance_bundle: Some(malformed_prov),
                compatibility_suite: Some(suite),
                signer_key_commitment: Some(signer),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"BAD_PROVEN_TK_06".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierSubstituteMemberReason::SlotReceiptDecode(
                ArtifactVerifierInputDecodeFailure::ProvenanceBundle(expected_prov_decode_err),
            ),
            *b"BAD_PROVEN_TK_06",
        ),
    ] {
        let expected_member_error = build_artifact_verifier_substitute_member_error(
            ArtifactVerifierSubstituteMemberErrorParamsOverrides {
                reason: Some(reason),
                ..Default::default()
            },
        );
        assert_verify_member_refusal(VerifyMemberRefusalCheck {
            case_name,
            port: &substitute,
            params: build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        single_use_ticket_policy: Some(
                            SingleUseTicketRequirement::RequireVerificationSecret,
                        ),
                        ..Default::default()
                    },
                )),
            }),
            payload: build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                input: Some(input),
                ..Default::default()
            }),
            expected_error: build_artifact_verifier_error(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                    cause: Some(ArtifactVerifierErrorCause::MemberSource {
                        verifier: ArtifactVerifierIdentifier::Sigstore,
                        source: Box::new(expected_member_error.clone()),
                    }),
                    unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ticket_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(ticket_bytes.to_vec()),
                                },
                            ))),
                        },
                    ))),
                },
            ),
            expected_recovery: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
            expected_member_error,
            expected_ticket: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(ticket_bytes.to_vec()),
                    },
                ))),
            }),
        });
    }
} // verify_artifact_refuses_malformed_slot_encodings_with_value_refusal

/// Covers: SI-04@v3, BRANCH-VERIFY-STAGE-BYTE-CEILING-REFUSED@v4
/// Contract: verify_artifact enforces stage max_artifact_bytes, max_signature_bundle_bytes, and max_provenance_payload_bytes ceilings ahead of cryptographic evaluation with ValueRefusal and unconsumed ticket.
/// Arrange: operational substitute and three plans tightening max_artifact_bytes, max_signature_bundle_bytes, and max_provenance_payload_bytes below the minted fixture widths.
/// Act: invoke verify_artifact for each ceiling violation.
/// Assert: returns exact whole ValueRefusal errors with downcastable ArtifactBytesExceedPlanCeiling, SignatureBundleBytesExceedPlanCeiling, and ProvenancePayloadBytesExceedPlanCeiling reasons and intact tickets extracted by value.
#[test]
fn verify_artifact_enforces_stage_byte_ceilings_ahead_of_seal_evaluation() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let minted = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("mint succeeds");
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let signer = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        view: Some(build_handshake_key_commitment_view(
            HandshakeKeyCommitmentViewOverrides {
                commitment: Some([ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act & Assert
    for (case_name, plan_params, reason, ticket_bytes) in [
        (
            "max_artifact_bytes",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    max_artifact_bytes: Some(1_024),
                    ..Default::default()
                },
            ),
            ArtifactVerifierSubstituteMemberReason::ArtifactBytesExceedPlanCeiling {
                max_artifact_bytes: 1_024,
                actual_artifact_bytes: 65_536,
            },
            *b"CEILING_ART_0001",
        ),
        (
            "max_signature_bundle_bytes",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    max_signature_bundle_bytes: Some(32),
                    ..Default::default()
                },
            ),
            ArtifactVerifierSubstituteMemberReason::SignatureBundleBytesExceedPlanCeiling {
                max_signature_bundle_bytes: 32,
                actual_signature_bundle_bytes: 64,
            },
            *b"CEILING_SIG_0002",
        ),
        (
            "max_provenance_payload_bytes",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    max_provenance_payload_bytes: Some(16),
                    ..Default::default()
                },
            ),
            ArtifactVerifierSubstituteMemberReason::ProvenancePayloadBytesExceedPlanCeiling {
                max_provenance_payload_bytes: 16,
                actual_provenance_payload_bytes: 48,
            },
            *b"CEILING_PRV_0003",
        ),
    ] {
        let expected_member_error = build_artifact_verifier_substitute_member_error(
            ArtifactVerifierSubstituteMemberErrorParamsOverrides {
                reason: Some(reason),
                ..Default::default()
            },
        );
        assert_verify_member_refusal(VerifyMemberRefusalCheck {
            case_name,
            port: &substitute,
            params: build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
                plan_params: Some(plan_params),
            }),
            payload: build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(minted.signed_bundle.clone()),
                        provenance_bundle: Some(minted.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(signer.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(ticket_bytes.to_vec()),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            expected_error: build_artifact_verifier_error(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                    cause: Some(ArtifactVerifierErrorCause::MemberSource {
                        verifier: ArtifactVerifierIdentifier::Sigstore,
                        source: Box::new(expected_member_error.clone()),
                    }),
                    unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ticket_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(ticket_bytes.to_vec()),
                                },
                            ))),
                        },
                    ))),
                },
            ),
            expected_recovery: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
            expected_member_error,
            expected_ticket: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(ticket_bytes.to_vec()),
                    },
                ))),
            }),
        });
    }
} // verify_artifact_enforces_stage_byte_ceilings_ahead_of_seal_evaluation

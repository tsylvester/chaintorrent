//! Unit tests for `IArtifactVerifierPort::verify_artifact` constant-time `KMAC256` signature/provenance forgery refusal and seal-evaluation error mapping.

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

use crate::declaration::{
    ArtifactProvenanceBundleConstructorParamsOverrides,
    ArtifactProvenanceBundleReceiptParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleReceiptParamsOverrides,
    SingleUseTicketRequirement, build_artifact_provenance_bundle,
    build_artifact_provenance_bundle_receipt_params, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle,
    build_signed_artifact_bundle_receipt_params,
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
};
use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides, ArtifactVerifierSubstituteError,
    ArtifactVerifierSubstituteMemberError, ArtifactVerifierSubstituteMemberErrorParamsOverrides,
    ArtifactVerifierSubstituteMemberReason, MintSignedArtifactParamsOverrides,
    build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, S30@v3, BRANCH-VERIFY-FORGED-SIGNATURE-OR-PROVENANCE-REFUSED@v4
/// Contract: verify_artifact refuses forged signature bytes, forged provenance payload bytes, forged 512-bit provenance seals, and tampered artifact digests via constant-time KMAC256 verification with ValueRefusal and unconsumed tickets.
/// Arrange: operational substitute and four mutated copies of a minted input flipping one bit in signature_bundle_bytes, artifact_sha512_digest, provenance_payload_bytes, and provenance bundle_digest, plus seal-evaluation PreEffectFailure helper.
/// Act: invoke verify_artifact on all four tampered inputs and inspect build_seal_evaluation_pre_effect_error.
/// Assert: every case returns exact whole ArtifactVerifierError, downcastable ArtifactVerifierSubstituteMemberError, and intact unconsumed ticket extracted by value.
#[test]
fn verify_artifact_refuses_forged_signatures_tampered_digests_and_forged_provenance() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let plan =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            ..Default::default()
        });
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
    let minted = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("mint succeeds");

    let mut sig_view = minted
        .signed_bundle
        .decode_receipt(build_signed_artifact_bundle_receipt_params(
            SignedArtifactBundleReceiptParamsOverrides::default(),
        ))
        .expect("minted bundle decodes");
    sig_view.signature_bundle_bytes[0] ^= 0x01;
    let forged_sig_bundle =
        build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
            view: Some(sig_view),
            ..Default::default()
        });

    let mut dig_view = minted
        .signed_bundle
        .decode_receipt(build_signed_artifact_bundle_receipt_params(
            SignedArtifactBundleReceiptParamsOverrides::default(),
        ))
        .expect("minted bundle decodes");
    dig_view.artifact_sha512_digest[63] ^= 0x80;
    let tampered_dig_bundle =
        build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
            view: Some(dig_view),
            ..Default::default()
        });

    let mut prov_payload_view = minted
        .provenance_bundle
        .decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides::default(),
        ))
        .expect("minted provenance decodes");
    prov_payload_view.provenance_payload_bytes[0] ^= 0x40;
    let forged_prov_payload =
        build_artifact_provenance_bundle(ArtifactProvenanceBundleConstructorParamsOverrides {
            view: Some(prov_payload_view),
            ..Default::default()
        });

    let mut prov_seal_view = minted
        .provenance_bundle
        .decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides::default(),
        ))
        .expect("minted provenance decodes");
    prov_seal_view.bundle_digest[0] ^= 0x02;
    let forged_prov_seal =
        build_artifact_provenance_bundle(ArtifactProvenanceBundleConstructorParamsOverrides {
            view: Some(prov_seal_view),
            ..Default::default()
        });

    // Act & Assert — four constant-time KMAC256 forgery/tampering cases
    for (case_name, bundle, provenance, reason, ticket_bytes) in [
        (
            "forged_signature_bundle",
            forged_sig_bundle,
            minted.provenance_bundle.clone(),
            ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle,
            *b"FORGED_SIG_TK_01",
        ),
        (
            "tampered_artifact_digest",
            tampered_dig_bundle,
            minted.provenance_bundle,
            ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle,
            *b"TAMP_DIG_TK_0002",
        ),
        (
            "forged_provenance_payload",
            minted.signed_bundle.clone(),
            forged_prov_payload,
            ArtifactVerifierSubstituteMemberReason::ForgedOrMismatchedProvenanceBundle,
            *b"FORGED_PRV_TK_03",
        ),
        (
            "forged_provenance_seal",
            minted.signed_bundle,
            forged_prov_seal,
            ArtifactVerifierSubstituteMemberReason::ForgedOrMismatchedProvenanceBundle,
            *b"FORGED_SL_TK_004",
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
                plan_params: Some(plan.clone()),
            }),
            payload: build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(bundle),
                        provenance_bundle: Some(provenance),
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

    // Act & Assert — seal-evaluation PreEffectFailure guard
    let seal_eval_err = super::substitute::build_seal_evaluation_pre_effect_error(
        ArtifactVerifierIdentifier::Sigstore,
        ArtifactVerifierSubstituteError::MintTranscriptOverflow,
        Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SEAL_EVAL_TK_005".to_vec()),
                    },
                ))),
            },
        )),
    );
    let expected_seal_member_error = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(
                ArtifactVerifierSubstituteMemberReason::VerificationSealEvaluation(
                    ArtifactVerifierSubstituteError::MintTranscriptOverflow,
                ),
            ),
            ..Default::default()
        },
    );
    assert_eq!(
        seal_eval_err,
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::Sigstore,
                source: Box::new(expected_seal_member_error.clone()),
            }),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ticket_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"SEAL_EVAL_TK_005".to_vec()),
                        },
                    ))),
                },
            ))),
        })
    );
    assert_eq!(
        seal_eval_err.downcast_member_source_ref::<ArtifactVerifierSubstituteMemberError>(),
        Some(&expected_seal_member_error)
    );
    let recovered_seal_ticket = seal_eval_err
        .split_unconsumed_single_use_ticket()
        .unconsumed_single_use_ticket
        .expect("seal evaluation pre-effect error preserves ticket");
    assert_eq!(
        recovered_seal_ticket,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"SEAL_EVAL_TK_005".to_vec()),
                },
            ))),
        })
    );
} // verify_artifact_refuses_forged_signatures_tampered_digests_and_forged_provenance

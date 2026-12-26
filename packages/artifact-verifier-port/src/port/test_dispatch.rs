//! Unit tests exercising dynamic dispatch (`&dyn`, `Box<dyn>`, `Arc<dyn>`), `Send` future execution, and pre-decode receipt-form and key-fingerprint refusals with unconsumed `SingleUseWrapper` move recovery across [`super::IArtifactVerifierPort`] (`SI-04`, `IC-02`, `XA-08`, `S30`).

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_commit_receipt, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, CompatibilitySuiteIdViewOverrides,
    build_compatibility_suite_id, build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::declaration::{
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SigningKeyLifecycleState, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor, VerifiedArtifactAttestationReceiptParamsOverrides,
    build_artifact_verifier_execution_context, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_verified_artifact_attestation_receipt_params,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    ArtifactVerifierRefusalDetail, ArtifactVerifierRefusalDetailKind, ArtifactVerifierSlotForm,
    build_artifact_verifier_error,
};

use super::test_harness::{
    ACTIVE_SIGNER_COMMITMENT, EXPECTED_SUITE_DIGEST, PolicyEnforcingTestPort,
    VERIFICATION_SECRET_16_FORM, VERIFICATION_TICKET_16_FORM, poll_ready_send_future,
};
use super::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    IArtifactVerifierPort, build_artifact_verifier_port_params,
    build_artifact_verifier_port_payload,
};

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2
/// Contract: IArtifactVerifierPort dispatches behind &dyn, Box<dyn>, and Arc<dyn> returning a Send ArtifactVerifierCallFuture that emits VerifiedArtifactAttestation and commits SingleUseWrapper under OutputEmission.
/// Arrange: PolicyEnforcingTestPort dispatched through &dyn, Box<dyn>, and Arc<dyn> with matching VerificationSecret plan parameters and valid artifact payloads.
/// Act: invoke verify_artifact across all three trait-object representations and poll each Send future.
/// Assert: every dispatch emits Ok(ArtifactVerifierOutput) carrying an Active FreshInstallActivation attestation matching the input and SingleUseCommitReceipt(OutputEmission).
#[test]
fn dynamic_dispatch_across_ref_box_and_arc_emits_verified_output_and_commits_ticket() {
    // Arrange
    let params = build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
    });
    let concrete = PolicyEnforcingTestPort::new(ArtifactVerifierIdentifier::Sigstore);
    let ref_port: &dyn IArtifactVerifierPort = &concrete;
    let box_port: Box<dyn IArtifactVerifierPort> = Box::new(PolicyEnforcingTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
    ));
    let arc_port: Arc<dyn IArtifactVerifierPort> = Arc::new(PolicyEnforcingTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
    ));
    let expected_receipt = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
        commit_mode: Some(SingleUseCommitMode::OutputEmission),
    });

    // Act
    let outputs = [
        poll_ready_send_future(ref_port.verify_artifact(
            params.clone(),
            build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                execution_context: None,
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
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
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                        secret_bytes: Some(vec![0xA1_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        )),
        poll_ready_send_future(box_port.verify_artifact(
            params.clone(),
            build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                execution_context: None,
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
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
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                        secret_bytes: Some(vec![0xA2_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        )),
        poll_ready_send_future(arc_port.verify_artifact(
            params.clone(),
            build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                execution_context: None,
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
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
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                        secret_bytes: Some(vec![0xA3_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        )),
    ];

    // Assert
    for outcome in outputs {
        let output = outcome.expect_verified("matching valid artifact must verify");
        assert_eq!(output.single_use_commit_receipt, Some(expected_receipt));
        let decoded = output
            .verified_attestation
            .decode_receipt(build_verified_artifact_attestation_receipt_params(
                VerifiedArtifactAttestationReceiptParamsOverrides {
                    accepted_form: Some(
                        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
                    ),
                },
            ))
            .expect("emitted attestation must decode under expected form");
        assert_eq!(decoded.verifier, ArtifactVerifierIdentifier::Sigstore);
        assert_eq!(
            decoded.signer_lifecycle_state,
            SigningKeyLifecycleState::Active
        );
        assert_eq!(decoded.compatibility_suite_digest, EXPECTED_SUITE_DIGEST);
    }
} // dynamic_dispatch_across_ref_box_and_arc_emits_verified_output_and_commits_ticket

/// Covers: SI-04@v2, S30@v2
/// Contract: pre-decode receipt-form mismatches and reused ExecutionStageIdempotencyKey input-fingerprint conflicts return ValueRefusal with family-level ArtifactVerifierRefusalDetail, zero member_source, and exact unconsumed SingleUseWrapper recovery.
/// Arrange: a PolicyEnforcingTestPort expecting RequireVerificationSecret; one payload presenting a PresenceConfirmationNonce ticket (wrong slot form), one valid call establishing an ExecutionStageIdempotencyKey fingerprint binding, and a second call reusing that key with a conflicting InputFingerprint.
/// Act: invoke verify_artifact across all three calls through Box<dyn IArtifactVerifierPort>.
/// Assert: the wrong ticket form yields whole-equal ValueRefusal ReceiptFormRefusal with zero member_source and unconsumed PresenceConfirmationNonce recovered, the first valid call verifies, and the conflicting fingerprint yields whole-equal KeyPayloadMismatch with IssueFreshExecutionKey recovery action, zero member_source, and unconsumed VerificationSecret recovered.
#[test]
fn pre_decode_receipt_form_and_reused_key_fingerprint_mismatch_refuse_without_consuming_ticket() {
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
                ..Default::default()
            },
        )),
    });
    let wrong_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let wrong_form_payload =
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: None,
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    single_use_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(wrong_ticket_form),
                            material: Some(SingleUseMaterial::Public(vec![0xE1_u8; 32])),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });
    let first_valid_payload =
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: None,
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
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
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                    secret_bytes: Some(vec![0xE2_u8; 16]),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });
    let conflicting_ctx = build_artifact_verifier_execution_context(
        ArtifactVerifierExecutionContextConstructorParamsOverrides {
            idempotency_key: None,
            input_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0xFE_u8; KEYED_DIGEST_BYTE_LENGTH]),
                    })),
                },
            )),
        },
    );
    let conflicting_payload =
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: Some(conflicting_ctx),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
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
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                    secret_bytes: Some(vec![0xE3_u8; 16]),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });

    // Act
    let form_err = poll_ready_send_future(port.verify_artifact(params.clone(), wrong_form_payload))
        .expect_refused("wrong single-use ticket form must be refused before decode");
    let first_ok =
        poll_ready_send_future(port.verify_artifact(params.clone(), first_valid_payload));
    let mismatch_err = poll_ready_send_future(port.verify_artifact(params, conflicting_payload))
        .expect_refused("reused key with conflicting fingerprint must be refused");

    // Assert
    let expected_form_err =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: None,
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    slot_form: ArtifactVerifierSlotForm::SingleUseTicket {
                        received_form: Some(wrong_ticket_form),
                    },
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_ticket_form),
                    material: Some(SingleUseMaterial::Public(vec![0xE1_u8; 32])),
                },
            ))),
        });
    assert_eq!(form_err, expected_form_err);
    assert_eq!(
        form_err.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        form_err.refusal_detail_kind(),
        Some(ArtifactVerifierRefusalDetailKind::ReceiptForm)
    );
    assert!(form_err.member_source().is_none());
    assert_eq!(
        form_err.into_unconsumed_single_use_ticket(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(wrong_ticket_form),
                material: Some(SingleUseMaterial::Public(vec![0xE1_u8; 32])),
            },
        ))
    );

    assert!(first_ok.is_verified());

    let expected_mismatch_err =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: None,
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
            )),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                            secret_bytes: Some(vec![0xE3_u8; 16]),
                        },
                    ))),
                },
            ))),
        });
    assert_eq!(mismatch_err, expected_mismatch_err);
    assert_eq!(
        mismatch_err.refusal_detail(),
        Some(&ArtifactVerifierRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(
        mismatch_err.recovery_action(),
        ArtifactVerifierRecoveryAction::IssueFreshExecutionKey
    );
    assert!(mismatch_err.member_source().is_none());
    assert_eq!(
        mismatch_err.into_unconsumed_single_use_ticket(),
        Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                        secret_bytes: Some(vec![0xE3_u8; 16]),
                    },
                ))),
            },
        ))
    );
} // pre_decode_receipt_form_and_reused_key_fingerprint_mismatch_refuse_without_consuming_ticket

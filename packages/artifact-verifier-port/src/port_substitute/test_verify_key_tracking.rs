//! Unit tests for `IArtifactVerifierPort::verify_artifact` execution-key conflict detection and bounded key-table capacity enforcement.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprintConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestOverrides, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_secret_wrapper,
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
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SingleUseTicketRequirement, build_artifact_verifier_execution_context,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    ArtifactVerifierRefusalDetail, build_artifact_verifier_error,
};
use crate::port::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    IArtifactVerifierPort, build_artifact_verifier_port_params,
    build_artifact_verifier_port_payload,
};

use super::test::{
    ACTIVE_SIGNER_BYTE, DEFAULT_SUITE_BYTE, VerifyMemberRefusalCheck, assert_verify_member_refusal,
    poll_send_future,
};
use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    MintSignedArtifactParamsOverrides, build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, BRANCH-VERIFY-KEY-PAYLOAD-MISMATCH@v3
/// Contract: reusing an observed ExecutionStageIdempotencyKey with a conflicting InputFingerprint refuses with ValueRefusal, KeyPayloadMismatch, IssueFreshExecutionKey, and unconsumed ticket.
/// Arrange: operational substitute with one completed verification under key 0x31 / fingerprint 0x32, then a second call under key 0x31 / fingerprint 0x33 carrying a ticket.
/// Act: invoke verify_artifact for the conflicting-fingerprint call.
/// Assert: returns exact whole KeyPayloadMismatch ValueRefusal error, IssueFreshExecutionKey recovery action, and intact ticket extracted by value.
#[test]
fn verify_artifact_refuses_reused_execution_key_with_conflicting_fingerprint() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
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
    let shared_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x31; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x31; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let _first = poll_send_future(substitute.verify_artifact(
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides::default()),
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: Some(build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides {
                    idempotency_key: Some(shared_key),
                    input_fingerprint: Some(build_input_fingerprint(
                        InputFingerprintConstructorParamsOverrides {
                            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                                bytes: Some([0x32; 64]),
                            })),
                        },
                    )),
                },
            )),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(minted.signed_bundle.clone()),
                    provenance_bundle: Some(minted.provenance_bundle.clone()),
                    compatibility_suite: Some(suite.clone()),
                    signer_key_commitment: Some(signer.clone()),
                    ..Default::default()
                },
            )),
        }),
    ))
    .expect("first authentic verification succeeds");
    let ticket_bytes = *b"KEY_MISMATCH_T03";

    // Act
    let err = poll_send_future(substitute.verify_artifact(
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    ..Default::default()
                },
            )),
        }),
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: Some(build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides {
                    idempotency_key: Some(shared_key),
                    input_fingerprint: Some(build_input_fingerprint(
                        InputFingerprintConstructorParamsOverrides {
                            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                                bytes: Some([0x33; 64]),
                            })),
                        },
                    )),
                },
            )),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(minted.signed_bundle),
                    provenance_bundle: Some(minted.provenance_bundle),
                    compatibility_suite: Some(suite),
                    signer_key_commitment: Some(signer),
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
        }),
    ))
    .expect_err("conflicting fingerprint on reused key must be refused");

    // Assert
    let expected_ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ticket_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(ticket_bytes.to_vec()),
            },
        ))),
    });
    assert_eq!(
        err,
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
            )),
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
        })
    );
    assert_eq!(
        err.recovery_action(),
        ArtifactVerifierRecoveryAction::IssueFreshExecutionKey
    );
    let recovered = err
        .split_unconsumed_single_use_ticket()
        .unconsumed_single_use_ticket
        .expect("ticket must be preserved");
    assert_eq!(recovered, expected_ticket);
} // verify_artifact_refuses_reused_execution_key_with_conflicting_fingerprint

/// Covers: SI-04@v3, BRANCH-VERIFY-KEY-TABLE-CAPACITY-REACHED@v4
/// Contract: verify_artifact refuses inserting a new execution key once observed_execution_fingerprints reaches max_tracked_execution_keys with PreEffectFailure and TrackedExecutionKeyCapacityReached.
/// Arrange: operational substitute with max_tracked_execution_keys == 1, one recorded call under key 0x41, and a second call under distinct key 0x42 with a ticket.
/// Act: invoke verify_artifact for key 0x42.
/// Assert: returns exact whole PreEffectFailure carrying downcastable TrackedExecutionKeyCapacityReached { 1 }, preserves ticket by value, and keeps observed_execution_key_count == 1.
#[test]
fn verify_artifact_enforces_tracked_execution_key_capacity_bound() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            max_tracked_execution_keys: Some(1),
            ..Default::default()
        },
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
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
    let _first = poll_send_future(substitute.verify_artifact(
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides::default()),
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: Some(build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides {
                    idempotency_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            correlation_id: Some([0x41; CORRELATION_ID_BYTE_LENGTH]),
                            stage_identity_digest: Some([0x41; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(minted.signed_bundle.clone()),
                    provenance_bundle: Some(minted.provenance_bundle.clone()),
                    compatibility_suite: Some(suite.clone()),
                    signer_key_commitment: Some(signer.clone()),
                    ..Default::default()
                },
            )),
        }),
    ))
    .expect("first key fits within capacity 1");
    let ticket_bytes = *b"KEY_CAP_FULL_T04";
    let expected_member_error = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(
                ArtifactVerifierSubstituteMemberReason::TrackedExecutionKeyCapacityReached {
                    max_tracked_execution_keys: 1,
                },
            ),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_verify_member_refusal(VerifyMemberRefusalCheck {
        case_name: "key_table_capacity_bound",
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
            execution_context: Some(build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides {
                    idempotency_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            correlation_id: Some([0x42; CORRELATION_ID_BYTE_LENGTH]),
                            stage_identity_digest: Some([0x42; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(minted.signed_bundle),
                    provenance_bundle: Some(minted.provenance_bundle),
                    compatibility_suite: Some(suite),
                    signer_key_commitment: Some(signer),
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
        }),
        expected_error: build_artifact_verifier_error(
            ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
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
        expected_recovery: ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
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
    assert_eq!(substitute.snapshot().observed_execution_key_count, 1);
    assert_eq!(substitute.snapshot().refused_call_count, 1);
} // verify_artifact_enforces_tracked_execution_key_capacity_bound

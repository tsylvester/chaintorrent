//! Unit tests for `IArtifactVerifierPort::verify_artifact` clock/commit guards and authentic Active/RetiredHistorical attestation emission.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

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
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_receipt,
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
    SignerKeyTrustRuleConstructorParamsOverrides, SignerKeyTrustRuleSpec, SigningKeyLifecycleState,
    SingleUseTicketRequirement, TrustedSignerKeyIdConstructorParamsOverrides,
    VerifiedArtifactAttestationReceiptParamsOverrides, build_artifact_verifier_execution_context,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
    build_verified_artifact_attestation_receipt_params,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    build_artifact_verifier_error,
};
use crate::port::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    IArtifactVerifierPort, build_artifact_verifier_port_params,
    build_artifact_verifier_port_payload,
};

use super::test::{
    ACTIVE_SIGNER_BYTE, DEFAULT_SUITE_BYTE, HISTORICAL_SIGNER_BYTE, VerifyMemberRefusalCheck,
    assert_verify_member_refusal, poll_send_future,
};
use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    InMemoryArtifactVerifierPortSubstitute, MintSignedArtifactParamsOverrides,
    build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, S30@v3, BRANCH-VERIFY-ATTESTATION-CLOCK-OR-COMMIT-GUARD@v4
/// Contract: verify_artifact checks u64::checked_add clock/counter overflow ahead of consuming single_use_ticket, preserving the unconsumed ticket without advancing clock or recording execution key, and returns PreEffectFailure.
/// Arrange: operational substitute initialized with initial_verification_unix_millis == u64::MAX and verification_tick_step_millis == 1, plus a valid minted input carrying a VerificationSecret ticket.
/// Act: invoke verify_artifact on the clock-boundary substitute.
/// Assert: returns exact whole PreEffectFailure carrying downcastable VerificationClockOrCounterOverflow, preserves intact ticket by value, keeps verified_call_count == 0, observed_execution_key_count == 0, and increments refused_call_count to 1.
#[test]
fn verify_artifact_guards_clock_overflow_before_consuming_ticket_or_recording_key() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            initial_verification_unix_millis: Some(u64::MAX),
            verification_tick_step_millis: Some(1),
            ..Default::default()
        },
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let ticket_bytes = *b"CLOCK_OVF_TK_001";
    let minted = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("mint succeeds");
    let expected_member_error = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(
                ArtifactVerifierSubstituteMemberReason::VerificationClockOrCounterOverflow,
            ),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_verify_member_refusal(VerifyMemberRefusalCheck {
        case_name: "clock_overflow_guard",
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
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(minted.signed_bundle),
                    provenance_bundle: Some(minted.provenance_bundle),
                    compatibility_suite: Some(build_compatibility_suite_id(
                        CompatibilitySuiteIdConstructorParamsOverrides {
                            view: Some(build_compatibility_suite_id_view(
                                CompatibilitySuiteIdViewOverrides {
                                    bytes: Some([DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES]),
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    signer_key_commitment: Some(build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            view: Some(build_handshake_key_commitment_view(
                                HandshakeKeyCommitmentViewOverrides {
                                    commitment: Some(
                                        [ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                    ),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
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
    let snap = substitute.snapshot();
    assert_eq!(snap.verified_call_count, 0);
    assert_eq!(snap.observed_execution_key_count, 0);
    assert_eq!(snap.refused_call_count, 1);
    assert_eq!(snap.next_verification_unix_millis, u64::MAX);
} // verify_artifact_guards_clock_overflow_before_consuming_ticket_or_recording_key

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-VERIFY-AUTHENTIC-ATTESTATION-EMITTED@v3
/// Contract: verify_artifact emits Authentic Active and RetiredHistorical attestations with advancing deterministic clock, records execution key/fingerprint for idempotent replay, and commits optional SingleUseWrapper under OutputEmission.
/// Arrange: operational substitute with initial clock 1_700_000_020_000 and step 10, an active-signer input with ticket, a matching replay call under the same key/fingerprint, and a historical-rotated-key input.
/// Act: invoke verify_artifact across all three calls behind Arc<dyn IArtifactVerifierPort>.
/// Assert: active call commits ticket under OutputEmission with verified_at 1_700_000_020_000, matching replay succeeds at +10ms without growing key count, and historical call emits RetiredHistorical attestation at +20ms with verified_call_count == 3.
#[test]
fn verify_artifact_emits_active_replayed_and_retired_historical_attestations() {
    // Arrange
    let substitute = Arc::new(build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    ));
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let trusted_signers = BTreeMap::from([
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides::default()),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        ),
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                    valid_from_unix_millis: 1_699_000_000_000,
                    retired_at_unix_millis: 1_700_000_005_000,
                }),
            }),
        ),
    ]);
    let plan_ticket =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            trusted_signers: Some(trusted_signers.clone()),
            ..Default::default()
        });
    let plan_no_ticket =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            trusted_signers: Some(trusted_signers),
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
    let active_signer =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    commitment: Some([ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let historical_signer =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let active_mint = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("active mint succeeds");
    let historical_mint = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                signer_key_commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                signed_at_unix_millis: Some(1_700_000_002_000),
                ..Default::default()
            },
        ))
        .expect("historical mint succeeds");
    let shared_ctx = build_artifact_verifier_execution_context(
        ArtifactVerifierExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0xA1; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0xA1; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            )),
            input_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0xA2; 64]),
                    })),
                },
            )),
        },
    );
    let historical_ctx = build_artifact_verifier_execution_context(
        ArtifactVerifierExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0xA3; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0xA3; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            )),
            input_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0xA4; 64]),
                    })),
                },
            )),
        },
    );
    let port: Arc<dyn IArtifactVerifierPort> =
        Arc::<InMemoryArtifactVerifierPortSubstitute>::clone(&substitute);

    // Act
    let active_out = poll_send_future(port.verify_artifact(
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(plan_ticket),
        }),
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: Some(shared_ctx),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(active_mint.signed_bundle.clone()),
                    provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                    compatibility_suite: Some(suite.clone()),
                    signer_key_commitment: Some(active_signer.clone()),
                    single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ticket_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(b"ACTIVE_EMIT_TK01".to_vec()),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    ))
    .expect("active verification succeeds");
    let replay_out = poll_send_future(port.verify_artifact(
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(plan_no_ticket.clone()),
        }),
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: Some(shared_ctx),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(active_mint.signed_bundle),
                    provenance_bundle: Some(active_mint.provenance_bundle),
                    compatibility_suite: Some(suite.clone()),
                    signer_key_commitment: Some(active_signer),
                    ..Default::default()
                },
            )),
        }),
    ))
    .expect("idempotent same-fingerprint replay succeeds");
    let historical_out = poll_send_future(port.verify_artifact(
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(plan_no_ticket),
        }),
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: Some(historical_ctx),
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(historical_mint.signed_bundle),
                    provenance_bundle: Some(historical_mint.provenance_bundle),
                    compatibility_suite: Some(suite),
                    signer_key_commitment: Some(historical_signer),
                    ..Default::default()
                },
            )),
        }),
    ))
    .expect("historical rotated signer inside validity window succeeds");
    let snap = substitute.snapshot();

    // Assert
    let active_view = active_out
        .verified_attestation
        .decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides {
                accepted_form: Some(active_out.output_forms().attestation_form),
            },
        ))
        .expect("active attestation decodes");
    let replay_view = replay_out
        .verified_attestation
        .decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides {
                accepted_form: Some(replay_out.output_forms().attestation_form),
            },
        ))
        .expect("replay attestation decodes");
    let historical_view = historical_out
        .verified_attestation
        .decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides {
                accepted_form: Some(historical_out.output_forms().attestation_form),
            },
        ))
        .expect("historical attestation decodes");

    assert_eq!(
        active_view.signer_lifecycle_state,
        SigningKeyLifecycleState::Active
    );
    assert_eq!(active_view.verified_at_unix_millis, 1_700_000_020_000);
    assert_eq!(
        active_view.compatibility_suite_digest,
        [DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(
        active_out.single_use_commit_receipt,
        Some(build_single_use_commit_receipt(
            SingleUseCommitReceiptOverrides {
                form_descriptor: Some(ticket_form),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            }
        ))
    );
    assert_eq!(replay_view.verified_at_unix_millis, 1_700_000_020_010);
    assert_eq!(replay_out.single_use_commit_receipt, None);
    assert_eq!(
        historical_view.signer_lifecycle_state,
        SigningKeyLifecycleState::RetiredHistorical
    );
    assert_eq!(historical_view.verified_at_unix_millis, 1_700_000_020_020);
    assert_eq!(snap.verified_call_count, 3);
    assert_eq!(snap.refused_call_count, 0);
    assert_eq!(snap.observed_execution_key_count, 2);
    assert_eq!(snap.next_verification_unix_millis, 1_700_000_020_030);
} // verify_artifact_emits_active_replayed_and_retired_historical_attestations

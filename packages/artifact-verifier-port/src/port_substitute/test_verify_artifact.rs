//! Unit tests for `IArtifactVerifierPort::verify_artifact` pre-decode acceptance and outer-edge service modes.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::acceptance::{
    ArtifactVerifierCompositionRefusal,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, build_artifact_verifier_composition_refusal,
};
use crate::declaration::{
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    SingleUseTicketRequirement, build_artifact_verifier_execution_context,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signed_artifact_bundle,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    ArtifactVerifierRefusalDetail, ArtifactVerifierSlotForm, build_artifact_verifier_error,
};
use crate::port::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    IArtifactVerifierPort, build_artifact_verifier_port_params,
    build_artifact_verifier_port_payload,
};

use super::test::{VerifyMemberRefusalCheck, assert_verify_member_refusal, poll_send_future};
use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    ArtifactVerifierSubstituteServiceMode, InMemoryArtifactVerifierPortSubstitute,
    MintSignedArtifactParamsOverrides, build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-VERIFY-RECEIPT-SLOT-FORM-REFUSED@v3
/// Contract: verify_artifact refuses an unaccepted slot form descriptor ahead of decoding, increments refused_call_count without mutating key table or clock, and preserves unconsumed SingleUseWrapper by move.
/// Arrange: operational Sigstore substitute, Linux plan requiring VerificationSecret, and payload carrying AuthenticodeSignedBinary bundle with ticket.
/// Act: invoke verify_artifact via Arc<dyn IArtifactVerifierPort>.
/// Assert: returns exact whole ValueRefusal ReceiptFormRefusal on SignedBundle with intact ticket extracted by value, refused_call_count == 1, and unchanged clock/key count.
#[test]
fn verify_artifact_refuses_unaccepted_slot_form_and_recovers_ticket() {
    // Arrange
    let substitute = Arc::new(build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    ));
    let before = substitute.snapshot();
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let ticket_bytes = *b"SLOT_REFUSAL_T01";
    let minted = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("default mint succeeds");
    let port: Arc<dyn IArtifactVerifierPort> =
        Arc::<InMemoryArtifactVerifierPortSubstitute>::clone(&substitute);

    // Act
    let err = poll_send_future(port.verify_artifact(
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
                    provenance_bundle: Some(minted.provenance_bundle),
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
    ))
    .expect_err("unaccepted bundle form must be refused");
    let after = substitute.snapshot();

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
                ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    slot_form: ArtifactVerifierSlotForm::SignedBundle {
                        received_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                    },
                },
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
    let recovered = err
        .split_unconsumed_single_use_ticket()
        .unconsumed_single_use_ticket
        .expect("ticket must be preserved");
    assert_eq!(recovered, expected_ticket);
    assert_eq!(after.refused_call_count, before.refused_call_count + 1);
    assert_eq!(after.observed_execution_key_count, 0);
    assert_eq!(
        after.next_verification_unix_millis,
        before.next_verification_unix_millis
    );
} // verify_artifact_refuses_unaccepted_slot_form_and_recovers_ticket

/// Covers: IC-02@v3, XA-08@v3, S30@v3, BRANCH-VERIFY-RECEIPT-STAGE-POLICY-REFUSED@v4
/// Contract: verify_artifact refuses stage-level composition mismatches (e.g. SagaFinalizer scope) with ValueRefusal carrying intact ArtifactVerifierCompositionRefusal member source and unconsumed ticket.
/// Arrange: operational Sigstore substitute, valid Linux plan requiring ticket, and execution context with IdempotencyScopeKind::SagaFinalizer.
/// Act: invoke verify_artifact through Arc<dyn IArtifactVerifierPort>.
/// Assert: returns exact whole ValueRefusal error with downcastable ArtifactVerifierCompositionRefusal, intact ticket extracted by value, and incremented refused_call_count.
#[test]
fn verify_artifact_refuses_stage_policy_mismatch_with_composition_refusal_source() {
    // Arrange
    let substitute = Arc::new(build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    ));
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let ticket_bytes = *b"STAGE_POLICY_T02";
    let minted = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("default mint succeeds");
    let port: Arc<dyn IArtifactVerifierPort> =
        Arc::<InMemoryArtifactVerifierPortSubstitute>::clone(&substitute);

    // Act
    let err = poll_send_future(port.verify_artifact(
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
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(minted.signed_bundle),
                    provenance_bundle: Some(minted.provenance_bundle),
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
    .expect_err("SagaFinalizer scope must be refused");

    // Assert
    let expected_refusal = build_artifact_verifier_composition_refusal(
        ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
            reason: Some(
                ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                    execution_scope: IdempotencyScopeKind::SagaFinalizer,
                },
            ),
            ..Default::default()
        },
    );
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
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::Sigstore,
                source: Box::new(expected_refusal),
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
        })
    );
    assert_eq!(
        err.downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>(),
        Some(&expected_refusal)
    );
    let recovered = err
        .split_unconsumed_single_use_ticket()
        .unconsumed_single_use_ticket
        .expect("ticket must be preserved");
    assert_eq!(recovered, expected_ticket);
    assert_eq!(substitute.snapshot().refused_call_count, 1);
} // verify_artifact_refuses_stage_policy_mismatch_with_composition_refusal_source

/// Covers: SI-04@v3, S30@v3, BRANCH-VERIFY-OUTER-EDGE-PRE-EFFECT-FAILURE@v4
/// Contract: verify_artifact in VerifierRuntimeUnavailable or ProcessBoundaryDeadlineElapsed refuses with PreEffectFailure, VerifyConfigurationAndRetry, downcastable ArtifactVerifierSubstituteMemberError, and unconsumed ticket without mutating key table or clock.
/// Arrange: two substitutes initialized in VerifierRuntimeUnavailable and ProcessBoundaryDeadlineElapsed with VerificationSecret tickets.
/// Act: call verify_artifact on both substitutes.
/// Assert: both return exact whole PreEffectFailure errors with matching downcastable member reasons, intact tickets extracted by value, refused_call_count == 1, and zero observed keys.
#[test]
fn verify_artifact_outer_edge_modes_return_pre_effect_failure_with_ticket_recovery() {
    // Arrange & Act & Assert
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    for (case_name, service_mode, reason, ticket_bytes) in [
        (
            "verifier_runtime_unavailable",
            ArtifactVerifierSubstituteServiceMode::VerifierRuntimeUnavailable,
            ArtifactVerifierSubstituteMemberReason::VerifierRuntimeUnavailable,
            *b"OUTER_UNAVAIL_01",
        ),
        (
            "process_boundary_deadline_elapsed",
            ArtifactVerifierSubstituteServiceMode::ProcessBoundaryDeadlineElapsed,
            ArtifactVerifierSubstituteMemberReason::ProcessBoundaryDeadlineElapsed,
            *b"OUTER_DEADLN_002",
        ),
    ] {
        let substitute = build_in_memory_artifact_verifier_port_substitute(
            ArtifactVerifierSubstituteConstructorParamsOverrides {
                initial_service_mode: Some(service_mode),
                ..Default::default()
            },
        );
        let minted = substitute
            .mint_signed_artifact(build_mint_signed_artifact_params(
                MintSignedArtifactParamsOverrides::default(),
            ))
            .expect("mint succeeds");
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
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(minted.signed_bundle),
                        provenance_bundle: Some(minted.provenance_bundle),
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
        assert_eq!(substitute.snapshot().refused_call_count, 1);
        assert_eq!(substitute.snapshot().observed_execution_key_count, 0);
    }
} // verify_artifact_outer_edge_modes_return_pre_effect_failure_with_ticket_recovery

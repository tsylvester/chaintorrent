//! Unit tests covering unaccepted-form, refusal-disposition, single-use recovery, and counter-overflow violations of [`super::run_artifact_verifier_consumer_contract`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::acceptance::{
    ArtifactVerifierCompositionRefusal,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, build_artifact_verifier_composition_refusal,
};
use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactVerifierExecutionContextConstructorParamsOverrides,
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides, ArtifactVerifierInputSlot,
    ArtifactVerifierOutputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SingleUseTicketRequirement, VerifiedArtifactAttestationConstructorParamsOverrides,
    VerifiedArtifactAttestationViewOverrides, build_artifact_verifier_execution_context,
    build_artifact_verifier_input, build_artifact_verifier_output,
    build_artifact_verifier_plan_params, build_verified_artifact_attestation,
    build_verified_artifact_attestation_view,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRefusalDetail,
    ArtifactVerifierSlotForm, build_artifact_verifier_error,
};
use crate::port::IArtifactVerifierPort;

use super::consumer_runner::checked_add_consumer_count;
use super::test_harness::{ConfigurableTestPort, TestPortError, TestPortFault, poll_send_future};
use super::{
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierConsumerCaseGroup,
    ArtifactVerifierConsumerContractDepsOverrides, ArtifactVerifierConsumerContractError,
    ArtifactVerifierConsumerContractParamsOverrides,
    ArtifactVerifierConsumerContractPayloadOverrides,
    ArtifactVerifierUnacceptedFormContractCaseOverrides,
    ArtifactVerifierValueRefusalContractCaseOverrides, RegisteredArtifactVerifierMemberOverrides,
    build_artifact_verifier_call_deps, build_artifact_verifier_consumer_contract_deps,
    build_artifact_verifier_consumer_contract_params,
    build_artifact_verifier_consumer_contract_payload,
    build_artifact_verifier_unaccepted_form_contract_case,
    build_artifact_verifier_value_refusal_contract_case, build_registered_artifact_verifier_member,
    run_artifact_verifier_consumer_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-VIOLATION
/// Contract: `run_artifact_verifier_consumer_contract` invokes `IArtifactVerifierPort::verify_artifact` directly on `unaccepted_form_cases`, rejecting consumer implementations that admit unaccepted forms or misclassify slot or stage-level composition refusals.
/// Arrange: a `SkipReceiptAcceptance` faulty port admitting an unaccepted `AuthenticodeSignedBinary` bundle on `Sigstore`, a `MisclassifyReceiptFormSlot` faulty port blaming `ProvenanceBundle` on a `SignedBundle` refusal, and a stage-level `SagaFinalizer` refusal mismatched against `Some(SignedBundle)` at index `1`.
/// Act: execute `run_artifact_verifier_consumer_contract` across all three violations.
/// Assert: returns exact whole `UnacceptedFormUnexpectedlySucceeded` and `UnacceptedFormWrongError` values, and stage-level `UnacceptedFormWrongError` downcasts its carried error to `ArtifactVerifierCompositionRefusal`.
#[test]
fn consumer_contract_detects_unaccepted_form_success_and_wrong_error_slot() {
    // Arrange
    let skip_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::SkipReceiptAcceptance,
    ));
    let skip_deps = build_artifact_verifier_consumer_contract_deps(
        ArtifactVerifierConsumerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            skip_port,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let misclassify_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::MisclassifyReceiptFormSlot,
    ));
    let misclassify_deps = build_artifact_verifier_consumer_contract_deps(
        ArtifactVerifierConsumerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            misclassify_port,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let conforming_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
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
                            conforming_port,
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
    let wrong_stage_payload = build_artifact_verifier_consumer_contract_payload(
        ArtifactVerifierConsumerContractPayloadOverrides {
            unaccepted_form_cases: Some(vec![
                build_artifact_verifier_unaccepted_form_contract_case(
                    ArtifactVerifierUnacceptedFormContractCaseOverrides::default(),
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
                        expected_offending_slot: Some(Some(
                            ArtifactVerifierInputSlot::SignedBundle,
                        )),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        },
    );

    // Act
    let ok_err = poll_send_future(run_artifact_verifier_consumer_contract(
        &skip_deps,
        params.clone(),
        build_artifact_verifier_consumer_contract_payload(
            ArtifactVerifierConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("consumer admitting unaccepted bundle form must fail");
    let slot_err = poll_send_future(run_artifact_verifier_consumer_contract(
        &misclassify_deps,
        params.clone(),
        build_artifact_verifier_consumer_contract_payload(
            ArtifactVerifierConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("consumer misclassifying offending slot must fail");
    let stage_err = poll_send_future(run_artifact_verifier_consumer_contract(
        &cons_deps,
        params,
        wrong_stage_payload,
    ))
    .expect_err("stage-level refusal mismatched against Some(slot) must fail");

    // Assert
    assert_eq!(
        ok_err,
        ArtifactVerifierConsumerContractError::UnacceptedFormUnexpectedlySucceeded {
            case_index: 0,
            output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides {
                verified_attestation: Some(build_verified_artifact_attestation(
                    VerifiedArtifactAttestationConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_verified_artifact_attestation_view(
                            VerifiedArtifactAttestationViewOverrides {
                                artifact_byte_length: Some(1_024),
                                ..Default::default()
                            },
                        )),
                    },
                )),
                single_use_commit_receipt: Some(None),
            }),
        }
    );
    assert_eq!(
        slot_err,
        ArtifactVerifierConsumerContractError::UnacceptedFormWrongError {
            case_index: 0,
            expected_slot: Some(ArtifactVerifierInputSlot::SignedBundle),
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                        slot_form: ArtifactVerifierSlotForm::ProvenanceBundle {
                            received_form:
                                ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
                        },
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
        }
    );
    let expected_stage_refusal = build_artifact_verifier_composition_refusal(
        ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
            reason: Some(
                ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                    execution_scope: IdempotencyScopeKind::SagaFinalizer,
                },
            ),
        },
    );
    assert_eq!(
        stage_err,
        ArtifactVerifierConsumerContractError::UnacceptedFormWrongError {
            case_index: 1,
            expected_slot: Some(ArtifactVerifierInputSlot::SignedBundle),
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::MemberSource {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    source: Box::new(expected_stage_refusal),
                }),
                unconsumed_single_use_ticket: Some(None),
            }),
        }
    );
    let stage_inner = stage_err
        .source()
        .and_then(|src| src.downcast_ref::<ArtifactVerifierError>())
        .expect("UnacceptedFormWrongError exposes carried ArtifactVerifierError via Error::source");
    assert_eq!(
        stage_inner.downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>(),
        Some(&expected_stage_refusal)
    );
} // consumer_contract_detects_unaccepted_form_success_and_wrong_error_slot

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CONSUMER-CONTRACT-REFUSAL-OR-TICKET-RECOVERY-VIOLATION
/// Contract: `run_artifact_verifier_consumer_contract` rejects refusal cases that succeed, return a non-`ValueRefusal` disposition, drop or mutate unconsumed `SingleUseWrapper` tickets, or overflow counters.
/// Arrange: faulty ports for `ForceSucceedEvenOnInvalid`, `ReturnPreEffectFailureOnRefusal`, `DropTicketOnRefusal`, and `MutateTicketBytesOnRefusal`, plus `checked_add_consumer_count(usize::MAX, 1)`.
/// Act: run `run_artifact_verifier_consumer_contract` across each faulty port and evaluate `checked_add_consumer_count(usize::MAX, 1)`.
/// Assert: each fault yields its exact whole `RefusalCaseUnexpectedlySucceeded`, `RefusalCaseWrongDisposition` (downcasting to `TestPortError`), `SingleUseRecoveryViolation`, or `CounterOverflow` error.
#[test]
fn consumer_contract_detects_refusal_disposition_ticket_recovery_and_overflow_violations() {
    // Arrange
    let params = build_artifact_verifier_consumer_contract_params(
        ArtifactVerifierConsumerContractParamsOverrides::default(),
    );
    let boundary_ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let succeed_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::ForceSucceedEvenOnInvalid,
    ));
    let succeed_deps = build_artifact_verifier_consumer_contract_deps(
        ArtifactVerifierConsumerContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides {
                    members: Some(BTreeMap::from([(
                        ArtifactVerifierIdentifier::Sigstore,
                        build_registered_artifact_verifier_member(
                            succeed_port,
                            RegisteredArtifactVerifierMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
        },
    );
    let ticketed_faults = [
        TestPortFault::ReturnPreEffectFailureOnRefusal,
        TestPortFault::DropTicketOnRefusal,
        TestPortFault::MutateTicketBytesOnRefusal,
    ];

    // Act
    let succ_err = poll_send_future(run_artifact_verifier_consumer_contract(
        &succeed_deps,
        params.clone(),
        build_artifact_verifier_consumer_contract_payload(
            ArtifactVerifierConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("boundary refusal succeeding must fail");
    let mut ticketed_errors = ticketed_faults.into_iter().map(|fault| {
        let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
            ArtifactVerifierIdentifier::Sigstore,
            fault,
        ));
        let deps = build_artifact_verifier_consumer_contract_deps(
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
        poll_send_future(run_artifact_verifier_consumer_contract(
            &deps,
            params.clone(),
            build_artifact_verifier_consumer_contract_payload(
                ArtifactVerifierConsumerContractPayloadOverrides {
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
                                                form_descriptor: Some(boundary_ticket_form),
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
                    ..Default::default()
                },
            ),
        ))
        .expect_err("ticketed boundary refusal fault must fail")
    });
    let disp_err = ticketed_errors.next().expect("disposition violation error");
    let drop_err = ticketed_errors.next().expect("dropped ticket error");
    let mutate_err = ticketed_errors.next().expect("mutated ticket error");
    let overflow_res = checked_add_consumer_count(usize::MAX, 1)
        .ok_or(ArtifactVerifierConsumerContractError::CounterOverflow);

    // Assert
    assert_eq!(
        succ_err,
        ArtifactVerifierConsumerContractError::RefusalCaseUnexpectedlySucceeded {
            group: ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            case_index: 0,
            output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides {
                verified_attestation: Some(build_verified_artifact_attestation(
                    VerifiedArtifactAttestationConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_verified_artifact_attestation_view(
                            VerifiedArtifactAttestationViewOverrides {
                                artifact_byte_length: Some(1_024),
                                ..Default::default()
                            },
                        )),
                    },
                )),
                single_use_commit_receipt: Some(None),
            }),
        }
    );
    assert_eq!(
        disp_err,
        ArtifactVerifierConsumerContractError::RefusalCaseWrongDisposition {
            group: ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            case_index: 0,
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::MemberSource {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    source: Box::new(TestPortError { code: 20 }),
                }),
                unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(boundary_ticket_form),
                        material: None,
                    },
                ))),
            }),
        }
    );
    let disp_inner = disp_err
        .source()
        .and_then(|src| src.downcast_ref::<ArtifactVerifierError>())
        .expect(
            "RefusalCaseWrongDisposition exposes carried ArtifactVerifierError via Error::source",
        );
    assert_eq!(
        disp_inner.downcast_member_source_ref::<TestPortError>(),
        Some(&TestPortError { code: 20 })
    );
    assert_eq!(
        drop_err,
        ArtifactVerifierConsumerContractError::SingleUseRecoveryViolation {
            group: ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            case_index: 0,
            expected_ticket_form: Some(boundary_ticket_form),
            recovered_ticket_form: None,
        }
    );
    assert_eq!(
        mutate_err,
        ArtifactVerifierConsumerContractError::SingleUseRecoveryViolation {
            group: ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            case_index: 0,
            expected_ticket_form: Some(boundary_ticket_form),
            recovered_ticket_form: Some(boundary_ticket_form),
        }
    );
    assert_eq!(
        overflow_res,
        Err(ArtifactVerifierConsumerContractError::CounterOverflow)
    );
} // consumer_contract_detects_refusal_disposition_ticket_recovery_and_overflow_violations

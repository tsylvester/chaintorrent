//! Unit tests for [`ChainError::try_new`] cause/disposition refusals, single-use recovery custody refusals, opaque member-source downcasting, and refusal-detail recovery.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};

use crate::declaration::{
    ChainAccessScopeOverrides, ChainDeclarationError, ChainInputSlot, ChainNamespaceTargetScope,
    ChainOperation, build_chain_access_scope,
};
use crate::ledger_views::{
    ChainIdentifier, ChainReadObservationContextOverrides, build_chain_read_observation_context,
};

use super::interface::{
    ChainDisposition, ChainErrorInvariantViolation, ChainReceiptSlot, ChainRefusalKind,
    ChainSafeRecoveryAction,
};
use super::interface_chain_error::{
    ChainAccessScopeTarget, ChainCauseInput, ChainError, ChainRefusalDetail,
};
use super::mock::{
    ChainQuorumRefusalOverrides, ChainRecoveredSingleUseInputOverrides, SampleChainMemberError,
    SampleChainMemberErrorOverrides, build_chain_quorum_refusal,
    build_chain_recovered_single_use_input, build_sample_chain_member_error,
};
use super::mock_service_and_error::{
    ChainErrorBuildErrorOverrides, ChainErrorConstructorParamsOverrides, ChainErrorOverrides,
    ChainFailureOutcomeRecordOverrides, build_chain_error, build_chain_error_build_error,
    build_chain_error_constructor_params, build_chain_failure_outcome_record,
};

/// Covers: XA-04, XA-06, BRANCH-CHAIN-ERROR-CAUSE-OR-DISPOSITION-REFUSAL
/// Contract: ChainError::try_new refuses missing member on MemberSource, incompatible disposition/refusal kind, OutputProducts on ReplayedFailure, identical fingerprints on KeyPayloadMismatch, admitted or width-mismatched AccessScopeViolation, and mismatched QuorumVerification context while returning moved single-use inputs intact.
/// Arrange: invalid ChainErrorConstructorParams across each refusal cause, each carrying an unconsumed ChainRecoveredSingleUseInput.
/// Act: invoke ChainError::try_new and inspect violation(), unconsumed_single_use_count(), Error::source(), and into_unconsumed_single_use_inputs().
/// Assert: every call returns Err(ChainErrorBuildError) with the exact violation and preserves the moved single-use input.
#[test]
fn chain_error_try_new_refuses_invalid_cause_or_disposition_preserving_single_use() {
    // Arrange
    let output_outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let base_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..ChainAccessScopeOverrides::default()
    });
    let evm_p1 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let pq_p = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let quorum = build_chain_quorum_refusal(ChainQuorumRefusalOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        operation: Some(ChainOperation::CurrentSettlementReference),
        ..ChainQuorumRefusalOverrides::default()
    });

    let cases = [
        (
            "member_source_without_member",
            build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
                disposition: Some(ChainDisposition::PreEffectFailure),
                member: Some(None),
                operation: Some(ChainOperation::EvaluateAuthorization),
                cause: Some(ChainCauseInput::MemberSource(Box::new(
                    build_sample_chain_member_error(SampleChainMemberErrorOverrides::default()),
                ))),
                unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )]),
                ..ChainErrorConstructorParamsOverrides::default()
            }),
            ChainErrorInvariantViolation::MemberSourceRequiresChainIdentifier,
        ),
        (
            "disposition_incompatible_with_refusal",
            build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
                disposition: Some(ChainDisposition::PreEffectFailure),
                member: Some(Some(ChainIdentifier::Base)),
                operation: Some(ChainOperation::EvaluateAuthorization),
                cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::ReceiptFormRefusal {
                        slot: ChainReceiptSlot::Input(ChainInputSlot::SingleAttemptContext),
                        declaration_error: None,
                    },
                ))),
                unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )]),
                ..ChainErrorConstructorParamsOverrides::default()
            }),
            ChainErrorInvariantViolation::DispositionIncompatibleWithRefusal,
        ),
        (
            "replayed_failure_carries_output_products",
            build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
                disposition: Some(ChainDisposition::ValueRefusal),
                member: Some(Some(ChainIdentifier::Base)),
                operation: Some(ChainOperation::EvaluateAuthorization),
                cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::ReplayedFailure {
                        outcome: output_outcome,
                    },
                ))),
                unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )]),
                ..ChainErrorConstructorParamsOverrides::default()
            }),
            ChainErrorInvariantViolation::ReplayedFailureCarriesOutputProducts,
        ),
        (
            "key_payload_fingerprints_identical",
            build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
                disposition: Some(ChainDisposition::ValueRefusal),
                member: Some(Some(ChainIdentifier::Base)),
                operation: Some(ChainOperation::EvaluateAuthorization),
                cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::KeyPayloadMismatch {
                        idempotency_key: key,
                        recorded_fingerprint: fp,
                        presented_fingerprint: fp,
                    },
                ))),
                unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )]),
                ..ChainErrorConstructorParamsOverrides::default()
            }),
            ChainErrorInvariantViolation::KeyPayloadFingerprintsIdentical,
        ),
        (
            "access_scope_operation_already_admitted",
            build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
                disposition: Some(ChainDisposition::ValueRefusal),
                member: Some(Some(ChainIdentifier::Base)),
                operation: Some(ChainOperation::EvaluateAuthorization),
                cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::AccessScopeViolation {
                        active_scope: base_scope.clone(),
                        target: ChainAccessScopeTarget::DisallowedOperation(
                            ChainOperation::EvaluateAuthorization,
                        ),
                    },
                ))),
                unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )]),
                ..ChainErrorConstructorParamsOverrides::default()
            }),
            ChainErrorInvariantViolation::AccessScopeTargetAlreadyAdmitted,
        ),
        (
            "access_scope_principal_width_mismatch",
            build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
                disposition: Some(ChainDisposition::ValueRefusal),
                member: Some(Some(ChainIdentifier::Base)),
                operation: Some(ChainOperation::EvaluateAuthorization),
                cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::AccessScopeViolation {
                        active_scope: base_scope,
                        target: ChainAccessScopeTarget::DisallowedContract {
                            contract: pq_p,
                            registry_contract: evm_p1.clone(),
                            adapter_registry_contract: evm_p1,
                        },
                    },
                ))),
                unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )]),
                ..ChainErrorConstructorParamsOverrides::default()
            }),
            ChainErrorInvariantViolation::AccessScopeTargetAlreadyAdmitted,
        ),
        (
            "quorum_refusal_context_mismatch",
            build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
                disposition: Some(ChainDisposition::ValueRefusal),
                member: Some(Some(ChainIdentifier::ChainPq)),
                operation: Some(ChainOperation::CurrentSettlementReference),
                cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                    ChainRefusalDetail::QuorumVerification(quorum),
                ))),
                unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                )]),
                ..ChainErrorConstructorParamsOverrides::default()
            }),
            ChainErrorInvariantViolation::QuorumRefusalContextMismatch,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, expected_violation)| {
            (case_name, ChainError::try_new(params), expected_violation)
        })
        .collect();

    // Assert
    for (case_name, result, expected_violation) in results {
        let Err(build_err) = result else {
            panic!("expected ChainErrorBuildError for {case_name}");
        };
        let expected_err = build_chain_error_build_error(ChainErrorBuildErrorOverrides {
            violation: Some(expected_violation),
            unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                ChainRecoveredSingleUseInputOverrides::default(),
            )]),
        });
        assert_eq!(build_err, expected_err, "{case_name}");
        assert_eq!(build_err.violation(), expected_violation, "{case_name}");
        assert_eq!(build_err.unconsumed_single_use_count(), 1, "{case_name}");
        let Some(src) = build_err.source() else {
            panic!("expected ChainErrorInvariantViolation source for {case_name}");
        };
        assert_eq!(
            src.downcast_ref::<ChainErrorInvariantViolation>(),
            Some(&expected_violation),
            "{case_name}"
        );
        let recovered = build_err.into_unconsumed_single_use_inputs();
        assert_eq!(
            recovered,
            vec![build_chain_recovered_single_use_input(
                ChainRecoveredSingleUseInputOverrides::default(),
            )],
            "{case_name}"
        );
    }
} // chain_error_try_new_refuses_invalid_cause_or_disposition_preserving_single_use

/// Covers: XA-04, BRANCH-CHAIN-ERROR-SINGLE-USE-CUSTODY-REFUSAL
/// Contract: ChainError::try_new rejects non-empty unconsumed_single_use_inputs on post-effect/in-flight dispositions, on ReplayedFailure, and on duplicate ChainInputSlot entries while preserving all wrappers in ChainErrorBuildError.
/// Arrange: three ChainErrorConstructorParams violating post-effect custody, replayed-failure custody, and unique-slot custody.
/// Act: call ChainError::try_new and extract wrappers from each ChainErrorBuildError.
/// Assert: exact violation variants and wrapper counts are returned with intact wrappers.
#[test]
fn chain_error_try_new_refuses_forbidden_or_duplicate_single_use_custody() {
    // Arrange
    let failure_record =
        build_chain_failure_outcome_record(ChainFailureOutcomeRecordOverrides::default());

    let post_effect_params =
        build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
            disposition: Some(ChainDisposition::SettledPostEffectFailure),
            member: Some(Some(ChainIdentifier::Base)),
            operation: Some(ChainOperation::EvaluateAuthorization),
            cause: Some(ChainCauseInput::MemberSource(Box::new(
                build_sample_chain_member_error(SampleChainMemberErrorOverrides::default()),
            ))),
            unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                ChainRecoveredSingleUseInputOverrides::default(),
            )]),
            ..ChainErrorConstructorParamsOverrides::default()
        });
    let replay_params =
        build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
            disposition: Some(ChainDisposition::ValueRefusal),
            member: Some(Some(ChainIdentifier::Base)),
            operation: Some(ChainOperation::EvaluateAuthorization),
            cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                ChainRefusalDetail::ReplayedFailure {
                    outcome: failure_record.into_outcome(),
                },
            ))),
            unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                ChainRecoveredSingleUseInputOverrides::default(),
            )]),
            ..ChainErrorConstructorParamsOverrides::default()
        });
    let duplicate_slot_params =
        build_chain_error_constructor_params(ChainErrorConstructorParamsOverrides {
            disposition: Some(ChainDisposition::ValueRefusal),
            member: Some(Some(ChainIdentifier::Base)),
            operation: Some(ChainOperation::EstimateFeeAndResources),
            cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                ChainRefusalDetail::ReceiptFormRefusal {
                    slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
                    declaration_error: None,
                },
            ))),
            unconsumed_single_use_inputs: Some(vec![
                build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                ),
                build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                ),
            ]),
            ..ChainErrorConstructorParamsOverrides::default()
        });

    // Act
    let post_res = ChainError::try_new(post_effect_params);
    let replay_res = ChainError::try_new(replay_params);
    let dup_res = ChainError::try_new(duplicate_slot_params);

    // Assert
    let Err(post_err) = post_res else {
        panic!("expected post-effect single-use refusal");
    };
    assert_eq!(
        post_err,
        build_chain_error_build_error(ChainErrorBuildErrorOverrides {
            violation: Some(ChainErrorInvariantViolation::SingleUseInputsForbiddenForDisposition),
            unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                ChainRecoveredSingleUseInputOverrides::default(),
            )]),
        })
    );
    assert_eq!(
        post_err.into_unconsumed_single_use_inputs(),
        vec![build_chain_recovered_single_use_input(
            ChainRecoveredSingleUseInputOverrides::default(),
        )]
    );

    let Err(replay_err) = replay_res else {
        panic!("expected replay single-use refusal");
    };
    assert_eq!(
        replay_err,
        build_chain_error_build_error(ChainErrorBuildErrorOverrides {
            violation: Some(
                ChainErrorInvariantViolation::SingleUseInputsForbiddenOnReplayedFailure
            ),
            unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
                ChainRecoveredSingleUseInputOverrides::default(),
            )]),
        })
    );
    assert_eq!(
        replay_err.into_unconsumed_single_use_inputs(),
        vec![build_chain_recovered_single_use_input(
            ChainRecoveredSingleUseInputOverrides::default(),
        )]
    );

    let Err(dup_err) = dup_res else {
        panic!("expected duplicate slot refusal");
    };
    assert_eq!(
        dup_err,
        build_chain_error_build_error(ChainErrorBuildErrorOverrides {
            violation: Some(ChainErrorInvariantViolation::DuplicateRecoveredSingleUseSlot),
            unconsumed_single_use_inputs: Some(vec![
                build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                ),
                build_chain_recovered_single_use_input(
                    ChainRecoveredSingleUseInputOverrides::default(),
                ),
            ]),
        })
    );
    assert_eq!(
        dup_err.into_unconsumed_single_use_inputs(),
        vec![
            build_chain_recovered_single_use_input(ChainRecoveredSingleUseInputOverrides::default()),
            build_chain_recovered_single_use_input(ChainRecoveredSingleUseInputOverrides::default()),
        ]
    );
} // chain_error_try_new_refuses_forbidden_or_duplicate_single_use_custody

/// Covers: XA-04, BRANCH-CHAIN-ERROR-TRY-NEW-MEMBER-SOURCE-AND-DOWNCAST, BRANCH-CHAIN-ERROR-TRY-NEW-REFUSAL-DETAIL-AND-RECOVERY
/// Contract: ChainError::try_new encapsulates opaque member sources with typed downcasting and disposition-mapped recovery actions, and encapsulates refusal details with recovery-action projection and move extraction of single-use inputs.
/// Arrange: MemberSource errors across all four dispositions and a RefusalDetail error carrying a recovered SingleUseWrapper.
/// Act: construct via ChainError::try_new, compare whole-error equality, downcast member_source, inspect recovery_action, and extract unconsumed single-use inputs.
/// Assert: exact whole-error equality, downcast reference, recovery actions, None/Some accessors, and moved SingleUseWrapper match expectations.
#[test]
fn chain_error_member_source_downcast_and_refusal_detail_recovery_hold() {
    // Arrange
    let sample = build_sample_chain_member_error(SampleChainMemberErrorOverrides {
        member: Some(ChainIdentifier::ChainPq),
        operation: Some(ChainOperation::RecoverArchiveEnvelope),
        code: Some(909),
    });
    let expected_actions = [
        (
            ChainDisposition::ValueRefusal,
            ChainSafeRecoveryAction::VerifyOnChainResourceState,
        ),
        (
            ChainDisposition::PreEffectFailure,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
        (
            ChainDisposition::SettledPostEffectFailure,
            ChainSafeRecoveryAction::ReconcileIdempotencyRecord,
        ),
        (
            ChainDisposition::AmbiguousInFlightFailure,
            ChainSafeRecoveryAction::ReconcileIdempotencyRecord,
        ),
    ];
    let obs = build_chain_read_observation_context(ChainReadObservationContextOverrides::default());
    let recovered_in =
        build_chain_recovered_single_use_input(ChainRecoveredSingleUseInputOverrides::default());
    let expected_refusal_err = build_chain_error(ChainErrorOverrides {
        disposition: Some(ChainDisposition::ValueRefusal),
        member: Some(Some(ChainIdentifier::Base)),
        operation: Some(ChainOperation::EstimateFeeAndResources),
        cause: Some(ChainCauseInput::RefusalDetail(Box::new(
            ChainRefusalDetail::ReceiptFormRefusal {
                slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
                declaration_error: Some(ChainDeclarationError::EmptyAllowedOperations),
            },
        ))),
        unconsumed_single_use_inputs: Some(vec![build_chain_recovered_single_use_input(
            ChainRecoveredSingleUseInputOverrides::default(),
        )]),
        ..ChainErrorOverrides::default()
    });
    let expected_copy =
        build_chain_recovered_single_use_input(ChainRecoveredSingleUseInputOverrides::default());

    // Act
    let member_outcomes: Vec<_> = expected_actions
        .into_iter()
        .map(|(disposition, expected_action)| {
            let result = ChainError::try_new(build_chain_error_constructor_params(
                ChainErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    member: Some(Some(ChainIdentifier::ChainPq)),
                    operation: Some(ChainOperation::RecoverArchiveEnvelope),
                    cause: Some(ChainCauseInput::MemberSource(Box::new(sample))),
                    observation_context: Some(Some(obs)),
                    unconsumed_single_use_inputs: Some(Vec::new()),
                },
            ));
            (result, disposition, expected_action)
        })
        .collect();
    let refusal_result = ChainError::try_new(build_chain_error_constructor_params(
        ChainErrorConstructorParamsOverrides {
            disposition: Some(ChainDisposition::ValueRefusal),
            member: Some(Some(ChainIdentifier::Base)),
            operation: Some(ChainOperation::EstimateFeeAndResources),
            cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                ChainRefusalDetail::ReceiptFormRefusal {
                    slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
                    declaration_error: Some(ChainDeclarationError::EmptyAllowedOperations),
                },
            ))),
            unconsumed_single_use_inputs: Some(vec![recovered_in]),
            ..ChainErrorConstructorParamsOverrides::default()
        },
    ));

    // Assert
    for (result, disposition, expected_action) in member_outcomes {
        let Ok(err) = result else {
            panic!("expected valid MemberSource ChainError");
        };
        let expected_err = build_chain_error(ChainErrorOverrides {
            disposition: Some(disposition),
            member: Some(Some(ChainIdentifier::ChainPq)),
            operation: Some(ChainOperation::RecoverArchiveEnvelope),
            cause: Some(ChainCauseInput::MemberSource(Box::new(sample))),
            observation_context: Some(Some(obs)),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
        assert_eq!(err, expected_err);
        assert_eq!(err.disposition(), disposition);
        assert_eq!(err.member(), Some(ChainIdentifier::ChainPq));
        assert_eq!(err.operation(), ChainOperation::RecoverArchiveEnvelope);
        assert_eq!(err.observation_context(), Some(obs));
        assert!(err.member_source().is_some());
        assert!(err.source().is_some());
        assert!(err.refusal_detail().is_none());
        assert!(err.refusal_kind().is_none());
        assert_eq!(err.recovery_action(), expected_action);
        assert_eq!(
            err.downcast_member_source_ref::<SampleChainMemberError>(),
            Some(&sample)
        );
        assert!(err.downcast_member_source_ref::<std::io::Error>().is_none());
    }

    let Ok(refusal_err) = refusal_result else {
        panic!("expected valid RefusalDetail ChainError");
    };
    assert_eq!(refusal_err, expected_refusal_err);
    assert!(refusal_err.member_source().is_none());
    assert_eq!(
        refusal_err.refusal_kind(),
        Some(ChainRefusalKind::ReceiptForm)
    );
    assert_eq!(
        refusal_err.recovery_action(),
        ChainSafeRecoveryAction::InspectPlanAndAdapterSelection
    );
    assert_eq!(refusal_err.unconsumed_single_use_inputs().len(), 1);
    let Some(decl_src) = refusal_err.source() else {
        panic!("expected carried ChainDeclarationError as Error::source");
    };
    assert_eq!(
        decl_src.downcast_ref::<ChainDeclarationError>(),
        Some(&ChainDeclarationError::EmptyAllowedOperations)
    );
    let moved_out = refusal_err.into_unconsumed_single_use_inputs();
    assert_eq!(moved_out, vec![expected_copy]);
} // chain_error_member_source_downcast_and_refusal_detail_recovery_hold

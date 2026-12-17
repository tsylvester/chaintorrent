//! Unit tests for [`super::OperatorEscalationError`] (`try_new` validation, property inspection, typed opaque-source downcasting across upstream packages, outer equality, secret-free `Display`, `std::error::Error::source`, and `Send + Sync + 'static` thread safety).

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::credential_forms::{CredentialFormsDomain, CredentialFormsError};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::KeyCommitmentError;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorRecoveryAction,
};

use super::{
    OperatorEscalationCauseKind, OperatorEscalationDisposition, OperatorEscalationError,
    OperatorEscalationErrorCause, OperatorEscalationErrorConstructorParamsOverrides,
    OperatorEscalationErrorValidationError, OperatorEscalationRefusalDetail,
    OperatorEscalationRefusalKind, build_operator_escalation_error,
    build_operator_escalation_error_constructor_params,
};

/// Covers: XA-04, BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION
/// Contract: OperatorEscalationError::try_new refuses every (disposition, refusal_detail) combination rejected by OperatorEscalationDisposition::admits_refusal_kind before constructing OperatorEscalationError.
/// Arrange: incompatible constructor parameter bundles across ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure via build_operator_escalation_error_constructor_params.
/// Act: invoke OperatorEscalationError::try_new on each incompatible bundle.
/// Assert: each call returns Err(OperatorEscalationErrorValidationError::IncompatibleRefusalDisposition) naming the exact disposition and refusal_kind.
#[test]
fn try_new_refuses_incompatible_refusal_disposition_pairs() {
    // Arrange
    let cases = [
        (
            "BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION: ValueRefusal + LiveLeaseConflict",
            build_operator_escalation_error_constructor_params(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::ValueRefusal),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::LiveLeaseConflict,
                    )),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
            OperatorEscalationDisposition::ValueRefusal,
            OperatorEscalationRefusalKind::LiveLease,
        ),
        (
            "BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION: PreEffectFailure + KeyPayloadMismatch",
            build_operator_escalation_error_constructor_params(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::KeyPayloadMismatch,
                    )),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
            OperatorEscalationDisposition::PreEffectFailure,
            OperatorEscalationRefusalKind::KeyPayload,
        ),
        (
            "BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION: SettledPostEffectFailure + ReceiptFormRefusal",
            build_operator_escalation_error_constructor_params(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                            received_form:
                                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                        },
                    )),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
            OperatorEscalationDisposition::SettledPostEffectFailure,
            OperatorEscalationRefusalKind::ReceiptForm,
        ),
        (
            "BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION: AmbiguousInFlightFailure + AlreadyClaimedSingleUseOutput",
            build_operator_escalation_error_constructor_params(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::AmbiguousInFlightFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput,
                    )),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            ),
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
            OperatorEscalationRefusalKind::AlreadyClaimedOutput,
        ),
    ];

    // Act
    let evaluated = cases.map(
        |(case_name, params, expected_disposition, expected_refusal_kind)| {
            (
                case_name,
                OperatorEscalationError::try_new(params),
                expected_disposition,
                expected_refusal_kind,
            )
        },
    );

    // Assert
    for (case_name, result, expected_disposition, expected_refusal_kind) in evaluated {
        assert_eq!(
            result,
            Err(
                OperatorEscalationErrorValidationError::IncompatibleRefusalDisposition {
                    disposition: expected_disposition,
                    refusal_kind: expected_refusal_kind,
                }
            ),
            "{case_name}"
        );
    }
} // try_new_refuses_incompatible_refusal_disposition_pairs

/// Covers: XA-04, BRANCH-ERROR-TRY-NEW-UNEXPECTED-MEMBER-ON-UNSELECTED-IDENTIFIER
/// Contract: OperatorEscalationError::try_new rejects any Some(context_identifier) on UnselectedIdentifier with UnexpectedMemberOnUnselectedIdentifier while admitting member_identifier None.
/// Arrange: PreEffectFailure UnselectedIdentifier constructor bundle with member_identifier None, its expected OperatorEscalationError, and constructor bundles across every (context_identifier, refusal_identifier) pair in OperatorEscalationIdentifier::ALL with member_identifier Some(context_identifier).
/// Act: evaluate OperatorEscalationError::try_new across the absent-context bundle and all populated-context pairs.
/// Assert: absent-context bundle returns Ok(expected_absent_context_err) with member_identifier() == None, and every populated-context pair returns Err(UnexpectedMemberOnUnselectedIdentifier { context_identifier, refusal_identifier }).
#[test]
fn try_new_refuses_unexpected_member_on_unselected_identifier() {
    // Arrange
    let absent_context_params = build_operator_escalation_error_constructor_params(
        OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::UnselectedIdentifier {
                    identifier: OperatorEscalationIdentifier::Ipc,
                },
            )),
            member_identifier: Some(None),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        },
    );
    let expected_absent_context_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::UnselectedIdentifier {
                    identifier: OperatorEscalationIdentifier::Ipc,
                },
            )),
            member_identifier: Some(None),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let mut paired_params = Vec::new();
    for &context_identifier in &OperatorEscalationIdentifier::ALL {
        for &refusal_identifier in &OperatorEscalationIdentifier::ALL {
            let params = build_operator_escalation_error_constructor_params(
                OperatorEscalationErrorConstructorParamsOverrides {
                    disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                    cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                        OperatorEscalationRefusalDetail::UnselectedIdentifier {
                            identifier: refusal_identifier,
                        },
                    )),
                    member_identifier: Some(Some(context_identifier)),
                    ..OperatorEscalationErrorConstructorParamsOverrides::default()
                },
            );
            paired_params.push((context_identifier, refusal_identifier, params));
        }
    }

    // Act
    let absent_context_res = OperatorEscalationError::try_new(absent_context_params);
    let paired_results: Vec<_> = paired_params
        .into_iter()
        .map(|(context_identifier, refusal_identifier, params)| {
            (
                context_identifier,
                refusal_identifier,
                OperatorEscalationError::try_new(params),
            )
        })
        .collect();

    // Assert
    assert_eq!(absent_context_res, Ok(expected_absent_context_err));
    for (context_identifier, refusal_identifier, res) in paired_results {
        assert_eq!(
            res,
            Err(
                OperatorEscalationErrorValidationError::UnexpectedMemberOnUnselectedIdentifier {
                    context_identifier,
                    refusal_identifier,
                }
            )
        );
    }
} // try_new_refuses_unexpected_member_on_unselected_identifier

/// Covers: XA-04, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-INSPECT-PROPERTIES
/// Contract: OperatorEscalationError::try_new admits MemberSource under every disposition and compatible RefusalDetail values (including ObservedSettlementOutcome ReplayedFailure), seals all seven fields across thread boundaries, and exposes every property accessor without mutation.
/// Arrange: MemberSource errors across all four dispositions (moving one across std::thread::spawn) and a SettledPostEffectFailure ReplayedFailure error with explicit degraded_dependency, recovery_action, member_identifier, idempotency_key, and escalated_capability.
/// Act: construct via try_new / build_operator_escalation_error and read every property accessor.
/// Assert: all four MemberSource constructions succeed and move across threads, and every accessor on the ReplayedFailure error returns its exact sealed classification, optional context, or borrowed cause/refusal detail.
#[test]
fn try_new_admits_member_sources_and_compatible_refusal_details_and_exposes_properties() {
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        issued_at_unix_millis: Some(1_700_000_123_456),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let expected_detail = OperatorEscalationRefusalDetail::ReplayedFailure {
        outcome: observed_outcome,
    };

    // Act
    let moved_member_errors = OperatorEscalationDisposition::ALL.map(|disposition| {
        let member_err =
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                ..OperatorEscalationErrorConstructorParamsOverrides::default()
            });
        let moved = std::thread::spawn(move || member_err)
            .join()
            .expect("thread moving OperatorEscalationError completes cleanly");
        (disposition, moved)
    });
    let refusal_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                expected_detail.clone(),
            )),
            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
            recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
            member_identifier: Some(Some(OperatorEscalationIdentifier::Ipc)),
            idempotency_key: Some(Some(stage_key)),
            escalated_capability: Some(Some(EscalatedCapabilityKind::PaymentLock)),
        });

    // Assert
    for (disposition, moved) in moved_member_errors {
        assert_eq!(moved.disposition(), disposition);
        assert_eq!(
            moved.cause_kind(),
            OperatorEscalationCauseKind::MemberSource
        );
        assert_eq!(moved.refusal_detail(), None);
        assert_eq!(moved.refusal_kind(), None);
    }
    assert_eq!(
        refusal_err.disposition(),
        OperatorEscalationDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        refusal_err.cause(),
        &OperatorEscalationErrorCause::RefusalDetail(expected_detail.clone())
    );
    assert_eq!(
        refusal_err.cause_kind(),
        OperatorEscalationCauseKind::RefusalDetail
    );
    assert_eq!(refusal_err.refusal_detail(), Some(&expected_detail));
    assert_eq!(
        refusal_err.refusal_kind(),
        Some(OperatorEscalationRefusalKind::ReplayedSettlement)
    );
    assert_eq!(
        refusal_err.degraded_dependency(),
        DegradedDependencyKind::DurableStore
    );
    assert_eq!(
        refusal_err.recovery_action(),
        OperatorRecoveryAction::InspectStoreRootPermissions
    );
    assert_eq!(
        refusal_err.member_identifier(),
        Some(OperatorEscalationIdentifier::Ipc)
    );
    assert_eq!(refusal_err.idempotency_key(), Some(stage_key));
    assert_eq!(
        refusal_err.escalated_capability(),
        Some(EscalatedCapabilityKind::PaymentLock)
    );
    assert!(refusal_err.member_source().is_none());
} // try_new_admits_member_sources_and_compatible_refusal_details_and_exposes_properties

/// Covers: XA-04, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-HIT, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-TYPE-MISMATCH, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-ABSENT
/// Contract: downcast_member_source_ref recovers each boxed upstream error from declaration, boundary_wrappers, and protocol_products intact by shared reference, returns None when downcasting to a non-matching error type, and returns None on RefusalDetail causes.
/// Arrange: nine MemberSource errors wrapping concrete errors from declaration, secret_wrapper, single_use_wrapper, idempotency_primitives, deployment_identity, merkle_commitment, key_commitment, credential_forms, and intent_and_voucher_forms, plus one RefusalDetail error.
/// Act: invoke member_source() and downcast_member_source_ref() with both matching and non-matching target error types.
/// Assert: MemberSource exposes Some from member_source(), every matching downcast equals Some(&expected_inner), every non-matching downcast equals None, and RefusalDetail yields None for both member_source() and downcast_member_source_ref().
#[test]
fn downcast_member_source_ref_recovers_matching_upstream_errors_and_returns_none_on_mismatch_or_refusal()
 {
    // Arrange
    let decl_inner = OperatorEscalationDeclarationError::EmptyAcceptedAlertForms;
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let single_use_inner = SingleUseWrapperError::ZeroDeclaredByteLength;
    let idem_inner = IdempotencyPrimitiveError::ZeroFencingToken;
    let dep_inner = DeploymentIdentityError::ZeroDeploymentId;
    let merkle_inner = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let kc_inner = KeyCommitmentError::EmptyProductEncoding;
    let cred_inner = CredentialFormsError::UnknownWireCode {
        domain: CredentialFormsDomain::CredentialForm,
        wire_code: 99,
    };
    let iv_inner = IntentAndVoucherFormsError::ZeroVoucherNonce;

    let decl_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                decl_inner.clone(),
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let secret_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                secret_inner,
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let single_use_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                single_use_inner,
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let idem_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                idem_inner,
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let dep_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                dep_inner.clone(),
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let merkle_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                merkle_inner.clone(),
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let kc_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                kc_inner.clone(),
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let cred_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                cred_inner.clone(),
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let iv_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                iv_inner.clone(),
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let refusal_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::KeyPayloadMismatch,
            )),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });

    // Act
    let decl_has_source = decl_err.member_source().is_some();
    let decl_hit = decl_err.downcast_member_source_ref::<OperatorEscalationDeclarationError>();
    let decl_mismatch = decl_err.downcast_member_source_ref::<SecretWrapperError>();
    let secret_hit = secret_err.downcast_member_source_ref::<SecretWrapperError>();
    let single_use_hit = single_use_err.downcast_member_source_ref::<SingleUseWrapperError>();
    let idem_hit = idem_err.downcast_member_source_ref::<IdempotencyPrimitiveError>();
    let dep_hit = dep_err.downcast_member_source_ref::<DeploymentIdentityError>();
    let merkle_hit = merkle_err.downcast_member_source_ref::<MerkleCommitmentError>();
    let kc_hit = kc_err.downcast_member_source_ref::<KeyCommitmentError>();
    let cred_hit = cred_err.downcast_member_source_ref::<CredentialFormsError>();
    let iv_hit = iv_err.downcast_member_source_ref::<IntentAndVoucherFormsError>();
    let refusal_has_source = refusal_err.member_source().is_some();
    let refusal_downcast = refusal_err.downcast_member_source_ref::<SecretWrapperError>();

    // Assert
    assert!(decl_has_source);
    assert_eq!(decl_hit, Some(&decl_inner));
    assert_eq!(decl_mismatch, None);
    assert_eq!(secret_hit, Some(&secret_inner));
    assert_eq!(single_use_hit, Some(&single_use_inner));
    assert_eq!(idem_hit, Some(&idem_inner));
    assert_eq!(dep_hit, Some(&dep_inner));
    assert_eq!(merkle_hit, Some(&merkle_inner));
    assert_eq!(kc_hit, Some(&kc_inner));
    assert_eq!(cred_hit, Some(&cred_inner));
    assert_eq!(iv_hit, Some(&iv_inner));
    assert!(!refusal_has_source);
    assert_eq!(refusal_downcast, None);
} // downcast_member_source_ref_recovers_matching_upstream_errors_and_returns_none_on_mismatch_or_refusal

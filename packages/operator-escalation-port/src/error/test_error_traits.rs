//! Unit tests for [`super::OperatorEscalationError`] trait implementations (`PartialEq`/`Eq` outer equality, secret-free `Display` and `Debug`, and `std::error::Error::source` trait upcasting).

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_observed_service_settlement, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
    OperatorRecoveryAction,
};

use super::{
    OPERATOR_ESCALATION_CAPABILITY_NAME, OperatorEscalationDisposition,
    OperatorEscalationErrorCause, OperatorEscalationErrorConstructorParamsOverrides,
    OperatorEscalationRefusalDetail, build_operator_escalation_error,
};

/// Covers: XA-04, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: OperatorEscalationError::eq compares disposition, cause (outer-equal across opaque member sources and value-equal across refusal details), degraded_dependency, recovery_action, member_identifier, idempotency_key, and escalated_capability.
/// Arrange: baseline MemberSource error, an outer-equal MemberSource peer carrying a distinct concrete error type, seven single-field variations mutating each of the seven owned fields one at a time, and two RefusalDetail errors carrying distinct refusal details.
/// Act: compare baseline against the outer-equal peer and against every single-field variation, and compare the two distinct RefusalDetail errors via PartialEq::eq.
/// Assert: baseline equals outer_equal_peer, baseline differs from all seven single-field variations, and refusal_left differs from refusal_right.
#[test]
fn outer_equality_agrees_across_distinct_opaque_sources_and_distinguishes_every_owned_field() {
    // Arrange
    let baseline = build_operator_escalation_error(
        OperatorEscalationErrorConstructorParamsOverrides::default(),
    );
    let outer_equal_peer =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                SecretWrapperError::EmptyDigestKey,
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let different_disposition =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let different_cause =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::KeyPayloadMismatch,
            )),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let different_dependency =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let different_recovery =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            recovery_action: Some(OperatorRecoveryAction::RestoreQuorumRpcConnectivity),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let different_member =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            member_identifier: Some(None),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let alternate_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_999_999_999),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let different_key =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            idempotency_key: Some(Some(alternate_key)),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let different_capability =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            escalated_capability: Some(Some(EscalatedCapabilityKind::ClaimStage)),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let refusal_left =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::KeyPayloadMismatch,
            )),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let refusal_right =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });

    // Act
    let matches_outer_peer = baseline == outer_equal_peer;
    let matches_different_disposition = baseline == different_disposition;
    let matches_different_cause = baseline == different_cause;
    let matches_different_dependency = baseline == different_dependency;
    let matches_different_recovery = baseline == different_recovery;
    let matches_different_member = baseline == different_member;
    let matches_different_key = baseline == different_key;
    let matches_different_capability = baseline == different_capability;
    let distinct_refusals_equal = refusal_left == refusal_right;

    // Assert
    assert!(matches_outer_peer);
    assert!(!matches_different_disposition);
    assert!(!matches_different_cause);
    assert!(!matches_different_dependency);
    assert!(!matches_different_recovery);
    assert!(!matches_different_member);
    assert!(!matches_different_key);
    assert!(!matches_different_capability);
    assert!(!distinct_refusals_equal);
} // outer_equality_agrees_across_distinct_opaque_sources_and_distinguishes_every_owned_field

/// Covers: XA-04, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: OperatorEscalationError::fmt formats OPERATOR_ESCALATION_CAPABILITY_NAME ("operator_escalation"), disposition, degraded_dependency, recovery_action, optional capability/member/idempotency context, and "cause=member_source" or canonical refusal-detail metadata without interpolating free-form member error text or raw bytes.
/// Arrange: MemberSource error wrapping std::io::Error::other("RAW_FREE_FORM_MEMBER_SECRET_PAYLOAD") with non-default DurableStore dependency, InspectStoreRootPermissions recovery action, and populated optional context, plus six RefusalDetail errors covering every variant (including ReplayedFailure carrying raw observed_fact_bytes and fencing token sequence 19) with absent optional context.
/// Act: format Display and Debug on the MemberSource error and Display on all six RefusalDetail errors.
/// Assert: OPERATOR_ESCALATION_CAPABILITY_NAME equals "operator_escalation", every Display string contains "capability=operator_escalation", canonical disposition/dependency/recovery spellings, and expected cause metadata while omitting free-form member text and raw fact bytes, RefusalDetail cases omit absent optional context tags, and MemberSource Debug omits free-form member text.
#[test]
fn display_formats_secret_free_diagnostics_for_member_sources_and_every_refusal_detail() {
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
        issued_at_unix_millis: Some(1_700_555_000_777),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let member_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::AmbiguousInFlightFailure),
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                std::io::Error::other("RAW_FREE_FORM_MEMBER_SECRET_PAYLOAD"),
            ))),
            degraded_dependency: Some(DegradedDependencyKind::DurableStore),
            recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
            idempotency_key: Some(Some(stage_key)),
            escalated_capability: Some(Some(EscalatedCapabilityKind::ServiceLifecycle)),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(19_u64),
    });
    let observed_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(token),
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    observed_fact_bytes: Some(b"RAW_OBSERVED_FACT_BYTES".to_vec()),
                    ..ObservedServiceSettlementConstructorParamsOverrides::default()
                },
            )),
            ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
        });
    let refusal_cases = [
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE: ReceiptFormRefusal",
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                        expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                        received_form:
                            OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert,
                    },
                )),
                member_identifier: Some(None),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..OperatorEscalationErrorConstructorParamsOverrides::default()
            }),
            "value_refusal",
            &[
                "receipt_form_refusal",
                "incident_alert",
                "alert_chain_pq_protocol_compensation_failure",
            ][..],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE: UnselectedIdentifier",
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::UnselectedIdentifier {
                        identifier: OperatorEscalationIdentifier::Ipc,
                    },
                )),
                member_identifier: Some(None),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..OperatorEscalationErrorConstructorParamsOverrides::default()
            }),
            "pre_effect_failure",
            &["unselected_identifier", "operator_escalation_ipc"][..],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE: ReplayedFailure",
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
                cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::ReplayedFailure {
                        outcome: observed_outcome,
                    },
                )),
                member_identifier: Some(None),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..OperatorEscalationErrorConstructorParamsOverrides::default()
            }),
            "settled_post_effect_failure",
            &["replayed_failure", "v1", "19"][..],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE: LiveLeaseConflict",
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
                cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::LiveLeaseConflict,
                )),
                member_identifier: Some(None),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..OperatorEscalationErrorConstructorParamsOverrides::default()
            }),
            "pre_effect_failure",
            &["live_lease_conflict"][..],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE: KeyPayloadMismatch",
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::KeyPayloadMismatch,
                )),
                member_identifier: Some(None),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..OperatorEscalationErrorConstructorParamsOverrides::default()
            }),
            "value_refusal",
            &["key_payload_mismatch"][..],
        ),
        (
            "BRANCH-ERROR-DISPLAY-SECRET-FREE: AlreadyClaimedSingleUseOutput",
            build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
                disposition: Some(OperatorEscalationDisposition::SettledPostEffectFailure),
                cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                    OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput,
                )),
                member_identifier: Some(None),
                idempotency_key: Some(None),
                escalated_capability: Some(None),
                ..OperatorEscalationErrorConstructorParamsOverrides::default()
            }),
            "settled_post_effect_failure",
            &["already_claimed_single_use_output"][..],
        ),
    ];

    // Act
    let member_display = member_err.to_string();
    let member_debug = format!("{member_err:?}");
    let rendered_refusals: Vec<(&str, String, &str, &[&str])> = refusal_cases
        .iter()
        .map(|(case_name, err, expected_disposition, expected_tokens)| {
            (
                *case_name,
                err.to_string(),
                *expected_disposition,
                *expected_tokens,
            )
        })
        .collect();

    // Assert
    assert_eq!(OPERATOR_ESCALATION_CAPABILITY_NAME, "operator_escalation");
    assert!(member_display.contains("capability=operator_escalation"));
    assert!(member_display.contains("ambiguous_in_flight_failure"));
    assert!(member_display.contains("durable_store"));
    assert!(member_display.contains("inspect_store_root_permissions"));
    assert!(member_display.contains("service_lifecycle"));
    assert!(member_display.contains("operator_escalation_ipc"));
    assert!(member_display.contains("saga_finalizer"));
    assert!(member_display.contains("1700555000777"));
    assert!(member_display.contains("cause=member_source"));
    assert!(!member_display.contains("RAW_FREE_FORM_MEMBER_SECRET_PAYLOAD"));
    assert!(!member_debug.contains("RAW_FREE_FORM_MEMBER_SECRET_PAYLOAD"));

    for (case_name, rendered, expected_disposition, expected_tokens) in rendered_refusals {
        assert!(
            rendered.contains("capability=operator_escalation"),
            "{case_name}: missing capability name in `{rendered}`"
        );
        assert!(
            rendered.contains(expected_disposition),
            "{case_name}: missing `{expected_disposition}` in `{rendered}`"
        );
        assert!(
            rendered.contains("local_ipc_channel"),
            "{case_name}: missing `local_ipc_channel` in `{rendered}`"
        );
        assert!(
            rendered.contains("run_guided_repair"),
            "{case_name}: missing `run_guided_repair` in `{rendered}`"
        );
        assert!(
            !rendered.contains("escalated_capability="),
            "{case_name}: unexpected `escalated_capability=` in `{rendered}`"
        );
        assert!(
            !rendered.contains("member="),
            "{case_name}: unexpected `member=` in `{rendered}`"
        );
        assert!(
            !rendered.contains("idempotency_scope="),
            "{case_name}: unexpected `idempotency_scope=` in `{rendered}`"
        );
        assert!(
            !rendered.contains("issued_at_unix_millis="),
            "{case_name}: unexpected `issued_at_unix_millis=` in `{rendered}`"
        );
        assert!(
            !rendered.contains("RAW_OBSERVED_FACT_BYTES"),
            "{case_name}: leaked raw fact bytes in `{rendered}`"
        );
        for token_str in expected_tokens {
            assert!(
                rendered.contains(token_str),
                "{case_name}: expected `{token_str}` in `{rendered}`"
            );
        }
    }
} // display_formats_secret_free_diagnostics_for_member_sources_and_every_refusal_detail

/// Covers: XA-04, BRANCH-ERROR-STD-SOURCE-MEMBER, BRANCH-ERROR-STD-SOURCE-NONE
/// Contract: std::error::Error::source upcasts MemberSource by shared reference without as conversions and returns None on RefusalDetail.
/// Arrange: MemberSource error wrapping OperatorEscalationDeclarationError::IrreversibleSideEffectRequired and RefusalDetail error carrying LiveLeaseConflict.
/// Act: invoke std::error::Error::source() on both errors and downcast the MemberSource trait object.
/// Assert: MemberSource source() downcasts to Some(&OperatorEscalationDeclarationError::IrreversibleSideEffectRequired) and RefusalDetail source() is None.
#[test]
fn std_error_source_upcasts_member_source_and_returns_none_on_refusal_detail() {
    // Arrange
    let expected_inner = OperatorEscalationDeclarationError::IrreversibleSideEffectRequired;
    let member_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            cause: Some(OperatorEscalationErrorCause::MemberSource(Box::new(
                expected_inner.clone(),
            ))),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });
    let refusal_err =
        build_operator_escalation_error(OperatorEscalationErrorConstructorParamsOverrides {
            disposition: Some(OperatorEscalationDisposition::PreEffectFailure),
            cause: Some(OperatorEscalationErrorCause::RefusalDetail(
                OperatorEscalationRefusalDetail::LiveLeaseConflict,
            )),
            ..OperatorEscalationErrorConstructorParamsOverrides::default()
        });

    // Act
    let recovered = member_err
        .source()
        .and_then(|cause| cause.downcast_ref::<OperatorEscalationDeclarationError>());
    let refusal_source = refusal_err.source();

    // Assert
    assert_eq!(recovered, Some(&expected_inner));
    assert!(refusal_source.is_none());
} // std_error_source_upcasts_member_source_and_returns_none_on_refusal_detail

//! Unit tests for `ClaimStageReconcileError` failure dispositions, `Error::source` downcasting, consuming extractors, and secret-free `Debug`/`Display` formatting in [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, SettlementOutcomeRecordVersion,
    build_execution_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, ServiceDeduplicationForm,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyMemberErrorParams, PreCustodyMemberErrorParams, PreCustodyRefusalErrorParams,
    ReplayedFailureErrorParams, build_key_payload_mismatch_context,
    build_live_lease_conflict_context, build_record_already_settled_context,
    build_record_not_found_context, build_superseded_fencing_token_context,
};
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteMemberError;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::acceptance::ClaimStageCompositionRefusal;
use crate::declaration::{ClaimStageIdentifier, ClaimStageOperation};
use crate::error::{
    ClaimStagePostEffectMemberErrorParamsOverrides, ClaimStagePostEffectMemberOutcome,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectMemberErrorParamsOverrides,
    ClaimStageSettledRecoveryAction, ClaimStageUnconsumedInputs, StubClaimStageMemberError,
    StubClaimStageMemberErrorParamsOverrides, build_claim_stage_post_effect_member_error,
    build_claim_stage_pre_effect_member_error, build_stub_claim_stage_member_error,
};
use crate::port::{
    ClaimStageCallFuture, ClaimStageObservationFuture, ClaimStageObservationParams,
    ClaimStageObservationPayload, ClaimStagePayload, ClaimStagePortParams, IClaimStagePort,
};

use super::interface::{
    ClaimStageReconcileDeps, ClaimStageReconcileDomain, ClaimStageReconcileError,
    ClaimStageReconcileFailureDisposition, ClaimStageReconcileIdentifierError,
    ClaimStageReconcileOutcome, ClaimStageRegisteredReconcileMember,
};
use super::mock::{
    ClaimStageReconcileDepsOverrides, build_already_settled_claim_output,
    build_claim_stage_reconcile_deps, build_claim_stage_registered_reconcile_member,
    build_settled_claim_output_reconciliation, build_settled_claim_refusal_reconciliation,
};

struct PrivateSentinelPort {
    private_sentinel: &'static str,
}

impl IClaimStagePort for PrivateSentinelPort {
    fn invoke<'a>(
        &'a self,
        _params: ClaimStagePortParams,
        _payload: ClaimStagePayload,
    ) -> ClaimStageCallFuture<'a> {
        let _ = self.private_sentinel;
        Box::pin(std::future::ready(Err(
            build_claim_stage_pre_effect_member_error(Default::default()),
        )))
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: ClaimStageObservationParams,
        _payload: ClaimStageObservationPayload,
    ) -> ClaimStageObservationFuture<'a> {
        let _ = self.private_sentinel;
        Box::pin(std::future::ready(Err(
            build_claim_stage_pre_effect_member_error(Default::default()),
        )))
    }
}

/// Covers: XA-03@v3, BRANCH-ERROR-DISPOSITION-PRE-DISPATCH
/// Contract: all six pre-dispatch ClaimStageReconcileError variants classify as PreDispatchRefusal with requires_operator_escalation() == false.
/// Arrange: ZeroStartTimestamp, UnselectedMember, RegisteredMemberMismatch, Acceptance, StageKeyScopeMismatch, and DeduplicationPlanMismatch.
/// Act: evaluate disposition() and requires_operator_escalation() on each variant.
/// Assert: every variant returns PreDispatchRefusal and false.
#[test]
fn pre_dispatch_errors_classify_as_pre_dispatch_refusal_without_escalation() {
    // Arrange
    let errors = [
        ClaimStageReconcileError::ZeroStartTimestamp,
        ClaimStageReconcileError::UnselectedMember {
            member_id: ClaimStageIdentifier::EscrowClaim,
        },
        ClaimStageReconcileError::RegisteredMemberMismatch {
            requested_member_id: ClaimStageIdentifier::EscrowClaim,
            declaration_member_id: ClaimStageIdentifier::EscrowClaim,
        },
        ClaimStageReconcileError::Acceptance(ClaimStageCompositionRefusal::OperationMismatch {
            declaration_operation: ClaimStageOperation::ClaimEscrow,
            plan_operation: ClaimStageOperation::AddSidecar,
        }),
        ClaimStageReconcileError::StageKeyScopeMismatch {
            expected_scope: ExecutionIdempotencyScopeKind::StageExecution,
            actual_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        },
        ClaimStageReconcileError::DeduplicationPlanMismatch {
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::AddSidecar,
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
        },
    ];

    // Act & Assert
    for err in &errors {
        assert_eq!(
            err.disposition(),
            ClaimStageReconcileFailureDisposition::PreDispatchRefusal
        );
        assert!(!err.requires_operator_escalation());
    }
} // pre_dispatch_errors_classify_as_pre_dispatch_refusal_without_escalation

/// Covers: XA-03@v3, BRANCH-ERROR-DISPOSITION-STORE-CLASSIFICATION
/// Contract: ClaimStageReconcileError::IdempotencyStore maps ReplayedFailure onto SettledRefusalReplay, LiveLeaseConflict/SupersededFencingToken/RecordAlreadySettled onto LiveLeaseDeferral, PreEffectFailure onto TransientRetry, and remaining store failures onto OperatorEscalation.
/// Arrange: IdempotencyStoreError instances across ReplayedFailure, LiveLeaseConflict, SupersededFencingToken, RecordAlreadySettled, PreEffectFailure, RecordNotFound, KeyPayloadMismatch, ValueRefusal member error, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: wrap each in ClaimStageReconcileError::IdempotencyStore and read disposition() and requires_operator_escalation().
/// Assert: every case produces its exact expected disposition and escalation boolean.
#[test]
fn store_error_classification_maps_every_refusal_and_disposition() {
    // Arrange
    let op = IdempotencyStoreOperationKind::ResumeStageByKey;
    let replayed = IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: op,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        observed_outcome: build_observed_settlement_outcome_record(Default::default()),
    });
    let live_conflict =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: op,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let superseded =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                build_superseded_fencing_token_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let already_settled =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                build_record_already_settled_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let transient = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: op,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(
            IdempotencyStoreSubstituteMemberError::StorageBackendOffline { operation_kind: op },
        ),
        unconsumed_single_use_slots: Vec::new(),
    });
    let not_found = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: op,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
            build_record_not_found_context(Default::default()),
        )),
        unconsumed_single_use_slots: Vec::new(),
    });
    let mismatch = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: op,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
            build_key_payload_mismatch_context(Default::default()),
        )),
        unconsumed_single_use_slots: Vec::new(),
    });
    let unreadable = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: op,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(
            IdempotencyStoreSubstituteMemberError::UnreadableRetainedRecordVersion {
                unsupported_version_tag: 255_u8,
            },
        ),
        unconsumed_single_use_slots: Vec::new(),
    });
    let post_effect =
        IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
            disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                },
            ),
        });
    let ambiguous = IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
        disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            },
        ),
    });

    let cases = [
        (
            replayed,
            ClaimStageReconcileFailureDisposition::SettledRefusalReplay,
            false,
        ),
        (
            live_conflict,
            ClaimStageReconcileFailureDisposition::LiveLeaseDeferral,
            false,
        ),
        (
            superseded,
            ClaimStageReconcileFailureDisposition::LiveLeaseDeferral,
            false,
        ),
        (
            already_settled,
            ClaimStageReconcileFailureDisposition::LiveLeaseDeferral,
            false,
        ),
        (
            transient,
            ClaimStageReconcileFailureDisposition::TransientRetry,
            false,
        ),
        (
            not_found,
            ClaimStageReconcileFailureDisposition::OperatorEscalation,
            true,
        ),
        (
            mismatch,
            ClaimStageReconcileFailureDisposition::OperatorEscalation,
            true,
        ),
        (
            unreadable,
            ClaimStageReconcileFailureDisposition::OperatorEscalation,
            true,
        ),
        (
            post_effect,
            ClaimStageReconcileFailureDisposition::OperatorEscalation,
            true,
        ),
        (
            ambiguous,
            ClaimStageReconcileFailureDisposition::OperatorEscalation,
            true,
        ),
    ];

    // Act & Assert
    for (store_err, expected_disposition, expected_escalate) in cases {
        let wrapped = ClaimStageReconcileError::IdempotencyStore(Box::new(store_err));
        assert_eq!(wrapped.disposition(), expected_disposition);
        assert_eq!(wrapped.requires_operator_escalation(), expected_escalate);
    }
} // store_error_classification_maps_every_refusal_and_disposition

/// Covers: XA-03@v3, BRANCH-ERROR-DISPOSITION-CLAIM-STAGE-CLASSIFICATION, BRANCH-ERROR-DISPOSITION-UNRESOLVABLE-CONSISTENCY@v3
/// Contract: ClaimStage maps PreEffectFailure onto TransientRetry and ValueRefusal/SettledPostEffectFailure/AmbiguousInFlightFailure onto OperatorEscalation, and all seven unresolvable-consistency variants classify as OperatorEscalation.
/// Arrange: ClaimStageError across all four dispositions plus all seven unresolvable-consistency ClaimStageReconcileError variants.
/// Act: evaluate disposition() and requires_operator_escalation() on each error.
/// Assert: PreEffectFailure yields TransientRetry (false) and every other ClaimStageError or consistency error yields OperatorEscalation (true).
#[test]
fn claim_stage_and_consistency_errors_classify_deterministically() {
    // Arrange
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let pre_effect_claim =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            ..Default::default()
        });
    let value_refusal_claim =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::ValueRefusal),
            ..Default::default()
        });
    let settled_post_claim = build_claim_stage_post_effect_member_error(
        ClaimStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(ClaimStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: ClaimStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
            }),
            ..Default::default()
        },
    );
    let ambiguous_claim = build_claim_stage_post_effect_member_error(
        ClaimStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(ClaimStagePostEffectMemberOutcome::AmbiguousInFlight),
            ..Default::default()
        },
    );

    let escalation_errors = [
        ClaimStageReconcileError::ClaimStage(Box::new(value_refusal_claim)),
        ClaimStageReconcileError::ClaimStage(Box::new(settled_post_claim)),
        ClaimStageReconcileError::ClaimStage(Box::new(ambiguous_claim)),
        ClaimStageReconcileError::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        },
        ClaimStageReconcileError::MissingRecordedDeduplication {
            stage_key: Box::new(stage_key),
            operation: ClaimStageOperation::ClaimEscrow,
            active_fencing_token: FencingToken::initial(),
        },
        ClaimStageReconcileError::RecordedDeduplicationMismatch {
            stage_key: Box::new(stage_key),
            operation: ClaimStageOperation::ClaimEscrow,
            recorded_form: ServiceDeduplicationForm::HostScopedLabel,
        },
        ClaimStageReconcileError::ObservedOutputFormMismatch {
            stage_key: Box::new(stage_key),
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::AddSidecar,
            expected_slots: BTreeMap::new(),
            actual_slots: BTreeMap::new(),
        },
        ClaimStageReconcileError::ObservedVersionDowngraded {
            stage_key: Box::new(stage_key),
            expected_minimum: SettlementOutcomeRecordVersion::V1,
            actual_version: SettlementOutcomeRecordVersion::V1,
        },
        ClaimStageReconcileError::SettlementBeforeStageKey {
            stage_key: Box::new(stage_key),
            issued_at_unix_millis: 1_700_000_000_000,
            settled_at_unix_millis: 1_699_999_999_000,
        },
        ClaimStageReconcileError::ObservedOutputEncodingInvalid {
            stage_key: Box::new(stage_key),
            operation: ClaimStageOperation::ClaimEscrow,
        },
    ];
    let transient = ClaimStageReconcileError::ClaimStage(Box::new(pre_effect_claim));

    // Act & Assert
    assert_eq!(
        transient.disposition(),
        ClaimStageReconcileFailureDisposition::TransientRetry
    );
    assert!(!transient.requires_operator_escalation());
    for err in &escalation_errors {
        assert_eq!(
            err.disposition(),
            ClaimStageReconcileFailureDisposition::OperatorEscalation
        );
        assert!(err.requires_operator_escalation());
    }
} // claim_stage_and_consistency_errors_classify_deterministically

/// Covers: XA-03@v3, BRANCH-ERROR-EXTRACTORS-AND-SOURCE
/// Contract: Error::source delegates to Acceptance, IdempotencyStore, and ClaimStage (preserving opaque member-source downcasting across both families) and returns None on locally originated variants; into_claim_stage_error and into_idempotency_store_error extract their inner errors by move intact and return None otherwise.
/// Arrange: Acceptance, IdempotencyStore (carrying IdempotencyStoreSubstituteMemberError), ClaimStage (carrying StubClaimStageMemberError and unconsumed ClaimEscrow single-use inputs), and local ZeroStartTimestamp errors.
/// Act: inspect source() chains, downcast opaque member errors, and consume each variant via into_claim_stage_error and into_idempotency_store_error.
/// Assert: exact source() delegation and downcasting across both families, intact by-move single-use extraction, and None on non-matching variants.
#[test]
fn error_source_downcasting_and_consuming_extractors_preserve_inner_errors() {
    // Arrange
    let stub_member =
        build_stub_claim_stage_member_error(StubClaimStageMemberErrorParamsOverrides {
            label: Some("reconcile_opaque_member".to_owned()),
            detail_code: Some(404),
        });
    let claim_err =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(stub_member.clone())),
            ..Default::default()
        });
    let store_member = IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
    };
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(store_member),
        unconsumed_single_use_slots: Vec::new(),
    });
    let accept_err = ClaimStageReconcileError::Acceptance(
        ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember {
            member_id: ClaimStageIdentifier::EscrowClaim,
        },
    );
    let wrapped_claim = ClaimStageReconcileError::ClaimStage(Box::new(claim_err));
    let wrapped_store = ClaimStageReconcileError::IdempotencyStore(Box::new(store_err));
    let local_err = ClaimStageReconcileError::ZeroStartTimestamp;

    // Act
    let accept_source_matches = accept_err
        .source()
        .and_then(|s| s.downcast_ref::<ClaimStageCompositionRefusal>())
        == Some(&ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember {
            member_id: ClaimStageIdentifier::EscrowClaim,
        });
    let claim_opaque = wrapped_claim
        .source()
        .and_then(Error::source)
        .and_then(|s| s.downcast_ref::<StubClaimStageMemberError>())
        .cloned();
    let store_opaque = wrapped_store
        .source()
        .and_then(Error::source)
        .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteMemberError>())
        .copied();
    let local_source_is_none = local_err.source().is_none();

    let extracted_claim = wrapped_claim.into_claim_stage_error();
    let extracted_store = wrapped_store.into_idempotency_store_error();
    let wrong_claim = accept_err.into_claim_stage_error();
    let wrong_store = local_err.into_idempotency_store_error();

    // Assert
    assert!(accept_source_matches);
    assert_eq!(claim_opaque, Some(stub_member));
    assert_eq!(store_opaque, Some(store_member));
    assert!(local_source_is_none);
    let inner_claim = extracted_claim.expect("ClaimStage variant extracts intact ClaimStageError");
    assert!(matches!(
        inner_claim.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::ClaimEscrow(_)
    ));
    let inner_store =
        extracted_store.expect("IdempotencyStore variant extracts intact IdempotencyStoreError");
    assert_eq!(
        inner_store.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&store_member)
    );
    assert!(wrong_claim.is_none());
    assert!(wrong_store.is_none());
} // error_source_downcasting_and_consuming_extractors_preserve_inner_errors

/// Covers: XA-03@v3, PC-06@v3, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE@v3
/// Contract: Debug and Display across ClaimStageRegisteredReconcileMember, ClaimStageReconcileDeps, ClaimStageReconcileIdentifierError, ClaimStageReconcileOutcome, and ClaimStageReconcileError emit closed identifier spellings, declaration metadata, form descriptors, FencingToken sequences, and timestamps alone while omitting private concrete state and raw secret bytes.
/// Arrange: PrivateSentinelPort holding a private sentinel string inside ClaimStageRegisteredReconcileMember and ClaimStageReconcileDeps, identifier error variants, all four ClaimStageReconcileOutcome arms, and ClaimStageReconcileError variants.
/// Act: format each value via Debug and Display.
/// Assert: formatted output includes expected metadata and closed spellings while omitting the private sentinel string and raw secret payload bytes.
#[test]
fn debug_and_display_render_metadata_only_without_private_state_or_secrets() {
    // Arrange
    let sentinel = "PRIVATE_CONCRETE_SENTINEL_99AA";
    let member: ClaimStageRegisteredReconcileMember = build_claim_stage_registered_reconcile_member(
        Arc::new(PrivateSentinelPort {
            private_sentinel: sentinel,
        }),
        Default::default(),
    );
    let deps: ClaimStageReconcileDeps =
        build_claim_stage_reconcile_deps(ClaimStageReconcileDepsOverrides {
            claim_members: Some(BTreeMap::from([(
                ClaimStageIdentifier::EscrowClaim,
                member.clone(),
            )])),
            ..Default::default()
        });
    let id_err_name = ClaimStageReconcileIdentifierError::UnrecognizedName {
        domain: ClaimStageReconcileDomain::FailureDisposition,
        unrecognized_name: "bad_disp".to_owned(),
    };
    let id_err_code = ClaimStageReconcileIdentifierError::InvalidWireCode {
        domain: ClaimStageReconcileDomain::OutcomeKind,
        wire_code: 0_u8,
    };
    let already_outcome = ClaimStageReconcileOutcome::AlreadySettled(Box::new(
        build_already_settled_claim_output(Default::default()),
    ));
    let observed_outcome = ClaimStageReconcileOutcome::ObservedOutput(Box::new(
        build_settled_claim_output_reconciliation(Default::default()),
    ));
    let refusal_outcome = ClaimStageReconcileOutcome::ObservedRefusal(Box::new(
        build_settled_claim_refusal_reconciliation(Default::default()),
    ));
    let reexec_outcome = ClaimStageReconcileOutcome::ReexecutedOutput(Box::new(
        build_settled_claim_output_reconciliation(Default::default()),
    ));
    let reconcile_err = ClaimStageReconcileError::MissingRecordedDeduplication {
        stage_key: Box::new(build_execution_stage_idempotency_key(Default::default())),
        operation: ClaimStageOperation::ClaimEscrow,
        active_fencing_token: FencingToken::initial(),
    };

    // Act
    let member_dbg = format!("{member:?}");
    let deps_dbg = format!("{deps:?}");
    let id_name_disp = format!("{id_err_name}");
    let id_code_disp = format!("{id_err_code}");
    let already_dbg = format!("{already_outcome:?}");
    let observed_dbg = format!("{observed_outcome:?}");
    let refusal_dbg = format!("{refusal_outcome:?}");
    let reexec_dbg = format!("{reexec_outcome:?}");
    let err_dbg = format!("{reconcile_err:?}");
    let err_disp = format!("{reconcile_err}");

    // Assert
    assert!(member_dbg.contains("ClaimStageRegisteredReconcileMember"));
    assert!(member_dbg.contains("EscrowClaim"));
    assert!(!member_dbg.contains(sentinel));
    assert!(deps_dbg.contains("ClaimStageReconcileDeps"));
    assert!(!deps_dbg.contains(sentinel));
    assert!(id_name_disp.contains("failure_disposition"));
    assert!(id_name_disp.contains("bad_disp"));
    assert!(id_err_name.source().is_none());
    assert!(id_code_disp.contains("outcome_kind"));
    assert!(id_code_disp.contains('0'));
    assert!(id_err_code.source().is_none());
    assert!(already_dbg.contains("already_settled"));
    assert!(observed_dbg.contains("observed_output"));
    assert!(refusal_dbg.contains("observed_refusal"));
    assert!(reexec_dbg.contains("reexecuted_output"));
    assert!(err_dbg.contains("operator_escalation"));
    assert!(err_disp.contains("operator_escalation"));
    assert!(err_disp.contains("claim_escrow"));
} // debug_and_display_render_metadata_only_without_private_state_or_secrets

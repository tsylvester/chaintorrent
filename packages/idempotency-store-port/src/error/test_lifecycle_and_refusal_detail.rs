//! Unit tests proving fallible lifecycle refusal contexts, `IdempotencyStorePreCustodyRefusal`, and `IdempotencyStoreRefusalDetail` in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, ServiceDeduplicationForm,
    ServiceDeduplicationIdentityOverrides, build_idempotency_outcome_record,
    build_observed_settlement_outcome_record, build_service_deduplication_identity,
};

use super::interface::{
    AlreadyClaimedOutputContext, AlreadyClaimedOutputContextConstructorParams,
    AlreadyClaimedOutputContextReturn, DeduplicationConflictProjection,
    DeduplicationDescriptorSummary, IdempotencyStoreErrorBuildReason,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalKind,
    RecordAlreadySettledContext, RecordAlreadySettledContextConstructorParams,
    RecordAlreadySettledContextReturn, RecordNotFoundContext,
    RecordNotFoundContextConstructorParams, RecordNotFoundContextReturn, RecordNotSettledContext,
    RecordNotSettledContextConstructorParams, RecordNotSettledContextReturn,
};
use super::mock::{
    AlreadyClaimedOutputContextConstructorParamsOverrides,
    KeyPayloadMismatchContextConstructorParamsOverrides,
    RecordAlreadySettledContextConstructorParamsOverrides,
    RecordNotFoundContextConstructorParamsOverrides,
    RecordNotSettledContextConstructorParamsOverrides, build_already_claimed_output_context,
    build_already_claimed_output_context_constructor_params, build_key_payload_mismatch_context,
    build_lease_lapsed_context, build_live_lease_conflict_context,
    build_receipt_form_refusal_context, build_record_already_settled_context,
    build_record_already_settled_context_constructor_params, build_record_not_found_context,
    build_record_not_found_context_constructor_params, build_record_not_settled_context,
    build_record_not_settled_context_constructor_params, build_superseded_fencing_token_context,
};

struct NotFoundRow {
    case_name: &'static str,
    params: RecordNotFoundContextConstructorParams,
    expected: RecordNotFoundContextReturn,
}

struct NotSettledRow {
    case_name: &'static str,
    params: RecordNotSettledContextConstructorParams,
    expected: RecordNotSettledContextReturn,
}

struct AlreadySettledRow {
    case_name: &'static str,
    params: RecordAlreadySettledContextConstructorParams,
    expected: RecordAlreadySettledContextReturn,
}

struct ClaimedOutputRow {
    case_name: &'static str,
    params: AlreadyClaimedOutputContextConstructorParams,
    expected: AlreadyClaimedOutputContextReturn,
}

/// Covers: XA-03, BRANCH-LIFECYCLE-CONTEXTS-INVALID, BRANCH-LIFECYCLE-CONTEXTS-VALID
/// Contract: RecordNotFoundContext::try_new, RecordNotSettledContext::try_new, RecordAlreadySettledContext::try_new, and AlreadyClaimedOutputContext::try_new enforce table-scope admission, causal timestamps, table-specific outcome_kind presence, and single-use output custody.
/// Arrange: table-driven rows prefixed with their proven BRANCH-* tags across all four lifecycle refusal context constructors.
/// Act: invoke try_new across every valid and invalid row.
/// Assert: every row equals its whole expected Ok(Context) or Err(IdempotencyStoreErrorBuildReason).
#[test]
fn fallible_lifecycle_context_constructors_enforce_scope_timestamps_outcome_kind_and_custody_mode()
{
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let issued_at = stage_key.issued_at_unix_millis();

    let ok_nf_params = build_record_not_found_context_constructor_params(
        RecordNotFoundContextConstructorParamsOverrides {
            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
            stage_key: Some(saga_key),
            ..Default::default()
        },
    );
    let nf_rows = [
        NotFoundRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: RecordNotFound refuses SagaRun key on StageLeasesAndOutcomes",
            params: build_record_not_found_context_constructor_params(
                RecordNotFoundContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(saga_key),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::SagaRun,
            }),
        },
        NotFoundRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-VALID: RecordNotFound admits SagaRun key on SagaRuns",
            params: ok_nf_params.clone(),
            expected: Ok(build_record_not_found_context(
                RecordNotFoundContextConstructorParamsOverrides {
                    namespace: Some(ok_nf_params.namespace),
                    table_kind: Some(ok_nf_params.table_kind),
                    stage_key: Some(ok_nf_params.stage_key),
                },
            )),
        },
    ];

    let ok_ns_params = build_record_not_settled_context_constructor_params(
        RecordNotSettledContextConstructorParamsOverrides {
            stage_key: Some(stage_key),
            lease_expires_at_unix_millis: Some(issued_at.saturating_add(250)),
            ..Default::default()
        },
    );
    let ns_rows = [
        NotSettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: RecordNotSettled refuses SagaRun key",
            params: build_record_not_settled_context_constructor_params(
                RecordNotSettledContextConstructorParamsOverrides {
                    stage_key: Some(saga_key),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::SagaRun,
            }),
        },
        NotSettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: RecordNotSettled refuses non-causal lease expiry",
            params: build_record_not_settled_context_constructor_params(
                RecordNotSettledContextConstructorParamsOverrides {
                    stage_key: Some(stage_key),
                    lease_expires_at_unix_millis: Some(issued_at),
                    ..Default::default()
                },
            ),
            expected: Err(
                IdempotencyStoreErrorBuildReason::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis: issued_at,
                    lease_expires_at_unix_millis: issued_at,
                },
            ),
        },
        NotSettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-VALID: RecordNotSettled admits causal stage lease",
            params: ok_ns_params.clone(),
            expected: Ok(build_record_not_settled_context(
                RecordNotSettledContextConstructorParamsOverrides {
                    namespace: Some(ok_ns_params.namespace),
                    stage_key: Some(ok_ns_params.stage_key),
                    current_grant: Some(ok_ns_params.current_grant),
                    lease_expires_at_unix_millis: Some(ok_ns_params.lease_expires_at_unix_millis),
                },
            )),
        },
    ];

    let ok_as_params = build_record_already_settled_context_constructor_params(
        RecordAlreadySettledContextConstructorParamsOverrides {
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            stage_key: Some(stage_key),
            settled_at_unix_millis: Some(issued_at),
            outcome_kind: Some(Some(SettlementOutcomeKind::OutputProducts)),
            ..Default::default()
        },
    );
    let as_rows = [
        AlreadySettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: RecordAlreadySettled refuses cross-table scope",
            params: build_record_already_settled_context_constructor_params(
                RecordAlreadySettledContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    stage_key: Some(stage_key),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                scope_kind: IdempotencyScopeKind::StageExecution,
            }),
        },
        AlreadySettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: RecordAlreadySettled refuses settled_at preceding issued_at",
            params: build_record_already_settled_context_constructor_params(
                RecordAlreadySettledContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(stage_key),
                    settled_at_unix_millis: Some(issued_at.saturating_sub(1)),
                    outcome_kind: Some(Some(SettlementOutcomeKind::OutputProducts)),
                    ..Default::default()
                },
            ),
            expected: Err(
                IdempotencyStoreErrorBuildReason::SettlementPrecedesKeyIssue {
                    issued_at_unix_millis: issued_at,
                    settled_at_unix_millis: issued_at.saturating_sub(1),
                },
            ),
        },
        AlreadySettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: RecordAlreadySettled refuses None outcome_kind on StageLeasesAndOutcomes",
            params: build_record_already_settled_context_constructor_params(
                RecordAlreadySettledContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(stage_key),
                    settled_at_unix_millis: Some(issued_at),
                    outcome_kind: Some(None),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::OutcomeKindTableMismatch {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            }),
        },
        AlreadySettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: RecordAlreadySettled refuses Some outcome_kind on SagaRuns",
            params: build_record_already_settled_context_constructor_params(
                RecordAlreadySettledContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    stage_key: Some(saga_key),
                    settled_at_unix_millis: Some(saga_key.issued_at_unix_millis()),
                    outcome_kind: Some(Some(SettlementOutcomeKind::ObservedServiceSettlement)),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::OutcomeKindTableMismatch {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
            }),
        },
        AlreadySettledRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-VALID: RecordAlreadySettled admits causal stage outcome",
            params: ok_as_params.clone(),
            expected: Ok(build_record_already_settled_context(
                RecordAlreadySettledContextConstructorParamsOverrides {
                    namespace: Some(ok_as_params.namespace),
                    table_kind: Some(ok_as_params.table_kind),
                    stage_key: Some(ok_as_params.stage_key),
                    settled_fencing_token: Some(ok_as_params.settled_fencing_token),
                    settled_at_unix_millis: Some(ok_as_params.settled_at_unix_millis),
                    outcome_kind: Some(ok_as_params.outcome_kind),
                },
            )),
        },
    ];

    let ok_cl_params = build_already_claimed_output_context_constructor_params(
        AlreadyClaimedOutputContextConstructorParamsOverrides {
            stage_key: Some(stage_key),
            slot_index: Some(2),
            custody_mode: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
            ..Default::default()
        },
    );
    let cl_rows = [
        ClaimedOutputRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: AlreadyClaimedOutput refuses SagaRun key",
            params: build_already_claimed_output_context_constructor_params(
                AlreadyClaimedOutputContextConstructorParamsOverrides {
                    stage_key: Some(saga_key),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::SagaRun,
            }),
        },
        ClaimedOutputRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-INVALID: AlreadyClaimedOutput refuses PublicMultiUse custody_mode",
            params: build_already_claimed_output_context_constructor_params(
                AlreadyClaimedOutputContextConstructorParamsOverrides {
                    stage_key: Some(stage_key),
                    custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                    ..Default::default()
                },
            ),
            expected: Err(
                IdempotencyStoreErrorBuildReason::MultiUseOutputCannotBeAlreadyClaimed {
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                },
            ),
        },
        ClaimedOutputRow {
            case_name: "BRANCH-LIFECYCLE-CONTEXTS-VALID: AlreadyClaimedOutput admits PublicSingleUseClaimOnce",
            params: ok_cl_params.clone(),
            expected: Ok(build_already_claimed_output_context(
                AlreadyClaimedOutputContextConstructorParamsOverrides {
                    namespace: Some(ok_cl_params.namespace),
                    stage_key: Some(ok_cl_params.stage_key),
                    slot_index: Some(ok_cl_params.slot_index),
                    custody_mode: Some(ok_cl_params.custody_mode),
                },
            )),
        },
    ];

    for row in nf_rows {
        // Act
        let actual = RecordNotFoundContext::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
    }
    for row in ns_rows {
        // Act
        let actual = RecordNotSettledContext::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
    }
    for row in as_rows {
        // Act
        let actual = RecordAlreadySettledContext::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
    }
    for row in cl_rows {
        // Act
        let actual = AlreadyClaimedOutputContext::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
    }
} // fallible_lifecycle_context_constructors_enforce_scope_timestamps_outcome_kind_and_custody_mode

struct PreCustodyRefusalRow {
    case_name: &'static str,
    refusal: IdempotencyStorePreCustodyRefusal,
    expected_kind: IdempotencyStoreRefusalKind,
    expected_detail: IdempotencyStoreRefusalDetail,
}

struct PreCustodyEvaluatedRow {
    case_name: &'static str,
    actual_kind: IdempotencyStoreRefusalKind,
    expected_kind: IdempotencyStoreRefusalKind,
    converted: IdempotencyStoreRefusalDetail,
    expected_detail: IdempotencyStoreRefusalDetail,
}

struct RefusalDetailEvaluatedRow {
    actual_kind: IdempotencyStoreRefusalKind,
    actual_fact: Option<ObservedSettlementFactKind>,
    actual_conflict: Option<DeduplicationConflictProjection>,
    rendered: String,
}

struct RefusalDetailProjectionRow {
    case_name: &'static str,
    detail: IdempotencyStoreRefusalDetail,
    expected_kind: IdempotencyStoreRefusalKind,
    expected_fact: Option<ObservedSettlementFactKind>,
    expected_conflict: Option<DeduplicationConflictProjection>,
}

/// Covers: XA-03, BRANCH-REPLAYED-FAILURE-REJECTS-OUTPUT-PRODUCTS, BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL, BRANCH-REPLAYED-FAILURE-VALID-AND-DETAIL-PROJECTIONS
/// Contract: IdempotencyStoreRefusalDetail::try_replayed_failure refuses OutputProducts records with ReplayedFailureRequiresObservedSettlement and admits ObservedSettlement records identically to from_replayed_failure, while IdempotencyStorePreCustodyRefusal and IdempotencyStoreRefusalDetail project all refusal kinds, observed fact kinds, deduplication conflicts, and secret-free Display text.
/// Arrange: OutputProducts and ObservedSettlement outcome records, all nine IdempotencyStorePreCustodyRefusal variants, and all eleven IdempotencyStoreRefusalDetail variants.
/// Act: invoke try_replayed_failure, from_replayed_failure, refusal_kind, into_refusal_detail, observed_fact_kind, deduplication_conflict, and Display::fmt.
/// Assert: OutputProducts returns whole Err(ReplayedFailureRequiresObservedSettlement), ObservedSettlement returns Ok(ReplayedFailure(_)), all nine pre-custody refusals widen accurately, and all eleven detail projections and Display strings hold.
#[test]
fn refusal_detail_replayed_failure_classification_pre_custody_widening_and_projections_hold() {
    // Arrange
    let output_record = build_idempotency_outcome_record(Default::default());
    let observed_outcome = build_observed_settlement_outcome_record(Default::default());
    let expected_fact = observed_outcome.fact_kind();
    let host_dedup = build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
        form: Some(ServiceDeduplicationForm::HostScopedLabel),
        candidate: None,
    });
    let mismatch_ctx =
        build_key_payload_mismatch_context(KeyPayloadMismatchContextConstructorParamsOverrides {
            recorded_deduplication: Some(Some(host_dedup.clone())),
            presented_deduplication: Some(None),
            ..Default::default()
        });
    let expected_conflict = DeduplicationConflictProjection {
        recorded: Some(DeduplicationDescriptorSummary::from_identity(&host_dedup)),
        presented: None,
    };

    let live_ctx = build_live_lease_conflict_context(Default::default());
    let sup_ctx = build_superseded_fencing_token_context(Default::default());
    let lap_ctx = build_lease_lapsed_context(Default::default());
    let nf_ctx = build_record_not_found_context(Default::default());
    let ns_ctx = build_record_not_settled_context(Default::default());
    let as_ctx = build_record_already_settled_context(Default::default());
    let cl_ctx = build_already_claimed_output_context(Default::default());
    let receipt_detail = IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
        build_receipt_form_refusal_context(Default::default()),
    ));
    let pre_rows = [
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: UnselectedIdentifier",
            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            expected_kind: IdempotencyStoreRefusalKind::UnselectedIdentifier,
            expected_detail: IdempotencyStoreRefusalDetail::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: LiveLeaseConflict",
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                live_ctx.clone(),
            )),
            expected_kind: IdempotencyStoreRefusalKind::LiveLeaseConflict,
            expected_detail: IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(live_ctx)),
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: SupersededFencingToken",
            refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                sup_ctx.clone(),
            )),
            expected_kind: IdempotencyStoreRefusalKind::SupersededFencingToken,
            expected_detail: IdempotencyStoreRefusalDetail::SupersededFencingToken(Box::new(
                sup_ctx,
            )),
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: LeaseLapsed",
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(lap_ctx.clone())),
            expected_kind: IdempotencyStoreRefusalKind::LeaseLapsed,
            expected_detail: IdempotencyStoreRefusalDetail::LeaseLapsed(Box::new(lap_ctx)),
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: KeyPayloadMismatch",
            refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
                mismatch_ctx.clone(),
            )),
            expected_kind: IdempotencyStoreRefusalKind::KeyPayloadMismatch,
            expected_detail: IdempotencyStoreRefusalDetail::KeyPayloadMismatch(Box::new(
                mismatch_ctx,
            )),
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: RecordNotFound",
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx.clone())),
            expected_kind: IdempotencyStoreRefusalKind::RecordNotFound,
            expected_detail: IdempotencyStoreRefusalDetail::RecordNotFound(Box::new(nf_ctx)),
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: RecordNotSettled",
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotSettled(Box::new(ns_ctx.clone())),
            expected_kind: IdempotencyStoreRefusalKind::RecordNotSettled,
            expected_detail: IdempotencyStoreRefusalDetail::RecordNotSettled(Box::new(ns_ctx)),
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: RecordAlreadySettled",
            refusal: IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                as_ctx.clone(),
            )),
            expected_kind: IdempotencyStoreRefusalKind::RecordAlreadySettled,
            expected_detail: IdempotencyStoreRefusalDetail::RecordAlreadySettled(Box::new(as_ctx)),
        },
        PreCustodyRefusalRow {
            case_name: "BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL: AlreadyClaimedSingleUseOutput",
            refusal: IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(Box::new(
                cl_ctx.clone(),
            )),
            expected_kind: IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
            expected_detail: IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(
                Box::new(cl_ctx),
            ),
        },
    ];

    // Act
    let rejected_output = IdempotencyStoreRefusalDetail::try_replayed_failure(output_record);
    let total_replayed =
        IdempotencyStoreRefusalDetail::from_replayed_failure(observed_outcome.clone());
    let classified_replayed =
        IdempotencyStoreRefusalDetail::try_replayed_failure(observed_outcome.into_record());
    let mut evaluated_pre_rows = Vec::with_capacity(pre_rows.len());
    let mut detail_rows = vec![RefusalDetailProjectionRow {
        case_name: "BRANCH-REPLAYED-FAILURE-VALID-AND-DETAIL-PROJECTIONS: ReceiptFormRefusal",
        detail: receipt_detail,
        expected_kind: IdempotencyStoreRefusalKind::ReceiptFormRefusal,
        expected_fact: None,
        expected_conflict: None,
    }];
    for row in pre_rows {
        let actual_kind = row.refusal.refusal_kind();
        let converted = row.refusal.into_refusal_detail();
        let conflict = if row.expected_kind == IdempotencyStoreRefusalKind::KeyPayloadMismatch {
            Some(expected_conflict)
        } else {
            None
        };
        evaluated_pre_rows.push(PreCustodyEvaluatedRow {
            case_name: row.case_name,
            actual_kind,
            expected_kind: row.expected_kind,
            converted: converted.clone(),
            expected_detail: row.expected_detail,
        });
        detail_rows.push(RefusalDetailProjectionRow {
            case_name: "BRANCH-REPLAYED-FAILURE-VALID-AND-DETAIL-PROJECTIONS: widened pre-custody variant",
            detail: converted,
            expected_kind: row.expected_kind,
            expected_fact: None,
            expected_conflict: conflict,
        });
    }
    detail_rows.push(RefusalDetailProjectionRow {
        case_name: "BRANCH-REPLAYED-FAILURE-VALID-AND-DETAIL-PROJECTIONS: ReplayedFailure",
        detail: total_replayed.clone(),
        expected_kind: IdempotencyStoreRefusalKind::ReplayedFailure,
        expected_fact: Some(expected_fact),
        expected_conflict: None,
    });
    let detail_observations: Vec<RefusalDetailEvaluatedRow> = detail_rows
        .iter()
        .map(|row| RefusalDetailEvaluatedRow {
            actual_kind: row.detail.refusal_kind(),
            actual_fact: row.detail.observed_fact_kind(),
            actual_conflict: row.detail.deduplication_conflict(),
            rendered: row.detail.to_string(),
        })
        .collect();

    // Assert
    assert_eq!(
        rejected_output,
        Err(IdempotencyStoreErrorBuildReason::ReplayedFailureRequiresObservedSettlement),
        "BRANCH-REPLAYED-FAILURE-REJECTS-OUTPUT-PRODUCTS: OutputProducts refused"
    );
    assert_eq!(
        classified_replayed,
        Ok(total_replayed),
        "BRANCH-REPLAYED-FAILURE-VALID-AND-DETAIL-PROJECTIONS: ObservedSettlement classified"
    );
    for row in evaluated_pre_rows {
        assert_eq!(row.actual_kind, row.expected_kind, "{}", row.case_name);
        assert_eq!(row.converted, row.expected_detail, "{}", row.case_name);
    }
    for (row, obs) in detail_rows.iter().zip(detail_observations.iter()) {
        let case_name = row.case_name;
        assert_eq!(obs.actual_kind, row.expected_kind, "{case_name}");
        assert_eq!(obs.actual_fact, row.expected_fact, "{case_name}");
        assert_eq!(obs.actual_conflict, row.expected_conflict, "{case_name}");
        assert!(
            obs.rendered.contains(row.expected_kind.name()),
            "{case_name}: Display '{}' must include canonical refusal_kind spelling",
            obs.rendered
        );
    }
} // refusal_detail_replayed_failure_classification_pre_custody_widening_and_projections_hold

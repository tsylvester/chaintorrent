//! Unit tests proving fallible `LiveLeaseConflictContext::try_new`, `SupersededFencingTokenContext::try_new`, and `LeaseLapsedContext::try_new` validation in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};

use crate::declaration::IdempotencyRecordTableKind;

use super::interface::{
    IdempotencyStoreErrorBuildReason, LeaseLapsedContext, LeaseLapsedContextConstructorParams,
    LeaseLapsedContextReturn, LiveLeaseConflictContext, LiveLeaseConflictContextConstructorParams,
    LiveLeaseConflictContextReturn, SupersededFencingTokenContext,
    SupersededFencingTokenContextConstructorParams, SupersededFencingTokenContextReturn,
};
use super::mock::{
    LeaseLapsedContextConstructorParamsOverrides,
    LiveLeaseConflictContextConstructorParamsOverrides,
    SupersededFencingTokenContextConstructorParamsOverrides, build_lease_lapsed_context,
    build_lease_lapsed_context_constructor_params, build_live_lease_conflict_context,
    build_live_lease_conflict_context_constructor_params, build_superseded_fencing_token_context,
    build_superseded_fencing_token_context_constructor_params,
};

struct LiveLeaseTryNewRow {
    case_name: &'static str,
    params: LiveLeaseConflictContextConstructorParams,
    expected: LiveLeaseConflictContextReturn,
}

struct SupersededTokenTryNewRow {
    case_name: &'static str,
    params: SupersededFencingTokenContextConstructorParams,
    expected: SupersededFencingTokenContextReturn,
}

struct LeaseLapsedTryNewRow {
    case_name: &'static str,
    params: LeaseLapsedContextConstructorParams,
    expected: LeaseLapsedContextReturn,
}

/// Covers: XA-03, BRANCH-LIVE-LEASE-SCOPE-OR-EXPIRY-INVALID, BRANCH-LIVE-LEASE-VALID, BRANCH-SUPERSEDED-TOKEN-SCOPE-INVALID, BRANCH-SUPERSEDED-TOKEN-MATCHES-ACTIVE-GRANT, BRANCH-SUPERSEDED-TOKEN-VALID, BRANCH-LEASE-LAPSED-SCOPE-OR-TIMESTAMPS-INVALID, BRANCH-LEASE-LAPSED-VALID
/// Contract: LiveLeaseConflictContext::try_new, SupersededFencingTokenContext::try_new, and LeaseLapsedContext::try_new enforce table-scope isolation, causal timestamps, and non-current fencing comparison, returning whole typed build reasons on every violation.
/// Arrange: table-driven rows prefixed with their proven BRANCH-* tags covering cross-table keys, equal/preceding deadlines, equal fencing tokens, live observation timestamps, and valid stage/saga inputs.
/// Act: invoke try_new across all rows for LiveLeaseConflictContext, SupersededFencingTokenContext, and LeaseLapsedContext.
/// Assert: every row equals its whole expected Ok(Context) or Err(IdempotencyStoreErrorBuildReason).
#[test]
fn fallible_lease_and_fencing_context_constructors_enforce_scope_timestamps_and_token_order() {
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
    let t1 = FencingToken::initial();
    let t2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let t3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });

    let valid_live_params = build_live_lease_conflict_context_constructor_params(
        LiveLeaseConflictContextConstructorParamsOverrides {
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            stage_key: Some(stage_key),
            lease_expires_at_unix_millis: Some(issued_at.saturating_add(1)),
            ..Default::default()
        },
    );
    let expected_live =
        build_live_lease_conflict_context(LiveLeaseConflictContextConstructorParamsOverrides {
            namespace: Some(valid_live_params.namespace.clone()),
            table_kind: Some(valid_live_params.table_kind),
            stage_key: Some(valid_live_params.stage_key),
            active_fencing_token: Some(valid_live_params.active_fencing_token),
            lease_expires_at_unix_millis: Some(valid_live_params.lease_expires_at_unix_millis),
        });
    let live_rows = [
        LiveLeaseTryNewRow {
            case_name: "BRANCH-LIVE-LEASE-SCOPE-OR-EXPIRY-INVALID: SagaRun key refused on StageLeasesAndOutcomes",
            params: build_live_lease_conflict_context_constructor_params(
                LiveLeaseConflictContextConstructorParamsOverrides {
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
        LiveLeaseTryNewRow {
            case_name: "BRANCH-LIVE-LEASE-SCOPE-OR-EXPIRY-INVALID: lease_expires_at_unix_millis equal to issued_at refused",
            params: build_live_lease_conflict_context_constructor_params(
                LiveLeaseConflictContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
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
        LiveLeaseTryNewRow {
            case_name: "BRANCH-LIVE-LEASE-VALID: strictly causal stage lease deadline admitted",
            params: valid_live_params,
            expected: Ok(expected_live),
        },
    ];

    let valid_superseded_params = build_superseded_fencing_token_context_constructor_params(
        SupersededFencingTokenContextConstructorParamsOverrides {
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            stage_key: Some(stage_key),
            presented_token: Some(t1),
            current_grant: Some(t2),
            ..Default::default()
        },
    );
    let expected_superseded = build_superseded_fencing_token_context(
        SupersededFencingTokenContextConstructorParamsOverrides {
            namespace: Some(valid_superseded_params.namespace.clone()),
            table_kind: Some(valid_superseded_params.table_kind),
            stage_key: Some(valid_superseded_params.stage_key),
            presented_token: Some(valid_superseded_params.presented_token),
            current_grant: Some(valid_superseded_params.current_grant),
        },
    );
    let valid_ahead_params = build_superseded_fencing_token_context_constructor_params(
        SupersededFencingTokenContextConstructorParamsOverrides {
            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
            stage_key: Some(saga_key),
            presented_token: Some(t3),
            current_grant: Some(t2),
            ..Default::default()
        },
    );
    let expected_ahead = build_superseded_fencing_token_context(
        SupersededFencingTokenContextConstructorParamsOverrides {
            namespace: Some(valid_ahead_params.namespace.clone()),
            table_kind: Some(valid_ahead_params.table_kind),
            stage_key: Some(valid_ahead_params.stage_key),
            presented_token: Some(valid_ahead_params.presented_token),
            current_grant: Some(valid_ahead_params.current_grant),
        },
    );
    let token_rows = [
        SupersededTokenTryNewRow {
            case_name: "BRANCH-SUPERSEDED-TOKEN-SCOPE-INVALID: StageExecution key refused on SagaRuns",
            params: build_superseded_fencing_token_context_constructor_params(
                SupersededFencingTokenContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    stage_key: Some(stage_key),
                    presented_token: Some(t1),
                    current_grant: Some(t2),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                scope_kind: IdempotencyScopeKind::StageExecution,
            }),
        },
        SupersededTokenTryNewRow {
            case_name: "BRANCH-SUPERSEDED-TOKEN-MATCHES-ACTIVE-GRANT: presented_token equal to current_grant refused",
            params: build_superseded_fencing_token_context_constructor_params(
                SupersededFencingTokenContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(stage_key),
                    presented_token: Some(t2),
                    current_grant: Some(t2),
                    ..Default::default()
                },
            ),
            expected: Err(
                IdempotencyStoreErrorBuildReason::FencingTokenMatchesActiveGrant {
                    active_grant: t2,
                },
            ),
        },
        SupersededTokenTryNewRow {
            case_name: "BRANCH-SUPERSEDED-TOKEN-VALID: Superseded token records Superseded comparison",
            params: valid_superseded_params,
            expected: Ok(expected_superseded),
        },
        SupersededTokenTryNewRow {
            case_name: "BRANCH-SUPERSEDED-TOKEN-VALID: AheadOfGrant token records AheadOfGrant comparison",
            params: valid_ahead_params,
            expected: Ok(expected_ahead),
        },
    ];

    let expiry = issued_at.saturating_add(500);
    let valid_lapsed_params = build_lease_lapsed_context_constructor_params(
        LeaseLapsedContextConstructorParamsOverrides {
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            stage_key: Some(stage_key),
            lease_expires_at_unix_millis: Some(expiry),
            observed_at_unix_millis: Some(expiry),
            ..Default::default()
        },
    );
    let expected_lapsed =
        build_lease_lapsed_context(LeaseLapsedContextConstructorParamsOverrides {
            namespace: Some(valid_lapsed_params.namespace.clone()),
            table_kind: Some(valid_lapsed_params.table_kind),
            stage_key: Some(valid_lapsed_params.stage_key),
            lapsed_fencing_token: Some(valid_lapsed_params.lapsed_fencing_token),
            lease_expires_at_unix_millis: Some(valid_lapsed_params.lease_expires_at_unix_millis),
            observed_at_unix_millis: Some(valid_lapsed_params.observed_at_unix_millis),
        });
    let lapsed_rows = [
        LeaseLapsedTryNewRow {
            case_name: "BRANCH-LEASE-LAPSED-SCOPE-OR-TIMESTAMPS-INVALID: cross-table key scope refused",
            params: build_lease_lapsed_context_constructor_params(
                LeaseLapsedContextConstructorParamsOverrides {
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
        LeaseLapsedTryNewRow {
            case_name: "BRANCH-LEASE-LAPSED-SCOPE-OR-TIMESTAMPS-INVALID: non-causal lease expiry refused",
            params: build_lease_lapsed_context_constructor_params(
                LeaseLapsedContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(stage_key),
                    lease_expires_at_unix_millis: Some(issued_at),
                    observed_at_unix_millis: Some(issued_at.saturating_add(10)),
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
        LeaseLapsedTryNewRow {
            case_name: "BRANCH-LEASE-LAPSED-SCOPE-OR-TIMESTAMPS-INVALID: observation before lease expiry refused",
            params: build_lease_lapsed_context_constructor_params(
                LeaseLapsedContextConstructorParamsOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(stage_key),
                    lease_expires_at_unix_millis: Some(expiry),
                    observed_at_unix_millis: Some(expiry.saturating_sub(1)),
                    ..Default::default()
                },
            ),
            expected: Err(
                IdempotencyStoreErrorBuildReason::LeaseStillLiveAtObservation {
                    lease_expires_at_unix_millis: expiry,
                    observed_at_unix_millis: expiry.saturating_sub(1),
                },
            ),
        },
        LeaseLapsedTryNewRow {
            case_name: "BRANCH-LEASE-LAPSED-VALID: observation at exact expiry boundary admitted",
            params: valid_lapsed_params,
            expected: Ok(expected_lapsed),
        },
    ];

    for row in live_rows {
        // Act
        let actual = LiveLeaseConflictContext::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
    }
    for row in token_rows {
        // Act
        let actual = SupersededFencingTokenContext::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
    }
    for row in lapsed_rows {
        // Act
        let actual = LeaseLapsedContext::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
    }
} // fallible_lease_and_fencing_context_constructors_enforce_scope_timestamps_and_token_order

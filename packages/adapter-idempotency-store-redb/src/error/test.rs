//! Unit tests proving closed error identifiers, canonical ordering, and `RedbStorageFailureDetail` for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};

use crate::declaration::RedbInnerFamilyKind;

use super::interface::{
    RedbErrorBuildReason, RedbErrorCauseKind, RedbErrorDomain, RedbScanOperationKind,
    RedbStorageFailureDetail, RedbStorageFailureKind,
};
use super::mock::{
    RedbStorageFailureDetailOverrides, RedbStorageFailureDetailParamsOverrides,
    build_redb_storage_failure_detail, build_redb_storage_failure_detail_params,
};

/// Covers: XA-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: RedbErrorDomain, RedbStorageFailureKind, and RedbErrorCauseKind map every closed variant to distinct lowercase snake-case names, round-trip known names via try_from_name and TryFrom<&str>, and refuse unknown names with UnknownIdentifierName.
/// Arrange: ALL slices of all three text-admitted identifier sets and an unrecognized spelling "redb_vendor_unknown".
/// Act: project name(), call try_from_name and TryFrom::try_from on every known spelling and the unknown spelling.
/// Assert: every variant matches its canonical spelling, round-trips cleanly via both entry points, and unknown spellings fail closed with exact UnknownIdentifierName reasons.
#[test]
fn closed_error_identifiers_spellings_and_name_admissions_round_trip_and_refuse_unknown() {
    // Arrange
    let domains = RedbErrorDomain::ALL;
    let failures = RedbStorageFailureKind::ALL;
    let causes = RedbErrorCauseKind::ALL;
    let unknown = "redb_vendor_unknown";

    // Act
    let domain_names: Vec<&'static str> = domains.into_iter().map(RedbErrorDomain::name).collect();
    let failure_names: Vec<&'static str> = failures
        .into_iter()
        .map(RedbStorageFailureKind::name)
        .collect();
    let cause_names: Vec<&'static str> = causes.into_iter().map(RedbErrorCauseKind::name).collect();

    let domain_from_name: Result<Vec<_>, _> = domain_names
        .iter()
        .map(|name| RedbErrorDomain::try_from_name(name))
        .collect();
    let domain_roundtrip: Result<Vec<_>, _> = domain_names
        .iter()
        .map(|name| RedbErrorDomain::try_from(*name))
        .collect();
    let failure_from_name: Result<Vec<_>, _> = failure_names
        .iter()
        .map(|name| RedbStorageFailureKind::try_from_name(name))
        .collect();
    let failure_roundtrip: Result<Vec<_>, _> = failure_names
        .iter()
        .map(|name| RedbStorageFailureKind::try_from(*name))
        .collect();
    let cause_from_name: Result<Vec<_>, _> = cause_names
        .iter()
        .map(|name| RedbErrorCauseKind::try_from_name(name))
        .collect();
    let cause_roundtrip: Result<Vec<_>, _> = cause_names
        .iter()
        .map(|name| RedbErrorCauseKind::try_from(*name))
        .collect();

    let unknown_domain = (
        RedbErrorDomain::try_from_name(unknown),
        RedbErrorDomain::try_from(unknown),
    );
    let unknown_failure = (
        RedbStorageFailureKind::try_from_name(unknown),
        RedbStorageFailureKind::try_from(unknown),
    );
    let unknown_cause = (
        RedbErrorCauseKind::try_from_name(unknown),
        RedbErrorCauseKind::try_from(unknown),
    );

    // Assert
    assert_eq!(
        domain_names,
        vec!["domain", "storage_failure", "cause_kind"]
    );
    assert_eq!(
        failure_names,
        vec![
            "database_open",
            "table_access",
            "transaction_lifecycle",
            "key_value_storage",
            "transaction_commit",
            "record_framing",
            "call_deadline_exceeded",
            "custody_invariant",
        ]
    );
    assert_eq!(
        cause_names,
        vec![
            "storage",
            "clock",
            "filesystem",
            "at_rest_cipher",
            "declaration",
            "port_declaration",
            "primitive",
            "single_use_wrapper",
            "secret_wrapper",
        ]
    );
    assert_eq!(domain_from_name, Ok(domains.to_vec()));
    assert_eq!(domain_roundtrip, Ok(domains.to_vec()));
    assert_eq!(failure_from_name, Ok(failures.to_vec()));
    assert_eq!(failure_roundtrip, Ok(failures.to_vec()));
    assert_eq!(cause_from_name, Ok(causes.to_vec()));
    assert_eq!(cause_roundtrip, Ok(causes.to_vec()));
    let expected_domain_err = Err(RedbErrorBuildReason::UnknownIdentifierName {
        domain: RedbErrorDomain::Domain,
        unrecognized_name: unknown.to_owned(),
    });
    let expected_failure_err = Err(RedbErrorBuildReason::UnknownIdentifierName {
        domain: RedbErrorDomain::StorageFailure,
        unrecognized_name: unknown.to_owned(),
    });
    let expected_cause_err = Err(RedbErrorBuildReason::UnknownIdentifierName {
        domain: RedbErrorDomain::CauseKind,
        unrecognized_name: unknown.to_owned(),
    });
    assert_eq!(unknown_domain.0, expected_domain_err);
    assert_eq!(unknown_domain.1, expected_domain_err);
    assert_eq!(unknown_failure.0, expected_failure_err);
    assert_eq!(unknown_failure.1, expected_failure_err);
    assert_eq!(unknown_cause.0, expected_cause_err);
    assert_eq!(unknown_cause.1, expected_cause_err);
} // closed_error_identifiers_spellings_and_name_admissions_round_trip_and_refuse_unknown

/// Covers: XA-03@v2, BRANCH-CAUSE-KIND-INNER-FAMILY-SOME, BRANCH-CAUSE-KIND-INNER-FAMILY-NONE, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-SCAN-OPERATION-WIDENING
/// Contract: RedbErrorCauseKind::inner_family_kind maps Clock, Filesystem, and AtRestCipher to their RedbInnerFamilyKind and all other variants to None; RedbScanOperationKind widens ListLapsed and PurgeExpired to IdempotencyStoreOperationKind with matching spellings.
/// Arrange: all nine RedbErrorCauseKind variants and both RedbScanOperationKind variants.
/// Act: evaluate inner_family_kind() over RedbErrorCauseKind::ALL and name()/into_operation_kind() over RedbScanOperationKind::ALL.
/// Assert: inner family projections match exact variants and scan operations widen to ListLapsedRecords and PurgeExpiredRecords with identical names.
#[test]
fn cause_kind_inner_family_projection_and_scan_operation_widening_match_contract() {
    // Arrange
    let causes = RedbErrorCauseKind::ALL;
    let scans = RedbScanOperationKind::ALL;

    // Act
    let inner_families: Vec<Option<RedbInnerFamilyKind>> = causes
        .into_iter()
        .map(RedbErrorCauseKind::inner_family_kind)
        .collect();
    let widened: Vec<(IdempotencyStoreOperationKind, &'static str, &'static str)> = scans
        .into_iter()
        .map(|scan| {
            let op = scan.into_operation_kind();
            (op, scan.name(), op.name())
        })
        .collect();

    // Assert
    assert_eq!(
        inner_families,
        vec![
            None,
            Some(RedbInnerFamilyKind::Clock),
            Some(RedbInnerFamilyKind::Filesystem),
            Some(RedbInnerFamilyKind::AtRestCipher),
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_eq!(
        widened,
        vec![
            (
                IdempotencyStoreOperationKind::ListLapsedRecords,
                "list_lapsed_records",
                "list_lapsed_records",
            ),
            (
                IdempotencyStoreOperationKind::PurgeExpiredRecords,
                "purge_expired_records",
                "purge_expired_records",
            ),
        ]
    );
} // cause_kind_inner_family_projection_and_scan_operation_widening_match_contract

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders RedbErrorDomain, RedbStorageFailureKind, RedbErrorCauseKind, and RedbScanOperationKind strictly ascending matching ALL, and orders RedbStorageFailureDetail lexicographically by failure_kind then table_kind.
/// Arrange: reversed ALL slices of all four closed identifier enums and RedbStorageFailureDetail values spanning distinct failure_kind and table_kind pairs.
/// Act: collect each reversed sequence into a BTreeSet and evaluate adjacent strict ascending comparisons across all four ALL slices.
/// Assert: every BTreeSet reproduces its exact ALL slice, every adjacent ALL pair is strictly ascending, and RedbStorageFailureDetail sorts by failure_kind then table_kind.
#[test]
fn closed_set_enums_and_storage_failure_detail_follow_canonical_total_order() {
    // Arrange
    let reversed_domains: Vec<RedbErrorDomain> =
        RedbErrorDomain::ALL.iter().rev().copied().collect();
    let reversed_failures: Vec<RedbStorageFailureKind> =
        RedbStorageFailureKind::ALL.iter().rev().copied().collect();
    let reversed_causes: Vec<RedbErrorCauseKind> =
        RedbErrorCauseKind::ALL.iter().rev().copied().collect();
    let reversed_scans: Vec<RedbScanOperationKind> =
        RedbScanOperationKind::ALL.iter().rev().copied().collect();

    let detail_a = build_redb_storage_failure_detail(RedbStorageFailureDetailOverrides {
        failure_kind: Some(RedbStorageFailureKind::DatabaseOpen),
        table_kind: Some(None),
    });
    let detail_b = build_redb_storage_failure_detail(RedbStorageFailureDetailOverrides {
        failure_kind: Some(RedbStorageFailureKind::DatabaseOpen),
        table_kind: Some(Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes)),
    });
    let detail_c = build_redb_storage_failure_detail(RedbStorageFailureDetailOverrides {
        failure_kind: Some(RedbStorageFailureKind::DatabaseOpen),
        table_kind: Some(Some(IdempotencyRecordTableKind::SagaRuns)),
    });
    let detail_d = build_redb_storage_failure_detail(RedbStorageFailureDetailOverrides {
        failure_kind: Some(RedbStorageFailureKind::TableAccess),
        table_kind: Some(None),
    });

    // Act
    let domain_ordered: Vec<RedbErrorDomain> = reversed_domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let failure_ordered: Vec<RedbStorageFailureKind> = reversed_failures
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cause_ordered: Vec<RedbErrorCauseKind> = reversed_causes
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let scan_ordered: Vec<RedbScanOperationKind> = reversed_scans
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let detail_ordered: Vec<RedbStorageFailureDetail> =
        BTreeSet::from([detail_d, detail_b, detail_c, detail_a])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(domain_ordered, RedbErrorDomain::ALL);
    assert_eq!(failure_ordered, RedbStorageFailureKind::ALL);
    assert_eq!(cause_ordered, RedbErrorCauseKind::ALL);
    assert_eq!(scan_ordered, RedbScanOperationKind::ALL);
    assert_eq!(detail_ordered, vec![detail_a, detail_b, detail_c, detail_d]);
    assert!(
        RedbErrorDomain::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        RedbStorageFailureKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        RedbErrorCauseKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        RedbScanOperationKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
} // closed_set_enums_and_storage_failure_detail_follow_canonical_total_order

/// Covers: XA-03@v2, BRANCH-STORAGE-FAILURE-DETAIL-CONSTRUCT-AND-DISPLAY
/// Contract: RedbStorageFailureDetail::new stores failure_kind and table_kind infallibly, exposes them by copy, and formats canonical spellings with or without a table_kind.
/// Arrange: built params for one table-scoped RecordFraming detail and one unscoped CallDeadlineExceeded detail.
/// Act: construct both details via RedbStorageFailureDetail::new, inspect accessors, and format via Display.
/// Assert: accessors return exact inputs and Display includes canonical failure_kind and optional table_kind spellings.
#[test]
fn storage_failure_detail_constructs_inspects_and_displays_canonical_names() {
    // Arrange
    let scoped_params =
        build_redb_storage_failure_detail_params(RedbStorageFailureDetailParamsOverrides {
            failure_kind: Some(RedbStorageFailureKind::RecordFraming),
            table_kind: Some(Some(IdempotencyRecordTableKind::SagaRuns)),
        });
    let unscoped_params =
        build_redb_storage_failure_detail_params(RedbStorageFailureDetailParamsOverrides {
            failure_kind: Some(RedbStorageFailureKind::CallDeadlineExceeded),
            table_kind: Some(None),
        });

    // Act
    let scoped = RedbStorageFailureDetail::new(scoped_params);
    let unscoped = RedbStorageFailureDetail::new(unscoped_params);
    let scoped_text = scoped.to_string();
    let unscoped_text = unscoped.to_string();

    // Assert
    assert_eq!(scoped.failure_kind(), RedbStorageFailureKind::RecordFraming);
    assert_eq!(
        scoped.table_kind(),
        Some(IdempotencyRecordTableKind::SagaRuns)
    );
    assert!(scoped_text.contains("record_framing"));
    assert!(scoped_text.contains("saga_runs"));
    assert_eq!(
        unscoped.failure_kind(),
        RedbStorageFailureKind::CallDeadlineExceeded
    );
    assert_eq!(unscoped.table_kind(), None);
    assert!(unscoped_text.contains("call_deadline_exceeded"));
    assert!(!unscoped_text.contains("saga_runs"));
    assert!(!unscoped_text.contains("stage_leases_and_outcomes"));
} // storage_failure_detail_constructs_inspects_and_displays_canonical_names

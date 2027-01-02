//! Unit tests proving [`IdempotencyScopeKind`] and [`StageIdempotencyKey`] construction, derivation, and inspection branches of [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, FencingTokenComparison,
    IdempotencyPrimitiveError, IdempotencyScopeKind, MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH,
    MIN_ISSUED_AT_UNIX_MILLIS, ObservedSettlementFactKind, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeKind, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use super::mock::{
    ChildIdempotencyKeyParamsOverrides, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_child_idempotency_key_params,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
    build_stage_idempotency_key_constructor_params,
};

const ALL_SCOPE_KINDS: [IdempotencyScopeKind; 5] = [
    IdempotencyScopeKind::SagaRun,
    IdempotencyScopeKind::StageExecution,
    IdempotencyScopeKind::InnerFamilyCall,
    IdempotencyScopeKind::SagaCompensation,
    IdempotencyScopeKind::SagaFinalizer,
];

/// Covers: XA-03@v4, BRANCH-SCOPE-KIND-SPELLING
/// Contract: IdempotencyScopeKind::name maps all five closed variants to distinct canonical snake-case spellings.
/// Arrange: all five closed IdempotencyScopeKind variants in declaration order.
/// Act: evaluate IdempotencyScopeKind::name across every variant.
/// Assert: returned spellings match the five canonical snake-case identifiers and are pairwise distinct.
#[test]
fn scope_kind_name_maps_every_variant_to_distinct_canonical_spelling() {
    // Arrange
    let variants = ALL_SCOPE_KINDS;

    // Act
    let spellings = variants.map(IdempotencyScopeKind::name);

    // Assert
    assert_eq!(
        spellings,
        [
            "saga_run",
            "stage_execution",
            "inner_family_call",
            "saga_compensation",
            "saga_finalizer",
        ]
    );
    let unique: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique.len(), 5);
} // scope_kind_name_maps_every_variant_to_distinct_canonical_spelling

/// Covers: XA-03@v4, BRANCH-SCOPE-KIND-TAG, BRANCH-SCOPE-KIND-FROM-TAG-VALID
/// Contract: IdempotencyScopeKind::tag maps each variant to 1_u8..=5_u8 and IdempotencyScopeKind::from_tag round-trips each tag.
/// Arrange: all five closed IdempotencyScopeKind variants.
/// Act: read tag() for every variant and pass each tag into IdempotencyScopeKind::from_tag.
/// Assert: tags equal [1_u8, 2_u8, 3_u8, 4_u8, 5_u8], are pairwise distinct, and every valid tag decodes back to its originating variant.
#[test]
fn scope_kind_tag_and_from_tag_round_trip_all_closed_variants() {
    // Arrange
    let variants = ALL_SCOPE_KINDS;

    // Act
    let tags = variants.map(IdempotencyScopeKind::tag);
    let decoded = tags.map(IdempotencyScopeKind::from_tag);

    // Assert
    assert_eq!(tags, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
    let unique_tags: BTreeSet<u8> = tags.into_iter().collect();
    assert_eq!(unique_tags.len(), 5);
    assert_eq!(
        decoded,
        [
            Ok(IdempotencyScopeKind::SagaRun),
            Ok(IdempotencyScopeKind::StageExecution),
            Ok(IdempotencyScopeKind::InnerFamilyCall),
            Ok(IdempotencyScopeKind::SagaCompensation),
            Ok(IdempotencyScopeKind::SagaFinalizer),
        ]
    );
} // scope_kind_tag_and_from_tag_round_trip_all_closed_variants

/// Covers: XA-03@v4, BRANCH-SCOPE-KIND-FROM-TAG-UNKNOWN
/// Contract: IdempotencyScopeKind::from_tag refuses zero and out-of-range framing tags with UnknownScopeKindTag.
/// Arrange: unrecognized tag bytes 0_u8, 6_u8, and 255_u8 paired with their expected UnknownScopeKindTag errors.
/// Act: call IdempotencyScopeKind::from_tag on each unrecognized tag byte.
/// Assert: each call returns Err(IdempotencyPrimitiveError::UnknownScopeKindTag) carrying that rejected tag byte.
#[test]
fn scope_kind_from_tag_refuses_zero_and_out_of_range_tags() {
    // Arrange
    let invalid_tags = [
        (
            "BRANCH-SCOPE-KIND-FROM-TAG-UNKNOWN: zero tag",
            0_u8,
            IdempotencyPrimitiveError::UnknownScopeKindTag { tag: 0_u8 },
        ),
        (
            "BRANCH-SCOPE-KIND-FROM-TAG-UNKNOWN: just above max",
            6_u8,
            IdempotencyPrimitiveError::UnknownScopeKindTag { tag: 6_u8 },
        ),
        (
            "BRANCH-SCOPE-KIND-FROM-TAG-UNKNOWN: u8 max",
            u8::MAX,
            IdempotencyPrimitiveError::UnknownScopeKindTag { tag: 255_u8 },
        ),
    ];

    for (case_name, tag, expected_error) in invalid_tags {
        // Act
        let outcome = IdempotencyScopeKind::from_tag(tag);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // scope_kind_from_tag_refuses_zero_and_out_of_range_tags

/// Covers: XA-03@v4, BRANCH-KEY-TRY-NEW-ZERO-CORRELATION-ID, BRANCH-KEY-TRY-NEW-ZERO-STAGE-DIGEST, BRANCH-KEY-TRY-NEW-ZERO-ISSUE-TIMESTAMP
/// Contract: StageIdempotencyKey::try_new refuses all-zero correlation_id, all-zero stage_identity_digest, and zero issue timestamp.
/// Arrange: table of constructor params overriding correlation_id to all zeros, stage_identity_digest to all zeros, and issued_at_unix_millis to 0.
/// Act: call StageIdempotencyKey::try_new on each invalid parameter case.
/// Assert: each case fails with its exact typed IdempotencyPrimitiveError variant.
#[test]
fn stage_idempotency_key_try_new_refuses_invalid_inputs() {
    // Arrange
    let cases = [
        (
            "BRANCH-KEY-TRY-NEW-ZERO-CORRELATION-ID",
            build_stage_idempotency_key_constructor_params(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0_u8; CORRELATION_ID_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroCorrelationId,
        ),
        (
            "BRANCH-KEY-TRY-NEW-ZERO-STAGE-DIGEST",
            build_stage_idempotency_key_constructor_params(
                StageIdempotencyKeyConstructorParamsOverrides {
                    stage_identity_digest: Some([0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroStageIdentityDigest,
        ),
        (
            "BRANCH-KEY-TRY-NEW-ZERO-ISSUE-TIMESTAMP",
            build_stage_idempotency_key_constructor_params(
                StageIdempotencyKeyConstructorParamsOverrides {
                    issued_at_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroIssueTimestamp,
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = StageIdempotencyKey::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // stage_idempotency_key_try_new_refuses_invalid_inputs

/// Covers: XA-03@v4, BRANCH-KEY-TRY-NEW-VALID, BRANCH-KEY-INSPECT-SCOPE-KIND, BRANCH-KEY-INSPECT-CORRELATION-ID, BRANCH-KEY-INSPECT-STAGE-DIGEST, BRANCH-KEY-INSPECT-ISSUED-AT
/// Contract: StageIdempotencyKey::try_new admits valid boundaries and exposes scope_kind, correlation_id, stage_identity_digest, and issued_at_unix_millis.
/// Arrange: valid constructor params at SagaRun, distinct non-zero byte arrays, and MIN_ISSUED_AT_UNIX_MILLIS.
/// Act: construct StageIdempotencyKey via try_new and inspect all four accessor methods.
/// Assert: try_new succeeds and each accessor returns the exact admitted value.
#[test]
fn stage_idempotency_key_try_new_admits_valid_params_and_exposes_fields() {
    // Arrange
    let params = build_stage_idempotency_key_constructor_params(
        StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0x3C_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x7E_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
        },
    );

    // Act
    let key = StageIdempotencyKey::try_new(params).expect(
        "non-zero correlation_id, stage_identity_digest, and MIN_ISSUED_AT_UNIX_MILLIS are valid",
    );

    // Assert
    assert_eq!(key.scope_kind(), IdempotencyScopeKind::SagaRun);
    assert_eq!(key.correlation_id(), &[0x3C_u8; CORRELATION_ID_BYTE_LENGTH]);
    assert_eq!(
        key.stage_identity_digest(),
        &[0x7E_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]
    );
    assert_eq!(key.issued_at_unix_millis(), 1_u64);
} // stage_idempotency_key_try_new_admits_valid_params_and_exposes_fields

/// Covers: XA-03@v4, BRANCH-KEY-DERIVE-CHILD-INVALID-SCOPE, BRANCH-KEY-DERIVE-CHILD-EMPTY-LABEL, BRANCH-KEY-DERIVE-CHILD-LABEL-EXCEEDS-MAXIMUM, BRANCH-KEY-DERIVE-CHILD-ZERO-TIMESTAMP, BRANCH-KEY-DERIVE-CHILD-TIMESTAMP-PRECEDES-PARENT
/// Contract: StageIdempotencyKey::derive_child refuses SagaRun child scope, empty or oversized labels, zero timestamps, and timestamps preceding the parent.
/// Arrange: parent key issued at 5_000 ms and five invalid ChildIdempotencyKeyParams cases covering each precondition failure.
/// Act: call parent.derive_child on each invalid parameter case.
/// Assert: each case returns its exact typed IdempotencyPrimitiveError variant.
#[test]
fn stage_idempotency_key_derive_child_refuses_invalid_parameters() {
    // Arrange
    let parent = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(5_000_u64),
        ..Default::default()
    });
    let oversized_label = [b'x'; MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH + 1];
    let cases = [
        (
            "BRANCH-KEY-DERIVE-CHILD-INVALID-SCOPE",
            build_child_idempotency_key_params(ChildIdempotencyKeyParamsOverrides {
                child_scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::InvalidChildScopeKind {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
        ),
        (
            "BRANCH-KEY-DERIVE-CHILD-EMPTY-LABEL",
            build_child_idempotency_key_params(ChildIdempotencyKeyParamsOverrides {
                child_identity_label: Some(b""),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::EmptyChildIdentityLabel,
        ),
        (
            "BRANCH-KEY-DERIVE-CHILD-LABEL-EXCEEDS-MAXIMUM",
            build_child_idempotency_key_params(ChildIdempotencyKeyParamsOverrides {
                child_identity_label: Some(&oversized_label),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::ChildIdentityLabelExceedsMaximum {
                actual_byte_length: 257,
                max_byte_length: 256,
            },
        ),
        (
            "BRANCH-KEY-DERIVE-CHILD-ZERO-TIMESTAMP",
            build_child_idempotency_key_params(ChildIdempotencyKeyParamsOverrides {
                issued_at_unix_millis: Some(0_u64),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::ZeroIssueTimestamp,
        ),
        (
            "BRANCH-KEY-DERIVE-CHILD-TIMESTAMP-PRECEDES-PARENT",
            build_child_idempotency_key_params(ChildIdempotencyKeyParamsOverrides {
                issued_at_unix_millis: Some(4_999_u64),
                ..Default::default()
            }),
            IdempotencyPrimitiveError::ChildTimestampPrecedesParent {
                parent_issued_at_unix_millis: 5_000_u64,
                child_issued_at_unix_millis: 4_999_u64,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = parent.derive_child(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // stage_idempotency_key_derive_child_refuses_invalid_parameters

/// Covers: XA-03@v4, BRANCH-KEY-DERIVE-CHILD-SUCCESS
/// Contract: StageIdempotencyKey::derive_child derives a deterministic KMAC256 child key bound to parent identity, scope, timestamp, child scope, and label.
/// Arrange: base parent key and counterparty parent keys varying scope_kind, stage_identity_digest, and issued_at_unix_millis, plus child params at boundary label length and varying child scope/label.
/// Act: derive child keys across base, repeated, max-label, and perturbed parent/child inputs.
/// Assert: child preserves parent correlation_id, carries child scope and timestamp, repeats deterministically, admits 256-byte labels, and changes stage_identity_digest when any framed input changes.
#[test]
fn stage_idempotency_key_derive_child_produces_domain_separated_child_key() {
    // Arrange
    let parent = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0x91_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(10_000_u64),
    });
    let parent_diff_scope =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0x91_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(10_000_u64),
        });
    let parent_diff_digest =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x91_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x45_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(10_000_u64),
        });
    let parent_diff_timestamp =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x91_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(9_999_u64),
        });
    let max_label = [b'z'; MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH];
    let child_params = build_child_idempotency_key_params(ChildIdempotencyKeyParamsOverrides {
        child_scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        child_identity_label: Some(b"compensate-escrow"),
        issued_at_unix_millis: Some(10_000_u64),
    });

    // Act
    let first_child = parent
        .derive_child(child_params)
        .expect("valid child derivation succeeds");
    let repeated_child = parent
        .derive_child(child_params)
        .expect("repeated child derivation succeeds");
    let max_label_child = parent
        .derive_child(build_child_idempotency_key_params(
            ChildIdempotencyKeyParamsOverrides {
                child_identity_label: Some(&max_label),
                issued_at_unix_millis: Some(10_500_u64),
                ..Default::default()
            },
        ))
        .expect("256-byte max child label is admitted");
    let diff_child_scope = parent
        .derive_child(build_child_idempotency_key_params(
            ChildIdempotencyKeyParamsOverrides {
                child_scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                child_identity_label: Some(b"compensate-escrow"),
                issued_at_unix_millis: Some(10_000_u64),
            },
        ))
        .expect("SagaFinalizer child derivation succeeds");
    let diff_child_label = parent
        .derive_child(build_child_idempotency_key_params(
            ChildIdempotencyKeyParamsOverrides {
                child_scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                child_identity_label: Some(b"compensate-escrow-alt"),
                issued_at_unix_millis: Some(10_000_u64),
            },
        ))
        .expect("alternate label child derivation succeeds");
    let from_diff_parent_scope = parent_diff_scope
        .derive_child(child_params)
        .expect("derivation from SagaRun parent succeeds");
    let from_diff_parent_digest = parent_diff_digest
        .derive_child(child_params)
        .expect("derivation from distinct parent digest succeeds");
    let from_diff_parent_timestamp = parent_diff_timestamp
        .derive_child(child_params)
        .expect("derivation from distinct parent timestamp succeeds");

    // Assert
    assert_eq!(first_child, repeated_child);
    assert_eq!(
        first_child.scope_kind(),
        IdempotencyScopeKind::SagaCompensation
    );
    assert_eq!(
        first_child.correlation_id(),
        &[0x91_u8; CORRELATION_ID_BYTE_LENGTH]
    );
    assert_eq!(first_child.issued_at_unix_millis(), 10_000_u64);
    assert_ne!(
        first_child.stage_identity_digest(),
        parent.stage_identity_digest()
    );
    assert_eq!(max_label_child.issued_at_unix_millis(), 10_500_u64);
    assert_ne!(
        first_child.stage_identity_digest(),
        diff_child_scope.stage_identity_digest()
    );
    assert_ne!(
        first_child.stage_identity_digest(),
        diff_child_label.stage_identity_digest()
    );
    assert_ne!(
        first_child.stage_identity_digest(),
        from_diff_parent_scope.stage_identity_digest()
    );
    assert_ne!(
        first_child.stage_identity_digest(),
        from_diff_parent_digest.stage_identity_digest()
    );
    assert_ne!(
        first_child.stage_identity_digest(),
        from_diff_parent_timestamp.stage_identity_digest()
    );
} // stage_idempotency_key_derive_child_produces_domain_separated_child_key

/// Covers: XA-03@v4, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: all seven unit closed-set enums and StageIdempotencyKeyNarrowing satisfy strictly ascending canonical Ord, tag/widening order, and BTreeSet iteration order.
/// Arrange: ALL arrays for IdempotencyScopeKind, ExecutionIdempotencyScopeKind, FencingTokenComparison, SettlementOutcomeRecordVersion, SettlementOutcomeKind, OutputSlotCustodyMode, and ObservedSettlementFactKind, plus four scrambled StageIdempotencyKeyNarrowing values across SagaRun and Execution arms.
/// Act: verify pairwise Ord, tag, and into_scope_kind monotonicity across ALL and collect each ALL array and the scrambled narrowing array into a BTreeSet.
/// Assert: every ALL array has strictly ascending Ord and tag/widened order matching BTreeSet iteration order, and StageIdempotencyKeyNarrowing orders SagaRun ahead of Execution while ordering same-arm values strictly by their inner key.
#[test]
fn closed_sets_satisfy_canonical_ord_tag_and_btreeset_ordering() {
    // Arrange
    let scope_all = IdempotencyScopeKind::ALL;
    let exec_scope_all = ExecutionIdempotencyScopeKind::ALL;
    let comparison_all = FencingTokenComparison::ALL;
    let version_all = SettlementOutcomeRecordVersion::ALL;
    let kind_all = SettlementOutcomeKind::ALL;
    let custody_all = OutputSlotCustodyMode::ALL;
    let fact_all = ObservedSettlementFactKind::ALL;

    let saga_early = StageIdempotencyKeyNarrowing::SagaRun(build_stage_idempotency_key(
        StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0x20_u8; CORRELATION_ID_BYTE_LENGTH]),
            issued_at_unix_millis: Some(1_000_u64),
            ..Default::default()
        },
    ));
    let saga_later = StageIdempotencyKeyNarrowing::SagaRun(build_stage_idempotency_key(
        StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0xF0_u8; CORRELATION_ID_BYTE_LENGTH]),
            issued_at_unix_millis: Some(9_000_u64),
            ..Default::default()
        },
    ));
    let exec_early =
        StageIdempotencyKeyNarrowing::Execution(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                correlation_id: Some([0x01_u8; CORRELATION_ID_BYTE_LENGTH]),
                issued_at_unix_millis: Some(1_u64),
                ..Default::default()
            },
        ));
    let exec_later =
        StageIdempotencyKeyNarrowing::Execution(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                correlation_id: Some([0x02_u8; CORRELATION_ID_BYTE_LENGTH]),
                issued_at_unix_millis: Some(2_u64),
                ..Default::default()
            },
        ));
    let scrambled_narrowings = [exec_later, saga_later, exec_early, saga_early];

    // Act
    let scope_set: BTreeSet<IdempotencyScopeKind> = scope_all.into_iter().collect();
    let exec_scope_set: BTreeSet<ExecutionIdempotencyScopeKind> =
        exec_scope_all.into_iter().collect();
    let comparison_set: BTreeSet<FencingTokenComparison> = comparison_all.into_iter().collect();
    let version_set: BTreeSet<SettlementOutcomeRecordVersion> = version_all.into_iter().collect();
    let kind_set: BTreeSet<SettlementOutcomeKind> = kind_all.into_iter().collect();
    let custody_set: BTreeSet<OutputSlotCustodyMode> = custody_all.into_iter().collect();
    let fact_set: BTreeSet<ObservedSettlementFactKind> = fact_all.into_iter().collect();
    let narrowing_set: BTreeSet<StageIdempotencyKeyNarrowing> =
        scrambled_narrowings.into_iter().collect();

    // Assert
    assert!(scope_all.windows(2).all(|w| w[0] < w[1]));
    assert!(scope_all.windows(2).all(|w| w[0].tag() < w[1].tag()));
    assert_eq!(scope_set.len(), scope_all.len());
    assert!(scope_set.into_iter().eq(scope_all));

    assert!(exec_scope_all.windows(2).all(|w| w[0] < w[1]));
    assert!(
        exec_scope_all
            .windows(2)
            .all(|w| w[0].into_scope_kind() < w[1].into_scope_kind())
    );
    assert_eq!(exec_scope_set.len(), exec_scope_all.len());
    assert!(exec_scope_set.into_iter().eq(exec_scope_all));

    assert!(saga_early < saga_later);
    assert!(saga_later < exec_early);
    assert!(exec_early < exec_later);
    assert_eq!(narrowing_set.len(), 4);
    assert!(
        narrowing_set
            .into_iter()
            .eq([saga_early, saga_later, exec_early, exec_later])
    );

    assert!(comparison_all.windows(2).all(|w| w[0] < w[1]));
    assert!(comparison_all.windows(2).all(|w| w[0].tag() < w[1].tag()));
    assert_eq!(comparison_set.len(), comparison_all.len());
    assert!(comparison_set.into_iter().eq(comparison_all));

    assert_eq!(version_all.map(SettlementOutcomeRecordVersion::tag), [1_u8]);
    assert_eq!(version_set.len(), version_all.len());
    assert!(version_set.into_iter().eq(version_all));

    assert!(kind_all.windows(2).all(|w| w[0] < w[1]));
    assert!(kind_all.windows(2).all(|w| w[0].tag() < w[1].tag()));
    assert_eq!(kind_set.len(), kind_all.len());
    assert!(kind_set.into_iter().eq(kind_all));

    assert!(custody_all.windows(2).all(|w| w[0] < w[1]));
    assert!(custody_all.windows(2).all(|w| w[0].tag() < w[1].tag()));
    assert_eq!(custody_set.len(), custody_all.len());
    assert!(custody_set.into_iter().eq(custody_all));

    assert!(fact_all.windows(2).all(|w| w[0] < w[1]));
    assert!(fact_all.windows(2).all(|w| w[0].tag() < w[1].tag()));
    assert_eq!(fact_set.len(), fact_all.len());
    assert!(fact_set.into_iter().eq(fact_all));
} // closed_sets_satisfy_canonical_ord_tag_and_btreeset_ordering

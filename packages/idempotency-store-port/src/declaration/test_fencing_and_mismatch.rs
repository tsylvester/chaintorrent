//! Unit tests proving fencing-comparison witnesses, single-slot fingerprint records, and stage-payload mismatch witnesses in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};

use super::interface::{
    ClassifiedFencingCheck, ClassifiedStagePayload, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationError, InputFingerprintRecord, NamespacedFencingCheck,
    NonCurrentFencingWitness, StagePayloadComparison, StagePayloadMismatchWitness,
};
use super::mock_keys_and_leases::{NamespacedRecordKeyOverrides, build_namespaced_record_key};
use super::mock_lapsed_and_fencing::{
    FencingCheckFromRecordKeyParamsOverrides, NamespacedFencingCheckConstructorParamsOverrides,
    NonCurrentFencingWitnessConstructorParamsOverrides, build_fencing_check_from_record_key_params,
    build_namespaced_fencing_check_constructor_params,
    build_non_current_fencing_witness_constructor_params,
};
use super::mock_payload_and_custody::{
    StagePayloadComparisonConstructorParamsOverrides, StagePayloadFromStageKeyParamsOverrides,
    StagePayloadMismatchWitnessConstructorParamsOverrides,
    build_single_slot_input_fingerprint_params, build_stage_payload_comparison_constructor_params,
    build_stage_payload_from_stage_key_params,
    build_stage_payload_mismatch_witness_constructor_params,
};
use super::mock_records::build_service_deduplication_identity;

/// Covers: XA-03@v2, BRANCH-FENCING-CHECK-CLASSIFY-AND-NON-CURRENT-TRY-NEW
/// Contract: NamespacedFencingCheck and NonCurrentFencingWitness::classify partition Current vs Superseded | AheadOfGrant tokens, while try_new refuses cross-table keys and Current tokens.
/// Arrange: FencingToken sequences 1, 2, and 3 across valid and cross-table record keys.
/// Act: invoke NamespacedFencingCheck::from_record_key / try_new, NonCurrentFencingWitness::classify, and NonCurrentFencingWitness::try_new.
/// Assert: Current classifies AuthoritativeCurrent, Superseded and AheadOfGrant classify RejectedNonCurrent, cross-table try_new fails with ScopeNotAdmittedByTable, and equal-token witness try_new fails with FencingTokenMatchesActiveGrant.
#[test]
fn fencing_checks_and_non_current_witnesses_classify_grant_ordering_and_reject_current_or_disjoint_keys()
 {
    // Arrange
    let t1 = FencingToken::initial();
    let t2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let t3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let rec_key = build_namespaced_record_key(NamespacedRecordKeyOverrides::default());
    let saga_raw = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });

    // Act
    let bad_table_check =
        NamespacedFencingCheck::try_new(build_namespaced_fencing_check_constructor_params(
            NamespacedFencingCheckConstructorParamsOverrides {
                table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                key: Some(saga_raw),
                ..Default::default()
            },
        ));
    let current_cls = NonCurrentFencingWitness::classify(NamespacedFencingCheck::from_record_key(
        build_fencing_check_from_record_key_params(FencingCheckFromRecordKeyParamsOverrides {
            record_key: Some(rec_key.clone()),
            presented_token: Some(t2),
            current_grant: Some(t2),
        }),
    ));
    let superseded_cls =
        NonCurrentFencingWitness::classify(NamespacedFencingCheck::from_record_key(
            build_fencing_check_from_record_key_params(FencingCheckFromRecordKeyParamsOverrides {
                record_key: Some(rec_key.clone()),
                presented_token: Some(t1),
                current_grant: Some(t2),
            }),
        ));
    let ahead_cls = NonCurrentFencingWitness::classify(NamespacedFencingCheck::from_record_key(
        build_fencing_check_from_record_key_params(FencingCheckFromRecordKeyParamsOverrides {
            record_key: Some(rec_key.clone()),
            presented_token: Some(t3),
            current_grant: Some(t2),
        }),
    ));
    let equal_witness_err =
        NonCurrentFencingWitness::try_new(build_non_current_fencing_witness_constructor_params(
            NonCurrentFencingWitnessConstructorParamsOverrides {
                record_key: Some(rec_key.clone()),
                presented_token: Some(t2),
                current_grant: Some(t2),
            },
        ));

    // Assert
    assert_eq!(
        bad_table_check,
        Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        current_cls,
        ClassifiedFencingCheck::AuthoritativeCurrent {
            record_key: rec_key.clone(),
            active_grant: t2,
        }
    );
    match superseded_cls {
        ClassifiedFencingCheck::RejectedNonCurrent(w) => {
            assert_eq!(w.comparison(), FencingTokenComparison::Superseded);
            assert_eq!(w.into_record_key(), rec_key);
        }
        ClassifiedFencingCheck::AuthoritativeCurrent { .. } => {
            panic!("expected Superseded witness");
        }
    }
    match ahead_cls {
        ClassifiedFencingCheck::RejectedNonCurrent(w) => {
            assert_eq!(w.comparison(), FencingTokenComparison::AheadOfGrant);
            assert_eq!(w.presented_token(), t3);
            assert_eq!(w.current_grant(), t2);
        }
        ClassifiedFencingCheck::AuthoritativeCurrent { .. } => {
            panic!("expected AheadOfGrant witness");
        }
    }
    assert_eq!(
        equal_witness_err,
        Err(IdempotencyStoreDeclarationError::FencingTokenMatchesActiveGrant { active_grant: t2 })
    );
} // fencing_checks_and_non_current_witnesses_classify_grant_ordering_and_reject_current_or_disjoint_keys

/// Covers: XA-03@v2, BRANCH-FINGERPRINT-RECORD-FROM-SINGLE-SLOT, BRANCH-STAGE-PAYLOAD-CHECK-CLASSIFY-AND-MISMATCH-TRY-NEW
/// Contract: InputFingerprintRecord::from_single_slot constructs 1-slot records infallibly, and StagePayloadComparison / StagePayloadMismatchWitness partition Matched vs Mismatched payloads while rejecting SagaRun scopes and identical mismatch candidates.
/// Arrange: single-slot fingerprint params, SagaRun key, identical payload comparison, and fingerprint-divergent and deduplication-divergent payload comparisons.
/// Act: invoke from_single_slot, StagePayloadComparison::from_stage_key / try_new, StagePayloadMismatchWitness::classify, and StagePayloadMismatchWitness::try_new.
/// Assert: 1-slot record holds exact slot, identical payload classifies Matched and refuses mismatch try_new with IdenticalKeyPayloadNotMismatched, SagaRun fails with ScopeNotAdmittedByTable, and divergent payloads report fingerprints_differ / deduplication_identities_differ accurately.
#[test]
fn single_slot_fingerprint_records_and_stage_payload_mismatch_witnesses_enforce_divergence() {
    // Arrange
    let single_params = build_single_slot_input_fingerprint_params(Default::default());
    let expected_slot = single_params.slot;
    let saga_raw = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xA1_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xB2_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let dedup = build_service_deduplication_identity(Default::default());

    // Act
    let single_rec = InputFingerprintRecord::from_single_slot(single_params);
    let bad_comp =
        StagePayloadComparison::try_new(build_stage_payload_comparison_constructor_params(
            StagePayloadComparisonConstructorParamsOverrides {
                stage_key: Some(saga_raw),
                ..Default::default()
            },
        ));
    let matched_cls =
        StagePayloadMismatchWitness::classify(StagePayloadComparison::from_stage_key(
            build_stage_payload_from_stage_key_params(StagePayloadFromStageKeyParamsOverrides {
                recorded_fingerprint: Some(fp_a),
                presented_fingerprint: Some(fp_a),
                recorded_deduplication: Some(Some(dedup.clone())),
                presented_deduplication: Some(Some(dedup.clone())),
                ..Default::default()
            }),
        ));
    let mismatched_dedup_cls =
        StagePayloadMismatchWitness::classify(StagePayloadComparison::from_stage_key(
            build_stage_payload_from_stage_key_params(StagePayloadFromStageKeyParamsOverrides {
                recorded_fingerprint: Some(fp_a),
                presented_fingerprint: Some(fp_a),
                recorded_deduplication: Some(Some(dedup)),
                presented_deduplication: Some(None),
                ..Default::default()
            }),
        ));
    let identical_err = StagePayloadMismatchWitness::try_new(
        build_stage_payload_mismatch_witness_constructor_params(
            StagePayloadMismatchWitnessConstructorParamsOverrides {
                recorded_fingerprint: Some(fp_a),
                presented_fingerprint: Some(fp_a),
                recorded_deduplication: Some(None),
                presented_deduplication: Some(None),
                ..Default::default()
            },
        ),
    );
    let fp_mismatch = StagePayloadMismatchWitness::try_new(
        build_stage_payload_mismatch_witness_constructor_params(
            StagePayloadMismatchWitnessConstructorParamsOverrides {
                recorded_fingerprint: Some(fp_a),
                presented_fingerprint: Some(fp_b),
                ..Default::default()
            },
        ),
    )
    .expect("divergent fingerprints construct mismatch witness");

    // Assert
    assert_eq!(single_rec.slots(), &[expected_slot]);
    assert_eq!(
        bad_comp,
        Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert!(matches!(
        matched_cls,
        ClassifiedStagePayload::Matched { .. }
    ));
    match mismatched_dedup_cls {
        ClassifiedStagePayload::Mismatched(w) => {
            assert!(!w.fingerprints_differ());
            assert!(w.deduplication_identities_differ());
        }
        ClassifiedStagePayload::Matched { .. } => {
            panic!("expected Mismatched classification");
        }
    }
    assert_eq!(
        identical_err,
        Err(IdempotencyStoreDeclarationError::IdenticalKeyPayloadNotMismatched)
    );
    assert!(fp_mismatch.fingerprints_differ());
    assert_eq!(fp_mismatch.into_parts().presented_fingerprint, fp_b);
} // single_slot_fingerprint_records_and_stage_payload_mismatch_witnesses_enforce_divergence

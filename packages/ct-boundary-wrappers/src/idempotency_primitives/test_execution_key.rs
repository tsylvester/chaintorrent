//! Unit tests proving [`ExecutionIdempotencyScopeKind`], [`ExecutionStageIdempotencyKey`], and [`StageIdempotencyKey::into_narrowing`] branches of [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    IdempotencyPrimitiveError, IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyNarrowing,
};
use super::mock::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_execution_stage_idempotency_key_constructor_params, build_stage_idempotency_key,
};

/// Covers: XA-03@v4, BRANCH-EXECUTION-SCOPE-KIND-SPELLING-AND-WIDENING
/// Contract: ExecutionIdempotencyScopeKind::name and ExecutionIdempotencyScopeKind::into_scope_kind map all four closed non-SagaRun variants to distinct canonical snake-case spellings and matching IdempotencyScopeKind variants.
/// Arrange: ExecutionIdempotencyScopeKind::ALL.
/// Act: evaluate name() and into_scope_kind() across every variant.
/// Assert: spellings equal ["stage_execution", "inner_family_call", "saga_compensation", "saga_finalizer"] and are pairwise distinct, widened variants equal [StageExecution, InnerFamilyCall, SagaCompensation, SagaFinalizer] excluding SagaRun, and each variant's name() equals its widened IdempotencyScopeKind::name().
#[test]
fn execution_scope_kind_name_and_into_scope_kind_cover_all_variants() {
    // Arrange
    let variants = ExecutionIdempotencyScopeKind::ALL;

    // Act
    let spellings = variants.map(ExecutionIdempotencyScopeKind::name);
    let widened = variants.map(ExecutionIdempotencyScopeKind::into_scope_kind);

    // Assert
    assert_eq!(
        spellings,
        [
            "stage_execution",
            "inner_family_call",
            "saga_compensation",
            "saga_finalizer",
        ]
    );
    let unique_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique_spellings.len(), 4);
    assert_eq!(
        widened,
        [
            IdempotencyScopeKind::StageExecution,
            IdempotencyScopeKind::InnerFamilyCall,
            IdempotencyScopeKind::SagaCompensation,
            IdempotencyScopeKind::SagaFinalizer,
        ]
    );
    assert!(!widened.contains(&IdempotencyScopeKind::SagaRun));
    assert_eq!(spellings, widened.map(IdempotencyScopeKind::name));
} // execution_scope_kind_name_and_into_scope_kind_cover_all_variants

/// Covers: XA-03@v4, BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING
/// Contract: ExecutionStageIdempotencyKey::try_new refuses all-zero correlation_id, all-zero stage_identity_digest, and zero issue timestamp.
/// Arrange: table of constructor params built via build_execution_stage_idempotency_key_constructor_params overriding correlation_id to all zeros, stage_identity_digest to all zeros, and issued_at_unix_millis to 0_u64.
/// Act: invoke ExecutionStageIdempotencyKey::try_new on each invalid parameter case.
/// Assert: each case fails with ZeroCorrelationId, ZeroStageIdentityDigest, or ZeroIssueTimestamp respectively.
#[test]
fn execution_stage_idempotency_key_try_new_refuses_invalid_inputs() {
    // Arrange
    let cases = [
        (
            "BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING: zero correlation_id",
            build_execution_stage_idempotency_key_constructor_params(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0_u8; CORRELATION_ID_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroCorrelationId,
        ),
        (
            "BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING: zero stage_identity_digest",
            build_execution_stage_idempotency_key_constructor_params(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    stage_identity_digest: Some([0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroStageIdentityDigest,
        ),
        (
            "BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING: zero issued_at_unix_millis",
            build_execution_stage_idempotency_key_constructor_params(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    issued_at_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            IdempotencyPrimitiveError::ZeroIssueTimestamp,
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = ExecutionStageIdempotencyKey::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // execution_stage_idempotency_key_try_new_refuses_invalid_inputs

/// Covers: XA-03@v4, BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING
/// Contract: ExecutionStageIdempotencyKey::try_new admits valid boundaries across all four execution scopes, exposes execution_scope_kind, scope_kind, correlation_id, stage_identity_digest, and issued_at_unix_millis, and widens infallibly to StageIdempotencyKey preserving every field.
/// Arrange: default built ExecutionStageIdempotencyKey plus constructor params across all four ExecutionIdempotencyScopeKind variants with distinct non-zero byte arrays and timestamps starting at MIN_ISSUED_AT_UNIX_MILLIS.
/// Act: construct ExecutionStageIdempotencyKey via try_new for each case, inspect all five accessors, and widen via into_stage_idempotency_key().
/// Assert: default builder carries StageExecution, each constructed key's accessors match the independent expected values, and into_stage_idempotency_key() produces a StageIdempotencyKey carrying identical scope_kind, correlation_id, stage_identity_digest, and issued_at_unix_millis.
#[test]
fn execution_stage_idempotency_key_try_new_exposes_accessors_and_widens_infallibly() {
    // Arrange
    let built_default = build_execution_stage_idempotency_key(Default::default());
    let cases = [
        (
            "BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING: StageExecution",
            build_execution_stage_idempotency_key_constructor_params(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                    correlation_id: Some([0x31_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0x71_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    issued_at_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
                },
            ),
            ExecutionIdempotencyScopeKind::StageExecution,
            IdempotencyScopeKind::StageExecution,
            [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x71_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            1_u64,
        ),
        (
            "BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING: InnerFamilyCall",
            build_execution_stage_idempotency_key_constructor_params(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                    correlation_id: Some([0x32_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0x72_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    issued_at_unix_millis: Some(2_500_u64),
                },
            ),
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
            IdempotencyScopeKind::InnerFamilyCall,
            [0x32_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x72_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            2_500_u64,
        ),
        (
            "BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING: SagaCompensation",
            build_execution_stage_idempotency_key_constructor_params(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                    correlation_id: Some([0x33_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0x73_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    issued_at_unix_millis: Some(3_500_u64),
                },
            ),
            ExecutionIdempotencyScopeKind::SagaCompensation,
            IdempotencyScopeKind::SagaCompensation,
            [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x73_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            3_500_u64,
        ),
        (
            "BRANCH-EXECUTION-KEY-TRY-NEW-AND-WIDENING: SagaFinalizer",
            build_execution_stage_idempotency_key_constructor_params(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    correlation_id: Some([0x34_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0x74_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    issued_at_unix_millis: Some(4_500_u64),
                },
            ),
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            IdempotencyScopeKind::SagaFinalizer,
            [0x34_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x74_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            4_500_u64,
        ),
    ];

    assert_eq!(
        built_default.execution_scope_kind(),
        ExecutionIdempotencyScopeKind::StageExecution
    );

    for (
        case_name,
        params,
        expected_exec_scope,
        expected_scope,
        expected_correlation_id,
        expected_stage_digest,
        expected_timestamp,
    ) in cases
    {
        // Act
        let exec_key = ExecutionStageIdempotencyKey::try_new(params)
            .expect("non-zero identity arrays and positive timestamp are admitted");
        let widened = exec_key.into_stage_idempotency_key();

        // Assert
        assert_eq!(
            exec_key.execution_scope_kind(),
            expected_exec_scope,
            "{case_name}"
        );
        assert_eq!(exec_key.scope_kind(), expected_scope, "{case_name}");
        assert_eq!(
            exec_key.correlation_id(),
            &expected_correlation_id,
            "{case_name}"
        );
        assert_eq!(
            exec_key.stage_identity_digest(),
            &expected_stage_digest,
            "{case_name}"
        );
        assert_eq!(
            exec_key.issued_at_unix_millis(),
            expected_timestamp,
            "{case_name}"
        );
        assert_eq!(widened.scope_kind(), expected_scope, "{case_name}");
        assert_eq!(
            widened.correlation_id(),
            &expected_correlation_id,
            "{case_name}"
        );
        assert_eq!(
            widened.stage_identity_digest(),
            &expected_stage_digest,
            "{case_name}"
        );
        assert_eq!(
            widened.issued_at_unix_millis(),
            expected_timestamp,
            "{case_name}"
        );
    }
} // execution_stage_idempotency_key_try_new_exposes_accessors_and_widens_infallibly

/// Covers: XA-03@v4, BRANCH-KEY-NARROW-SAGA-RUN
/// Contract: StageIdempotencyKey::into_narrowing returns StageIdempotencyKeyNarrowing::SagaRun carrying the validated StageIdempotencyKey unchanged when scope_kind is SagaRun.
/// Arrange: StageIdempotencyKey built with scope_kind IdempotencyScopeKind::SagaRun, correlation_id [0x5A_u8; 32], stage_identity_digest [0x6B_u8; 64], and issued_at_unix_millis 15_000_u64.
/// Act: consume the key via StageIdempotencyKey::into_narrowing.
/// Assert: returns StageIdempotencyKeyNarrowing::SagaRun preserving SagaRun, [0x5A_u8; 32], [0x6B_u8; 64], and 15_000_u64.
#[test]
fn stage_idempotency_key_into_narrowing_preserves_saga_run_key_unchanged() {
    // Arrange
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x5A_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x6B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(15_000_u64),
    });

    // Act
    let narrowed = saga_key.into_narrowing();

    // Assert
    match narrowed {
        StageIdempotencyKeyNarrowing::SagaRun(returned_key) => {
            assert_eq!(returned_key.scope_kind(), IdempotencyScopeKind::SagaRun);
            assert_eq!(
                returned_key.correlation_id(),
                &[0x5A_u8; CORRELATION_ID_BYTE_LENGTH]
            );
            assert_eq!(
                returned_key.stage_identity_digest(),
                &[0x6B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]
            );
            assert_eq!(returned_key.issued_at_unix_millis(), 15_000_u64);
        }
        StageIdempotencyKeyNarrowing::Execution(exec_key) => {
            panic!("expected StageIdempotencyKeyNarrowing::SagaRun, got {exec_key:?}");
        }
    }
} // stage_idempotency_key_into_narrowing_preserves_saga_run_key_unchanged

/// Covers: XA-03@v4, BRANCH-KEY-NARROW-EXECUTION
/// Contract: StageIdempotencyKey::into_narrowing maps StageExecution, InnerFamilyCall, SagaCompensation, and SagaFinalizer keys into StageIdempotencyKeyNarrowing::Execution(ExecutionStageIdempotencyKey) preserving every field and round-tripping via into_stage_idempotency_key.
/// Arrange: table of four StageIdempotencyKey instances built across StageExecution, InnerFamilyCall, SagaCompensation, and SagaFinalizer with distinct non-zero correlation_id, stage_identity_digest, and timestamps.
/// Act: consume each key via StageIdempotencyKey::into_narrowing and widen the narrowed ExecutionStageIdempotencyKey back via into_stage_idempotency_key.
/// Assert: each case returns StageIdempotencyKeyNarrowing::Execution carrying the exact expected ExecutionIdempotencyScopeKind, widened scope_kind, correlation_id, stage_identity_digest, and timestamp, and widening back equals the original StageIdempotencyKey.
#[test]
fn stage_idempotency_key_into_narrowing_narrows_all_non_saga_run_scopes_to_execution_key() {
    // Arrange
    let cases = [
        (
            "BRANCH-KEY-NARROW-EXECUTION: StageExecution",
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                correlation_id: Some([0x81_u8; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([0x91_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(11_000_u64),
            }),
            ExecutionIdempotencyScopeKind::StageExecution,
            IdempotencyScopeKind::StageExecution,
            [0x81_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x91_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            11_000_u64,
        ),
        (
            "BRANCH-KEY-NARROW-EXECUTION: InnerFamilyCall",
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                correlation_id: Some([0x82_u8; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([0x92_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(12_000_u64),
            }),
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
            IdempotencyScopeKind::InnerFamilyCall,
            [0x82_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x92_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            12_000_u64,
        ),
        (
            "BRANCH-KEY-NARROW-EXECUTION: SagaCompensation",
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                correlation_id: Some([0x83_u8; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([0x93_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(13_000_u64),
            }),
            ExecutionIdempotencyScopeKind::SagaCompensation,
            IdempotencyScopeKind::SagaCompensation,
            [0x83_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x93_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            13_000_u64,
        ),
        (
            "BRANCH-KEY-NARROW-EXECUTION: SagaFinalizer",
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                correlation_id: Some([0x84_u8; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([0x94_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(14_000_u64),
            }),
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            IdempotencyScopeKind::SagaFinalizer,
            [0x84_u8; CORRELATION_ID_BYTE_LENGTH],
            [0x94_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            14_000_u64,
        ),
    ];

    for (
        case_name,
        original_key,
        expected_exec_scope,
        expected_scope,
        expected_correlation_id,
        expected_stage_digest,
        expected_timestamp,
    ) in cases
    {
        // Act
        let narrowed = original_key.into_narrowing();

        // Assert
        match narrowed {
            StageIdempotencyKeyNarrowing::Execution(exec_key) => {
                assert_eq!(
                    exec_key.execution_scope_kind(),
                    expected_exec_scope,
                    "{case_name}"
                );
                assert_eq!(exec_key.scope_kind(), expected_scope, "{case_name}");
                assert_eq!(
                    exec_key.correlation_id(),
                    &expected_correlation_id,
                    "{case_name}"
                );
                assert_eq!(
                    exec_key.stage_identity_digest(),
                    &expected_stage_digest,
                    "{case_name}"
                );
                assert_eq!(
                    exec_key.issued_at_unix_millis(),
                    expected_timestamp,
                    "{case_name}"
                );
                assert_eq!(
                    exec_key.into_stage_idempotency_key(),
                    original_key,
                    "{case_name}"
                );
            }
            StageIdempotencyKeyNarrowing::SagaRun(returned_key) => {
                panic!(
                    "expected StageIdempotencyKeyNarrowing::Execution for {case_name}, got {returned_key:?}"
                );
            }
        }
    }
} // stage_idempotency_key_into_narrowing_narrows_all_non_saga_run_scopes_to_execution_key

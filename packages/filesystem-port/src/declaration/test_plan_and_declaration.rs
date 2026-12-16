//! Unit tests for `FilesystemStagePlanParams::try_new` and `FilesystemStagePlanParams::derive_input_fingerprint` in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};

use super::stage_plan::checked_fingerprint_transcript_dimensions;
use super::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    DerivePlanFingerprintParamsOverrides, FilesystemDeclarationError, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemInputSlotFormsOverrides, FilesystemOperationKind, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParamsOverrides, FilesystemStagePlanParamsOverrides,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, build_atomic_write_form_descriptor,
    build_derive_plan_fingerprint_params, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
    build_filesystem_stage_plan_params_constructor_params,
};

/// Covers: SI-05, PR-04, BRANCH-STAGE-PLAN-SCOPE-MISMATCH, BRANCH-STAGE-PLAN-EFFECT-OPERATION-MISMATCH, BRANCH-STAGE-PLAN-WRITE-FORM-PRESENCE-MISMATCH, BRANCH-STAGE-PLAN-COMPENSABLE-WRITE-REQUIRES-BACKUP-SWAP, BRANCH-STAGE-PLAN-MAX-IO-BYTES-OUT-OF-BOUNDS, BRANCH-STAGE-PLAN-DEADLINE-OUT-OF-BOUNDS, BRANCH-STAGE-PLAN-VALID
/// Contract: FilesystemStagePlanParams::try_new enforces scope alignment, read-only vs irreversible effect posture, write-form exclusivity, ProvisionalBackupSwap on compensable writes, max_io_bytes bounds, and positive bounded call deadlines while preserving admits_crash_repetition.
/// Arrange: valid read-only and compensable/resumable mutating stage plan parameters alongside single-violation parameter sets for every refusal branch.
/// Act: invoke FilesystemStagePlanParams::try_new on each valid and invalid parameter set.
/// Assert: valid stage plans preserve all seven fields (including false/true admits_crash_repetition) and invalid parameter sets return their exact FilesystemDeclarationError variants.
#[test]
fn stage_plan_params_enforce_scope_effect_write_policy_io_bytes_and_deadline_bounds() {
    // Arrange
    let read_slots = build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
        atomic_write_form: Some(None),
        ..Default::default()
    });
    let valid_read_params = build_filesystem_stage_plan_params_constructor_params(
        FilesystemStagePlanParamsConstructorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
            operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
            expected_input_forms: Some(read_slots),
            effect_declaration: Some(FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: false,
            }),
            admits_crash_repetition: Some(false),
            max_io_bytes: Some(MIN_ATOMIC_WRITE_MAX_BYTES),
            call_deadline_millis: Some(MIN_FILESYSTEM_CALL_DEADLINE_MILLIS),
        },
    );
    let create_only_write =
        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
            max_payload_bytes: Some(4_096),
            ..Default::default()
        });
    let create_only_slots = build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
        atomic_write_form: Some(Some(create_only_write)),
        ..Default::default()
    });
    let resumable_finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            ..Default::default()
        });
    let compensable_finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            ..Default::default()
        });
    let valid_resumable_write_params = build_filesystem_stage_plan_params_constructor_params(
        FilesystemStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
            expected_input_forms: Some(create_only_slots),
            effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(
                resumable_finality,
            )),
            admits_crash_repetition: Some(true),
            max_io_bytes: Some(4_096),
            call_deadline_millis: Some(MAX_FILESYSTEM_CALL_DEADLINE_MILLIS),
            ..Default::default()
        },
    );

    let refusal_cases = [
        (
            "plan scope disagrees with slot scope",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    holder_scope: Some(FilesystemHolderScope::TemporaryDirectory),
                    expected_input_forms: Some(read_slots),
                    operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::PlanHolderScopeMismatch {
                plan_scope: FilesystemHolderScope::TemporaryDirectory,
                slot_scope: FilesystemHolderScope::ConfigurationStore,
            },
        ),
        (
            "read-only operation with irreversible finality",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                    expected_input_forms: Some(read_slots),
                    effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(
                        resumable_finality,
                    )),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::ReadOnlyOperationCarriesIrreversibleFinality,
        ),
        (
            "mutating operation with ReadOnly effect",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
                    expected_input_forms: Some(read_slots),
                    effect_declaration: Some(FilesystemEffectDeclaration::ReadOnly {
                        can_refuse_after_admission: true,
                    }),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::MutatingOperationRequiresIrreversibleFinality {
                operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            },
        ),
        (
            "atomic write operation missing write form",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                    expected_input_forms: Some(read_slots),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::AtomicWriteOperationMissingWriteForm,
        ),
        (
            "non-write operation carrying write form",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
                    expected_input_forms: Some(create_only_slots),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::NonWriteOperationCarriesAtomicWriteForm {
                operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            },
        ),
        (
            "compensable write without ProvisionalBackupSwap",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                    expected_input_forms: Some(create_only_slots),
                    effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(
                        compensable_finality,
                    )),
                    max_io_bytes: Some(4_096),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::CompensableWriteRequiresProvisionalBackupSwap,
        ),
        (
            "read operation with zero max_io_bytes",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                    expected_input_forms: Some(read_slots),
                    max_io_bytes: Some(0),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                actual_bytes: 0,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
        (
            "max_io_bytes exceeds MAX_ATOMIC_WRITE_PAYLOAD_BYTES",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
                    expected_input_forms: Some(read_slots),
                    max_io_bytes: Some(MAX_ATOMIC_WRITE_PAYLOAD_BYTES + 1),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                actual_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES + 1,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
        (
            "max_io_bytes disagrees with write_form.max_payload_bytes()",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                    expected_input_forms: Some(create_only_slots),
                    effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(
                        resumable_finality,
                    )),
                    max_io_bytes: Some(8_192),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                actual_bytes: 8_192,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
        (
            "zero call_deadline_millis",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                    expected_input_forms: Some(read_slots),
                    call_deadline_millis: Some(0),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: 0,
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "oversized call_deadline_millis",
            build_filesystem_stage_plan_params_constructor_params(
                FilesystemStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                    expected_input_forms: Some(read_slots),
                    call_deadline_millis: Some(MAX_FILESYSTEM_CALL_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            FilesystemDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS + 1,
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            },
        ),
    ];

    // Act
    let admitted_read = FilesystemStagePlanParams::try_new(valid_read_params)
        .expect("valid read stage plan is admitted");
    let admitted_write = FilesystemStagePlanParams::try_new(valid_resumable_write_params)
        .expect("valid resumable write stage plan is admitted");

    // Assert
    assert_eq!(
        admitted_read.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(
        admitted_read.operation_kind(),
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert_eq!(admitted_read.expected_input_forms(), read_slots);
    assert_eq!(
        admitted_read.effect_declaration(),
        FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: false,
        }
    );
    assert!(!admitted_read.admits_crash_repetition());
    assert_eq!(admitted_read.max_io_bytes(), MIN_ATOMIC_WRITE_MAX_BYTES);
    assert_eq!(
        admitted_read.call_deadline_millis(),
        MIN_FILESYSTEM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        admitted_write.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(
        admitted_write.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert_eq!(admitted_write.expected_input_forms(), create_only_slots);
    assert_eq!(
        admitted_write.effect_declaration(),
        FilesystemEffectDeclaration::Irreversible(resumable_finality)
    );
    assert!(admitted_write.admits_crash_repetition());
    assert_eq!(admitted_write.max_io_bytes(), 4_096);
    assert_eq!(
        admitted_write.call_deadline_millis(),
        MAX_FILESYSTEM_CALL_DEADLINE_MILLIS
    );

    for (label, params, expected_error) in refusal_cases {
        assert_eq!(
            FilesystemStagePlanParams::try_new(params),
            Err(expected_error),
            "case: {label}"
        );
    }
} // stage_plan_params_enforce_scope_effect_write_policy_io_bytes_and_deadline_bounds

/// Covers: SI-05, PR-04, BRANCH-PLAN-FINGERPRINT-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-PLAN-FINGERPRINT-TRANSCRIPT-OVERFLOW, BRANCH-PLAN-FINGERPRINT-PRIMITIVE-REFUSAL, BRANCH-PLAN-FINGERPRINT-SUCCESS
/// Contract: derive_input_fingerprint rejects oversized context > 32 KiB, refuses overflowing transcript dimensions, delegates invalid key/digest-count refusals to InputFingerprint::from_components with Error::source preserved, and frames an injective deterministic KMAC256 InputFingerprint over plan fields, context, and secret digests.
/// Arrange: two stage plans differing in call_deadline_millis, exact 32768B and oversized 32769B public contexts, overflowing transcript dimensions, empty digest key, and distinct KeyedDigest slices.
/// Act: invoke checked_fingerprint_transcript_dimensions on overflowing sizes and derive_input_fingerprint across valid and invalid inputs.
/// Assert: oversized context returns FingerprintContextExceedsMaximum, overflowing dimensions return FingerprintTranscriptOverflow, empty key returns IdempotencyPrimitive(EmptyFingerprintDigestKey) with matching Error::source, identical inputs match, and altered plan fields, contexts, or secret digests produce distinct fingerprints.
#[test]
fn stage_plan_derive_input_fingerprint_enforces_bounds_and_frames_injective_transcript() {
    // Arrange
    let plan_a = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        call_deadline_millis: Some(5_000),
        ..Default::default()
    });
    let plan_b = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        call_deadline_millis: Some(6_000),
        ..Default::default()
    });
    let digest_one = [build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x11_u8; 64]),
    })];
    let digest_two = [build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x22_u8; 64]),
    })];
    let max_ctx = vec![0x41_u8; MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES];
    let oversized_ctx = vec![0x41_u8; MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES + 1];

    // Act
    let overflow_u32 = checked_fingerprint_transcript_dimensions(64, usize::MAX);
    let overflow_add = checked_fingerprint_transcript_dimensions(usize::MAX, 1);
    let too_long = plan_a.derive_input_fingerprint(build_derive_plan_fingerprint_params(
        b"prf-key-01",
        &oversized_ctx,
        &digest_one,
        DerivePlanFingerprintParamsOverrides,
    ));
    let empty_key = plan_a.derive_input_fingerprint(build_derive_plan_fingerprint_params(
        b"",
        b"ctx-a",
        &digest_one,
        DerivePlanFingerprintParamsOverrides,
    ));
    let fp_a1 = plan_a
        .derive_input_fingerprint(build_derive_plan_fingerprint_params(
            b"prf-key-01",
            &max_ctx,
            &digest_one,
            DerivePlanFingerprintParamsOverrides,
        ))
        .expect("32 KiB boundary context succeeds");
    let fp_a2 = plan_a
        .derive_input_fingerprint(build_derive_plan_fingerprint_params(
            b"prf-key-01",
            &max_ctx,
            &digest_one,
            DerivePlanFingerprintParamsOverrides,
        ))
        .expect("repeated identical fingerprint call succeeds");
    let fp_b = plan_b
        .derive_input_fingerprint(build_derive_plan_fingerprint_params(
            b"prf-key-01",
            &max_ctx,
            &digest_one,
            DerivePlanFingerprintParamsOverrides,
        ))
        .expect("plan_b fingerprint succeeds");
    let fp_other_digest = plan_a
        .derive_input_fingerprint(build_derive_plan_fingerprint_params(
            b"prf-key-01",
            &max_ctx,
            &digest_two,
            DerivePlanFingerprintParamsOverrides,
        ))
        .expect("plan_a with different secret digest succeeds");
    let fp_other_ctx = plan_a
        .derive_input_fingerprint(build_derive_plan_fingerprint_params(
            b"prf-key-01",
            b"ctx-b",
            &digest_one,
            DerivePlanFingerprintParamsOverrides,
        ))
        .expect("plan_a with different public context succeeds");

    // Assert
    assert_eq!(
        overflow_u32,
        Err(FilesystemDeclarationError::FingerprintTranscriptOverflow)
    );
    assert_eq!(
        overflow_add,
        Err(FilesystemDeclarationError::FingerprintTranscriptOverflow)
    );
    assert_eq!(
        too_long,
        Err(
            FilesystemDeclarationError::FingerprintContextExceedsMaximum {
                actual_bytes: MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES + 1,
                max_bytes: MAX_FILESYSTEM_FINGERPRINT_CONTEXT_BYTES,
            }
        )
    );
    assert_eq!(
        empty_key,
        Err(FilesystemDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        ))
    );
    if let Err(err) = &empty_key {
        let downcast = err
            .source()
            .and_then(|cause| cause.downcast_ref::<IdempotencyPrimitiveError>());
        assert_eq!(
            downcast,
            Some(&IdempotencyPrimitiveError::EmptyFingerprintDigestKey)
        );
    }
    assert_eq!(fp_a1, fp_a2);
    assert_ne!(fp_a1, fp_b);
    assert_ne!(fp_a1, fp_other_ctx);
    assert_ne!(fp_a1, fp_other_digest);
} // stage_plan_derive_input_fingerprint_enforces_bounds_and_frames_injective_transcript

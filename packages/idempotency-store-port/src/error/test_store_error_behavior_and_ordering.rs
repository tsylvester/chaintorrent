//! Unit tests proving `IdempotencyStoreError` inspectors, telemetry views, consuming single-use extractors, outer equality, secret-free formatting, and `std::error::Error::source` in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, SingleUseCustodyValue,
    build_observed_settlement_outcome_record, build_single_use_custody_slot,
};

use super::interface::{
    IdempotencyStoreCauseKind, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorInstrumentationView, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreSlotKind, RecoveredSingleUseSlotSummary,
};
use super::mock::{
    KeyPayloadMismatchContextConstructorParamsOverrides, PreCustodyMemberErrorParamsOverrides,
    PreCustodyReceiptRefusalErrorParamsOverrides, PreCustodyRefusalErrorParamsOverrides,
    ReceiptFormRefusalContextConstructorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    SampleIdempotencyMemberError, SampleIdempotencyMemberErrorOverrides,
    build_key_payload_mismatch_context, build_live_lease_conflict_context,
    build_pre_custody_member_error_params, build_pre_custody_receipt_refusal_error_params,
    build_pre_custody_refusal_error_params, build_receipt_form_refusal_context,
    build_replayed_failure_error_params, build_sample_idempotency_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct SecondOpaqueMemberError(&'static str);

impl Display for SecondOpaqueMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "second member error: {}", self.0)
    }
}

impl std::error::Error for SecondOpaqueMemberError {}

/// Covers: XA-03, BRANCH-ERROR-INSPECT-AND-INSTRUMENTATION-SUMMARY, BRANCH-ERROR-CONSUME-AND-SPLIT-SINGLE-USE-INPUTS, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-FORMAT-FORM-DESCRIPTORS-ONLY, BRANCH-ERROR-STD-SOURCE-DELEGATION
/// Contract: IdempotencyStoreError borrows fields and repeated slot summaries into instrumentation_summary, consumes or splits single-use inputs by move while retaining !Clone BoxedMemberError, compares outer equality ignoring opaque sources and comparing slots in constant time under test, formats secret-free descriptors, and delegates Error::source to BoxedMemberError or ReceiptFormRefusal declaration_error.
/// Arrange: secret-bearing SingleUseCustodySlot values with sentinel bytes, MemberSource errors with distinct inner error types, and ReceiptFormRefusal, KeyPayloadMismatch, LiveLeaseConflict, and ReplayedFailure errors.
/// Act: inspect accessors and instrumentation_summary, invoke into_unconsumed_single_use_slots / into_partitioned_single_use_inputs / split_unconsumed_single_use_inputs, compare PartialEq pairs, format Debug/Display, and inspect Error::source.
/// Assert: instrumentation_summary matches whole expected views, split preserves member error downcasting with empty slots, outer equality ignores opaque source differences while detecting slot content differences, Debug/Display contain zero sentinel bytes, and Error::source delegates exclusively on MemberSource and Some(declaration_error).
#[test]
fn store_error_inspectors_telemetry_extractors_outer_equality_formatting_and_source_hold() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 16,
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let sentinel_a = b"TOP_SECRET_KEY_A";
    let sentinel_b = b"TOP_SECRET_KEY_B";
    let sample_member =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
            code: Some(901),
            detail: Some("tx commit io failure".to_owned()),
        });
    let decl_err = IdempotencyStoreDeclarationError::ZeroSlotKeyedDigest;
    let receipt_with_decl =
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            rejected_slot: Some(IdempotencyStoreSlotKind::InputFingerprintRecord),
            declaration_error: Some(Some(decl_err.clone())),
        });
    let receipt_no_decl =
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            rejected_slot: Some(IdempotencyStoreSlotKind::InputFingerprintRecord),
            declaration_error: Some(None),
        });
    let mismatch_ctx = build_key_payload_mismatch_context(
        KeyPayloadMismatchContextConstructorParamsOverrides::default(),
    );
    let observed = build_observed_settlement_outcome_record(Default::default());
    let dup_slots_primary = vec![
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(2),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_a.to_vec()),
                        },
                    ))),
                },
            ))),
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(2),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_a.to_vec()),
                        },
                    ))),
                },
            ))),
        }),
    ];
    let dup_slots_other_source = vec![
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(2),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_a.to_vec()),
                        },
                    ))),
                },
            ))),
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(2),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_a.to_vec()),
                        },
                    ))),
                },
            ))),
        }),
    ];
    let diff_byte_slots = vec![
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(2),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_a.to_vec()),
                        },
                    ))),
                },
            ))),
        }),
        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
            slot_index: Some(2),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_b.to_vec()),
                        },
                    ))),
                },
            ))),
        }),
    ];
    let receipt_decl_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel_a.to_vec()),
                    },
                ))),
            },
        ))),
    });
    let member_dup_params =
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            source: Some(Box::new(sample_member.clone())),
            unconsumed_single_use_slots: Some(dup_slots_primary),
        });
    let member_other_source_params =
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            source: Some(Box::new(SecondOpaqueMemberError("different-opaque-error"))),
            unconsumed_single_use_slots: Some(dup_slots_other_source),
        });
    let member_diff_bytes_params =
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            source: Some(Box::new(sample_member.clone())),
            unconsumed_single_use_slots: Some(diff_byte_slots),
        });
    let receipt_decl_params = build_pre_custody_receipt_refusal_error_params(
        PreCustodyReceiptRefusalErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
            member_identifier: Some(None),
            receipt_refusal: Some(receipt_with_decl),
            unconsumed_single_use_slots: Some(vec![receipt_decl_slot]),
        },
    );
    let receipt_none_params = build_pre_custody_receipt_refusal_error_params(
        PreCustodyReceiptRefusalErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
            member_identifier: Some(None),
            receipt_refusal: Some(receipt_no_decl),
            unconsumed_single_use_slots: Some(Vec::new()),
        },
    );
    let mismatch_params =
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            refusal: Some(IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(
                Box::new(mismatch_ctx.clone()),
            )),
            ..Default::default()
        });
    let replay_params = build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
        observed_outcome: Some(observed.clone()),
        ..Default::default()
    });
    let live_params =
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            refusal: Some(IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(
                Box::new(build_live_lease_conflict_context(Default::default())),
            )),
            ..Default::default()
        });

    // Act
    let member_error_with_dup_slots =
        IdempotencyStoreError::from_pre_custody_member(member_dup_params);
    let member_error_same_slots_other_source =
        IdempotencyStoreError::from_pre_custody_member(member_other_source_params);
    let member_error_diff_slot_bytes =
        IdempotencyStoreError::from_pre_custody_member(member_diff_bytes_params);
    let receipt_err_decl =
        IdempotencyStoreError::from_pre_custody_receipt_refusal(receipt_decl_params);
    let receipt_err_none =
        IdempotencyStoreError::from_pre_custody_receipt_refusal(receipt_none_params);
    let mismatch_err = IdempotencyStoreError::from_pre_custody_refusal(mismatch_params);
    let replay_err = IdempotencyStoreError::from_replayed_failure(replay_params);
    let live_err = IdempotencyStoreError::from_pre_custody_refusal(live_params);

    let actual_disposition = member_error_with_dup_slots.disposition();
    let actual_operation = member_error_with_dup_slots.operation_kind();
    let actual_member = member_error_with_dup_slots.member_identifier();
    let actual_cause_kind = member_error_with_dup_slots.cause_kind();
    let actual_refusal_detail_none = member_error_with_dup_slots.refusal_detail().is_none();
    let actual_refusal_kind = member_error_with_dup_slots.refusal_kind();
    let actual_inner_cause_kind = member_error_with_dup_slots.cause().cause_kind();
    let actual_has_unconsumed = member_error_with_dup_slots.has_unconsumed_single_use_inputs();
    let actual_slot_summaries = member_error_with_dup_slots.unconsumed_slot_summaries();
    let actual_member_telemetry = member_error_with_dup_slots.instrumentation_summary();
    let actual_receipt_rejected_slot = receipt_err_decl.instrumentation_summary().rejected_slot;
    let actual_mismatch_conflict = mismatch_err
        .instrumentation_summary()
        .deduplication_conflict;
    let actual_replay_fact = replay_err.instrumentation_summary().replayed_fact_kind;
    let same_slots_diff_source_equal =
        member_error_with_dup_slots == member_error_same_slots_other_source;
    let diff_slot_bytes_equal = member_error_with_dup_slots == member_error_diff_slot_bytes;
    let debug_text = format!("{member_error_with_dup_slots:?}");
    let display_text = format!("{member_error_with_dup_slots}");
    let no_member_display = format!("{receipt_err_decl}");
    let member_std_source_matches = member_error_with_dup_slots
        .source()
        .and_then(|s| s.downcast_ref::<SampleIdempotencyMemberError>())
        == Some(&sample_member);
    let receipt_decl_std_source_matches = receipt_err_decl
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreDeclarationError>())
        == Some(&decl_err);
    let receipt_none_std_source_absent = receipt_err_none.source().is_none();
    let live_std_source_absent = live_err.source().is_none();
    let direct_slots = receipt_err_decl.into_unconsumed_single_use_slots();
    let partitioned = member_error_same_slots_other_source.into_partitioned_single_use_inputs();
    let split = member_error_with_dup_slots.split_unconsumed_single_use_inputs();

    // Assert
    let expected_slot_summary = RecoveredSingleUseSlotSummary::from_slot_form(
        2,
        SingleUseCustodySlotForm::RawWrapper(su_form),
    );
    assert_eq!(
        actual_disposition,
        IdempotencyStoreDisposition::PreEffectFailure
    );
    assert_eq!(
        actual_operation,
        IdempotencyStoreOperationKind::AcquireStageLease
    );
    assert_eq!(actual_member, Some(IdempotencyStoreIdentifier::Redb));
    assert_eq!(actual_cause_kind, IdempotencyStoreCauseKind::MemberSource);
    assert!(actual_refusal_detail_none);
    assert_eq!(actual_refusal_kind, None);
    assert_eq!(
        actual_inner_cause_kind,
        IdempotencyStoreCauseKind::MemberSource
    );
    assert!(actual_has_unconsumed);
    assert_eq!(
        actual_slot_summaries,
        vec![expected_slot_summary, expected_slot_summary]
    );
    assert_eq!(
        actual_member_telemetry,
        IdempotencyStoreErrorInstrumentationView {
            disposition: IdempotencyStoreDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            cause_kind: IdempotencyStoreCauseKind::MemberSource,
            refusal_kind: None,
            rejected_slot: None,
            replayed_fact_kind: None,
            deduplication_conflict: None,
            unconsumed_slots: vec![expected_slot_summary, expected_slot_summary],
        }
    );
    assert_eq!(
        actual_receipt_rejected_slot,
        Some(IdempotencyStoreSlotKind::InputFingerprintRecord)
    );
    assert_eq!(
        actual_mismatch_conflict,
        Some(mismatch_ctx.project_deduplication_descriptors())
    );
    assert_eq!(actual_replay_fact, Some(observed.fact_kind()));

    assert!(
        same_slots_diff_source_equal,
        "BRANCH-ERROR-OUTER-EQUALITY: opaque member sources ignored"
    );
    assert!(
        !diff_slot_bytes_equal,
        "BRANCH-ERROR-OUTER-EQUALITY: constant-time slot comparison detects payload byte difference"
    );
    assert_ne!(mismatch_err, live_err);

    assert!(debug_text.contains("acquire_stage_lease"));
    assert!(debug_text.contains("pre_effect_failure"));
    assert!(debug_text.contains("redb"));
    assert!(!debug_text.contains("TOP_SECRET"));
    assert!(display_text.contains("acquire_stage_lease"));
    assert!(display_text.contains("pre_effect_failure"));
    assert!(!display_text.contains("TOP_SECRET"));
    assert!(!no_member_display.contains("TOP_SECRET"));

    assert!(
        member_std_source_matches,
        "BRANCH-ERROR-STD-SOURCE-DELEGATION: MemberSource delegates Error::source"
    );
    assert!(
        receipt_decl_std_source_matches,
        "BRANCH-ERROR-STD-SOURCE-DELEGATION: ReceiptFormRefusal with Some(declaration_error) delegates Error::source"
    );
    assert!(
        receipt_none_std_source_absent,
        "BRANCH-ERROR-STD-SOURCE-DELEGATION: ReceiptFormRefusal with None returns None"
    );
    assert!(
        live_std_source_absent,
        "BRANCH-ERROR-STD-SOURCE-DELEGATION: non-receipt RefusalDetail returns None"
    );

    assert_eq!(direct_slots.len(), 1);
    assert_eq!(partitioned.raw_wrappers.len(), 2);
    assert!(
        !split
            .error_without_inputs
            .has_unconsumed_single_use_inputs()
    );
    assert_eq!(
        split
            .error_without_inputs
            .downcast_member_source::<SampleIdempotencyMemberError>(),
        Some(&sample_member)
    );
    assert_eq!(split.recovered_inputs.raw_wrappers.len(), 2);
} // store_error_inspectors_telemetry_extractors_outer_equality_formatting_and_source_hold

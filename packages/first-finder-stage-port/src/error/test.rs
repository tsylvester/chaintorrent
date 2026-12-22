//! Unit tests for closed-set ordering, identifier spellings, wire codes, dispositions, narrowed disposition subsets, and `XA-04` safe recovery guidance in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    DeploymentBootstrapInputFormOverrides, FirstFinderStageInputForm, FirstFinderStageOutputForm,
    build_deployment_bootstrap_input_form,
};

use super::interface::{
    FirstFinderFailedCapability, FirstFinderKeyPayloadComparison, FirstFinderPostEffectDisposition,
    FirstFinderPreEffectDisposition, FirstFinderRecoveryAction, FirstFinderRefusalDetailKind,
    FirstFinderSettledRefusalDisposition, FirstFinderSlotFormComparison, FirstFinderStageCauseKind,
    FirstFinderStageDisposition, FirstFinderStageDispositionNarrowing, FirstFinderStageErrorDomain,
    FirstFinderStageErrorValidationError, FirstFinderStageSlotForm,
    MAX_RECOVERED_ENCAPSULATED_KEYS, MAX_RECOVERED_PIECE_GROUP_KEYS, MAX_RECOVERED_SIGNED_INTENTS,
    MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS,
};
use super::mock::{
    FirstFinderKeyPayloadMismatchOverrides, FirstFinderReceiptFormMismatchOverrides,
    build_first_finder_key_payload_mismatch, build_first_finder_receipt_form_mismatch,
};

struct VariantRoundTrip<T> {
    variant: T,
    expected_name: &'static str,
    actual_name: &'static str,
    from_name: Result<T, FirstFinderStageErrorValidationError>,
    try_from_name: Result<T, FirstFinderStageErrorValidationError>,
    expected_code: u8,
    actual_code: u8,
    from_code: Result<T, FirstFinderStageErrorValidationError>,
    try_from_code: Result<T, FirstFinderStageErrorValidationError>,
}

struct WireCodedIdentifierCheckResults<T> {
    all: Vec<T>,
    domain: FirstFinderStageErrorDomain,
    expected_count: usize,
    strictly_ascending: bool,
    btree_sorted: Vec<T>,
    round_trips: Vec<VariantRoundTrip<T>>,
    unknown_name_results: [Result<T, FirstFinderStageErrorValidationError>; 2],
    zero_code_results: [Result<T, FirstFinderStageErrorValidationError>; 2],
    out_of_range_code: u8,
    over_code_results: [Result<T, FirstFinderStageErrorValidationError>; 2],
}

fn exercise_wire_coded_identifier_laws<T>(
    all: &[T],
    domain: FirstFinderStageErrorDomain,
    expected_names: &[&'static str],
    name_fn: fn(T) -> &'static str,
    from_name_fn: fn(&str) -> Result<T, FirstFinderStageErrorValidationError>,
    wire_code_fn: fn(T) -> u8,
    from_code_fn: fn(u8) -> Result<T, FirstFinderStageErrorValidationError>,
) -> WireCodedIdentifierCheckResults<T>
where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = FirstFinderStageErrorValidationError>
        + TryFrom<u8, Error = FirstFinderStageErrorValidationError>,
{
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let btree_sorted: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let round_trips = all
        .iter()
        .zip(expected_names.iter())
        .enumerate()
        .map(|(idx, (&variant, &expected_name))| {
            let expected_code =
                u8::try_from(idx.saturating_add(1)).expect("closed identifier count fits in u8");
            VariantRoundTrip {
                variant,
                expected_name,
                actual_name: name_fn(variant),
                from_name: from_name_fn(expected_name),
                try_from_name: T::try_from(expected_name),
                expected_code,
                actual_code: wire_code_fn(variant),
                from_code: from_code_fn(expected_code),
                try_from_code: T::try_from(expected_code),
            }
        })
        .collect();
    let out_of_range_code =
        u8::try_from(all.len().saturating_add(1)).expect("out-of-range code fits in u8");
    WireCodedIdentifierCheckResults {
        all: all.to_vec(),
        domain,
        expected_count: expected_names.len(),
        strictly_ascending,
        btree_sorted,
        round_trips,
        unknown_name_results: [
            from_name_fn("unrecognized_variant_name"),
            T::try_from("unrecognized_variant_name"),
        ],
        zero_code_results: [from_code_fn(0_u8), T::try_from(0_u8)],
        out_of_range_code,
        over_code_results: [
            from_code_fn(out_of_range_code),
            T::try_from(out_of_range_code),
        ],
    }
}

fn assert_wire_coded_identifier_results<T>(results: WireCodedIdentifierCheckResults<T>)
where
    T: Copy + Eq + std::fmt::Debug,
{
    assert_eq!(results.all.len(), results.expected_count);
    assert!(results.strictly_ascending);
    assert_eq!(results.btree_sorted, results.all);
    for rt in results.round_trips {
        assert_eq!(rt.actual_name, rt.expected_name);
        assert_eq!(rt.from_name, Ok(rt.variant));
        assert_eq!(rt.try_from_name, Ok(rt.variant));
        assert_eq!(rt.actual_code, rt.expected_code);
        assert_eq!(rt.from_code, Ok(rt.variant));
        assert_eq!(rt.try_from_code, Ok(rt.variant));
    }
    let expected_unknown_name = Err(
        FirstFinderStageErrorValidationError::UnknownIdentifierName {
            domain: results.domain,
            unrecognized_name: "unrecognized_variant_name".to_owned(),
        },
    );
    assert_eq!(results.unknown_name_results[0], expected_unknown_name);
    assert_eq!(results.unknown_name_results[1], expected_unknown_name);
    let expected_zero_code = Err(FirstFinderStageErrorValidationError::UnknownWireCode {
        domain: results.domain,
        wire_code: 0_u8,
    });
    assert_eq!(results.zero_code_results[0], expected_zero_code);
    assert_eq!(results.zero_code_results[1], expected_zero_code);
    let expected_over_code = Err(FirstFinderStageErrorValidationError::UnknownWireCode {
        domain: results.domain,
        wire_code: results.out_of_range_code,
    });
    assert_eq!(results.over_code_results[0], expected_over_code);
    assert_eq!(results.over_code_results[1], expected_over_code);
}

/// Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: Every wire-coded error identifier enum ranks ALL in strictly ascending Ord and wire_code 1..=N order, admits exact spellings and wire codes, and refuses unknown names, 0_u8, and out-of-range codes with its typed domain error.
/// Arrange: ALL slices and canonical spelling tables for all six wire-coded error identifier enums plus recovery ceiling constants.
/// Act: evaluate ascending Ord, BTreeSet iteration order, name/try_from_name/TryFrom<&str>, and wire_code/try_from_wire_code/TryFrom<u8> across all six enums.
/// Assert: every variant round-trips both name and wire code, unknown names and 0_u8/out-of-range codes return exact UnknownIdentifierName/UnknownWireCode errors, and MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS equals 5 + 1024 + 1024 + 16.
#[test]
fn wire_coded_identifiers_enforce_order_spelling_and_wire_code_admission() {
    // Arrange
    let expected_total = 5_usize
        .saturating_add(MAX_RECOVERED_PIECE_GROUP_KEYS)
        .saturating_add(MAX_RECOVERED_ENCAPSULATED_KEYS)
        .saturating_add(MAX_RECOVERED_SIGNED_INTENTS);

    // Act
    let domain_results = exercise_wire_coded_identifier_laws(
        &FirstFinderStageErrorDomain::ALL,
        FirstFinderStageErrorDomain::Domain,
        &[
            "domain",
            "disposition",
            "cause_kind",
            "refusal_detail_kind",
            "failed_capability",
            "recovery_action",
        ],
        FirstFinderStageErrorDomain::name,
        FirstFinderStageErrorDomain::try_from_name,
        FirstFinderStageErrorDomain::wire_code,
        FirstFinderStageErrorDomain::try_from_wire_code,
    );
    let disposition_results = exercise_wire_coded_identifier_laws(
        &FirstFinderStageDisposition::ALL,
        FirstFinderStageErrorDomain::Disposition,
        &[
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ],
        FirstFinderStageDisposition::name,
        FirstFinderStageDisposition::try_from_name,
        FirstFinderStageDisposition::wire_code,
        FirstFinderStageDisposition::try_from_wire_code,
    );
    let cause_kind_results = exercise_wire_coded_identifier_laws(
        &FirstFinderStageCauseKind::ALL,
        FirstFinderStageErrorDomain::CauseKind,
        &["member_source", "refusal_detail"],
        FirstFinderStageCauseKind::name,
        FirstFinderStageCauseKind::try_from_name,
        FirstFinderStageCauseKind::wire_code,
        FirstFinderStageCauseKind::try_from_wire_code,
    );
    let refusal_detail_kind_results = exercise_wire_coded_identifier_laws(
        &FirstFinderRefusalDetailKind::ALL,
        FirstFinderStageErrorDomain::RefusalDetailKind,
        &[
            "receipt_form_refusal",
            "unselected_identifier",
            "replayed_failure",
            "live_lease_conflict",
            "key_payload_mismatch",
            "already_claimed_single_use_output",
        ],
        FirstFinderRefusalDetailKind::name,
        FirstFinderRefusalDetailKind::try_from_name,
        FirstFinderRefusalDetailKind::wire_code,
        FirstFinderRefusalDetailKind::try_from_wire_code,
    );
    let failed_capability_results = exercise_wire_coded_identifier_laws(
        &FirstFinderFailedCapability::ALL,
        FirstFinderStageErrorDomain::FailedCapability,
        &[
            "stage_admission",
            "upstream_ingest",
            "foreground_cas_commit",
            "durable_job_custody",
            "entropy_and_key_generation",
            "payload_encryption_and_sidecar",
            "escrow_race_registration",
            "escrow_key_custody",
            "seeding_and_self_grant",
            "dependency_closure_bootstrap",
        ],
        FirstFinderFailedCapability::name,
        FirstFinderFailedCapability::try_from_name,
        FirstFinderFailedCapability::wire_code,
        FirstFinderFailedCapability::try_from_wire_code,
    );
    let recovery_action_results = exercise_wire_coded_identifier_laws(
        &FirstFinderRecoveryAction::ALL,
        FirstFinderStageErrorDomain::RecoveryAction,
        &[
            "retry_with_fresh_inputs",
            "reconcile_under_existing_key",
            "wait_for_active_lease_or_inspect_store",
            "inspect_settled_outcome_record",
            "zeroize_loser_and_resolve_canonical_winner",
            "restore_custody_or_verify_authorized_grant",
            "verify_upstream_and_retry_ingest",
            "correct_plan_or_form_declaration",
            "do_not_reclaim_consumed_output",
        ],
        FirstFinderRecoveryAction::name,
        FirstFinderRecoveryAction::try_from_name,
        FirstFinderRecoveryAction::wire_code,
        FirstFinderRecoveryAction::try_from_wire_code,
    );

    // Assert
    assert_eq!(MAX_RECOVERED_PIECE_GROUP_KEYS, 1_024_usize);
    assert_eq!(MAX_RECOVERED_ENCAPSULATED_KEYS, 1_024_usize);
    assert_eq!(MAX_RECOVERED_SIGNED_INTENTS, 16_usize);
    assert_eq!(MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS, expected_total);

    assert_wire_coded_identifier_results(domain_results);
    assert_wire_coded_identifier_results(disposition_results);
    assert_wire_coded_identifier_results(cause_kind_results);
    assert_wire_coded_identifier_results(refusal_detail_kind_results);
    assert_wire_coded_identifier_results(failed_capability_results);
    assert_wire_coded_identifier_results(recovery_action_results);
} // wire_coded_identifiers_enforce_order_spelling_and_wire_code_admission

/// Covers: FF-03, FF-04, CR-05, BRANCH-CLOSED-SET-ORDER, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERABLE, BRANCH-DISPOSITION-POST-EFFECT-OR-IN-FLIGHT, BRANCH-DISPOSITION-SUBSET-WIDENING-AND-SPELLING
/// Contract: Dispositions partition pre-effect recoverable from in-flight/settled dispositions, narrowed subsets rank in ascending widened order, and every subset widens and spells identically to FirstFinderStageDisposition.
/// Arrange: all four FirstFinderStageDisposition variants and ALL slices of all three narrowed disposition subsets.
/// Act: evaluate recovery/effect predicates, into_narrowing, into_disposition, name, and BTreeSet ordering across dispositions and narrowed subsets.
/// Assert: ValueRefusal and PreEffectFailure permit recovery and narrow to PreEffectRecoverable; SettledPostEffectFailure and AmbiguousInFlightFailure forbid recovery and narrow to InFlightOrSettled; subset ALL order and spellings match widened dispositions.
#[test]
fn dispositions_and_narrowed_subsets_partition_recovery_and_preserve_order() {
    // Arrange
    let pre_all = FirstFinderPreEffectDisposition::ALL;
    let post_all = FirstFinderPostEffectDisposition::ALL;
    let settled_all = FirstFinderSettledRefusalDisposition::ALL;

    // Act
    let narrowed: Vec<FirstFinderStageDispositionNarrowing> = FirstFinderStageDisposition::ALL
        .into_iter()
        .map(FirstFinderStageDisposition::into_narrowing)
        .collect();
    let narrowing_set: Vec<FirstFinderStageDispositionNarrowing> = narrowed
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(pre_all.windows(2).all(|p| p[0] < p[1]));
    assert!(post_all.windows(2).all(|p| p[0] < p[1]));
    assert!(settled_all.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(narrowing_set, narrowed);

    for disposition in FirstFinderStageDisposition::ALL {
        match disposition {
            FirstFinderStageDisposition::ValueRefusal => {
                assert!(disposition.permits_unconsumed_input_recovery());
                assert!(!disposition.indicates_effect_in_flight_or_settled());
                assert_eq!(
                    disposition.into_narrowing(),
                    FirstFinderStageDispositionNarrowing::PreEffectRecoverable(
                        FirstFinderPreEffectDisposition::ValueRefusal
                    )
                );
            }
            FirstFinderStageDisposition::PreEffectFailure => {
                assert!(disposition.permits_unconsumed_input_recovery());
                assert!(!disposition.indicates_effect_in_flight_or_settled());
                assert_eq!(
                    disposition.into_narrowing(),
                    FirstFinderStageDispositionNarrowing::PreEffectRecoverable(
                        FirstFinderPreEffectDisposition::PreEffectFailure
                    )
                );
            }
            FirstFinderStageDisposition::SettledPostEffectFailure => {
                assert!(!disposition.permits_unconsumed_input_recovery());
                assert!(disposition.indicates_effect_in_flight_or_settled());
                assert_eq!(
                    disposition.into_narrowing(),
                    FirstFinderStageDispositionNarrowing::InFlightOrSettled(
                        FirstFinderPostEffectDisposition::SettledPostEffect
                    )
                );
            }
            FirstFinderStageDisposition::AmbiguousInFlightFailure => {
                assert!(!disposition.permits_unconsumed_input_recovery());
                assert!(disposition.indicates_effect_in_flight_or_settled());
                assert_eq!(
                    disposition.into_narrowing(),
                    FirstFinderStageDispositionNarrowing::InFlightOrSettled(
                        FirstFinderPostEffectDisposition::AmbiguousInFlight
                    )
                );
            }
        }
    }

    for pre in pre_all {
        let widened = pre.into_disposition();
        assert_eq!(pre.name(), widened.name());
        assert!(widened.permits_unconsumed_input_recovery());
    }
    for post in post_all {
        let widened = post.into_disposition();
        assert_eq!(post.name(), widened.name());
        assert!(!widened.permits_unconsumed_input_recovery());
    }
    for settled in settled_all {
        let widened = settled.into_disposition();
        assert_eq!(settled.name(), widened.name());
    }
    assert_eq!(
        settled_all.map(FirstFinderSettledRefusalDisposition::into_disposition),
        [
            FirstFinderStageDisposition::ValueRefusal,
            FirstFinderStageDisposition::SettledPostEffectFailure,
        ]
    );
} // dispositions_and_narrowed_subsets_partition_recovery_and_preserve_order

/// Covers: XA-04, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// Contract: Every FirstFinderRecoveryAction variant yields a distinct non-empty, secret-free safe recovery instruction naming zero insecure bypasses.
/// Arrange: all nine FirstFinderRecoveryAction variants in ALL.
/// Act: collect guidance_message() for every variant into a vector and BTreeSet.
/// Assert: every message is non-empty, all nine messages are distinct, and none suggests bypassing verification, disabling checks, or printing secrets.
#[test]
fn recovery_action_guidance_messages_are_distinct_safe_and_bypass_free() {
    // Arrange
    let actions = FirstFinderRecoveryAction::ALL;

    // Act
    let messages: Vec<&'static str> = actions
        .into_iter()
        .map(FirstFinderRecoveryAction::guidance_message)
        .collect();
    let unique: BTreeSet<&'static str> = messages.iter().copied().collect();

    // Assert
    assert_eq!(unique.len(), actions.len());
    for message in messages {
        assert!(!message.is_empty());
        let lower = message.to_ascii_lowercase();
        assert!(!lower.contains("bypass"));
        assert!(!lower.contains("skip verification"));
        assert!(!lower.contains("disable verification"));
        assert!(!lower.contains("--no-verify"));
    }
} // recovery_action_guidance_messages_are_distinct_safe_and_bypass_free

/// Covers: FF-01, FF-03, FF-07, BRANCH-CLOSED-SET-ORDER
/// Contract: Parameterized slot-form and mismatch sums and structs derive deterministic total Ord consistent with BTreeSet insertion across both cross-variant and single-field same-variant comparisons.
/// Arrange: built FirstFinderReceiptFormMismatch, FirstFinderKeyPayloadMismatch, same-variant single-field pairs for FirstFinderStageSlotForm, FirstFinderSlotFormComparison, and FirstFinderKeyPayloadComparison, and cross-variant comparison sums.
/// Act: insert distinct cross-variant values into BTreeSets and compare same-variant single-field pairs under Ord for FirstFinderStageSlotForm, FirstFinderSlotFormComparison, FirstFinderKeyPayloadComparison, FirstFinderReceiptFormMismatch, and FirstFinderKeyPayloadMismatch.
/// Assert: Input sorts before Output, Matched sorts before Mismatched, reverse-order mismatches preserve ascending Ord, and every parameterized closed-set enum orders same-variant pairs by each single differing field (FirstFinderStageSlotForm::Input and Output, FirstFinderSlotFormComparison::Matched and Mismatched, FirstFinderKeyPayloadComparison::Matched by idempotency_key and by fingerprint, and FirstFinderKeyPayloadComparison::Mismatched).
#[test]
fn parameterized_slot_form_and_mismatch_types_have_deterministic_total_order() {
    // Arrange
    let receipt_mismatch = build_first_finder_receipt_form_mismatch(
        FirstFinderReceiptFormMismatchOverrides::default(),
    );
    let swapped_receipt_mismatch =
        build_first_finder_receipt_form_mismatch(FirstFinderReceiptFormMismatchOverrides {
            expected_form: Some(receipt_mismatch.actual_form()),
            actual_form: Some(receipt_mismatch.expected_form()),
        });
    let higher_input_slot =
        FirstFinderStageSlotForm::Input(FirstFinderStageInputForm::DeploymentBootstrap(
            build_deployment_bootstrap_input_form(DeploymentBootstrapInputFormOverrides::default()),
        ));
    let lower_output_slot =
        FirstFinderStageSlotForm::Output(FirstFinderStageOutputForm::ForegroundCasServed {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
        });
    let receipt_mismatch_same_expected_lower_actual =
        build_first_finder_receipt_form_mismatch(FirstFinderReceiptFormMismatchOverrides {
            expected_form: Some(receipt_mismatch.expected_form()),
            actual_form: Some(lower_output_slot),
        });
    let key_mismatch =
        build_first_finder_key_payload_mismatch(FirstFinderKeyPayloadMismatchOverrides::default());
    let swapped_key_mismatch =
        build_first_finder_key_payload_mismatch(FirstFinderKeyPayloadMismatchOverrides {
            idempotency_key: Some(*key_mismatch.idempotency_key()),
            expected_fingerprint: Some(*key_mismatch.actual_fingerprint()),
            actual_fingerprint: Some(*key_mismatch.expected_fingerprint()),
        });
    let higher_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(
                key_mismatch
                    .idempotency_key()
                    .issued_at_unix_millis()
                    .saturating_add(1),
            ),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let higher_fingerprint = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x53_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let key_mismatch_higher_actual =
        build_first_finder_key_payload_mismatch(FirstFinderKeyPayloadMismatchOverrides {
            idempotency_key: Some(*key_mismatch.idempotency_key()),
            expected_fingerprint: Some(*key_mismatch.expected_fingerprint()),
            actual_fingerprint: Some(higher_fingerprint),
        });

    // Act
    let slot_set: Vec<FirstFinderStageSlotForm> = [
        receipt_mismatch.actual_form(),
        receipt_mismatch.expected_form(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    let slot_cmp_set: Vec<FirstFinderSlotFormComparison> = [
        FirstFinderSlotFormComparison::Mismatched(receipt_mismatch),
        FirstFinderSlotFormComparison::Matched(receipt_mismatch.expected_form()),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    let key_cmp_set: Vec<FirstFinderKeyPayloadComparison> = [
        FirstFinderKeyPayloadComparison::Mismatched(key_mismatch),
        FirstFinderKeyPayloadComparison::Matched {
            idempotency_key: *key_mismatch.idempotency_key(),
            fingerprint: *key_mismatch.expected_fingerprint(),
        },
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    let input_same_variant_asc = receipt_mismatch.expected_form() < higher_input_slot;
    let output_same_variant_asc = lower_output_slot < receipt_mismatch.actual_form();
    let slot_cmp_matched_asc =
        FirstFinderSlotFormComparison::Matched(receipt_mismatch.expected_form())
            < FirstFinderSlotFormComparison::Matched(higher_input_slot);
    let slot_cmp_mismatched_asc =
        FirstFinderSlotFormComparison::Mismatched(receipt_mismatch_same_expected_lower_actual)
            < FirstFinderSlotFormComparison::Mismatched(receipt_mismatch);
    let key_cmp_matched_by_key_asc = FirstFinderKeyPayloadComparison::Matched {
        idempotency_key: *key_mismatch.idempotency_key(),
        fingerprint: *key_mismatch.expected_fingerprint(),
    } < FirstFinderKeyPayloadComparison::Matched {
        idempotency_key: higher_key,
        fingerprint: *key_mismatch.expected_fingerprint(),
    };
    let key_cmp_matched_by_fp_asc = FirstFinderKeyPayloadComparison::Matched {
        idempotency_key: *key_mismatch.idempotency_key(),
        fingerprint: *key_mismatch.expected_fingerprint(),
    } < FirstFinderKeyPayloadComparison::Matched {
        idempotency_key: *key_mismatch.idempotency_key(),
        fingerprint: *key_mismatch.actual_fingerprint(),
    };
    let key_cmp_mismatched_asc = FirstFinderKeyPayloadComparison::Mismatched(key_mismatch)
        < FirstFinderKeyPayloadComparison::Mismatched(key_mismatch_higher_actual);

    // Assert
    assert_eq!(
        slot_set,
        vec![
            receipt_mismatch.expected_form(),
            receipt_mismatch.actual_form(),
        ]
    );
    assert!(receipt_mismatch < swapped_receipt_mismatch);
    assert!(key_mismatch < swapped_key_mismatch);
    assert_eq!(
        slot_cmp_set,
        vec![
            FirstFinderSlotFormComparison::Matched(receipt_mismatch.expected_form()),
            FirstFinderSlotFormComparison::Mismatched(receipt_mismatch),
        ]
    );
    assert_eq!(
        key_cmp_set,
        vec![
            FirstFinderKeyPayloadComparison::Matched {
                idempotency_key: *key_mismatch.idempotency_key(),
                fingerprint: *key_mismatch.expected_fingerprint(),
            },
            FirstFinderKeyPayloadComparison::Mismatched(key_mismatch),
        ]
    );
    assert!(input_same_variant_asc);
    assert!(output_same_variant_asc);
    assert!(slot_cmp_matched_asc);
    assert!(slot_cmp_mismatched_asc);
    assert!(key_cmp_matched_by_key_asc);
    assert!(key_cmp_matched_by_fp_asc);
    assert!(key_cmp_mismatched_asc);
} // parameterized_slot_form_and_mismatch_types_have_deterministic_total_order

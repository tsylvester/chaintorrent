//! Unit tests for closed error-domain, disposition, input-slot, and single-use-input-kind identifiers, stage context projections, refusal-detail recovery eligibility, secret-free identifier/refusal/member diagnostics, and canonical closed-set `Ord` ordering (`CR-09@v2`, `LC-13@v2`).

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_settlement_outcome_envelope, build_stage_idempotency_key,
};

use crate::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};

use super::{
    ChainFormsDisposition, ChainFormsErrorContextOverrides, ChainFormsErrorDomain,
    ChainFormsErrorIdentifierError, ChainFormsInputSlot, ChainFormsMemberContext,
    ChainFormsPreEffectDisposition, ChainFormsRefusalDetail, ChainFormsSingleUseInputKind,
    ChainFormsStageKeyContext, SampleChainFormsMemberErrorOverrides,
    build_chain_forms_error_context, build_sample_chain_forms_member_error,
};

fn is_all_strictly_ascending_with_codes<T: Copy + Ord>(all: &[T], code_fn: fn(T) -> u8) -> bool {
    let pairs_ascending = all
        .windows(2)
        .all(|pair| pair[0] < pair[1] && code_fn(pair[0]) < code_fn(pair[1]));
    let collected: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    pairs_ascending && ordered.as_slice() == all
}

fn is_slice_strictly_ascending<T: Ord>(slice: &[T]) -> bool {
    slice.windows(2).all(|pair| pair[0] < pair[1])
}

/// Covers: CR-09@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed error-domain, disposition, pre-effect disposition, input-slot, and single-use-input-kind identifier maps to its distinct canonical lowercase snake-case spelling, nonzero wire code 1..=N, and Display output equal to name().
/// Arrange: ALL slices of ChainFormsErrorDomain, ChainFormsDisposition, ChainFormsPreEffectDisposition, ChainFormsInputSlot, and ChainFormsSingleUseInputKind.
/// Act: project name(), wire_code(), and to_string() over every variant of all five closed identifier sets.
/// Assert: every (name, wire_code) table matches its declared canonical literal array with zero duplicates or 0_u8 codes, and every Display string equals name().
#[test]
fn closed_error_identifiers_project_canonical_spellings_wire_codes_and_display() {
    // Arrange
    let domains = ChainFormsErrorDomain::ALL;
    let dispositions = ChainFormsDisposition::ALL;
    let pre_effect_dispositions = ChainFormsPreEffectDisposition::ALL;
    let input_slots = ChainFormsInputSlot::ALL;
    let single_use_kinds = ChainFormsSingleUseInputKind::ALL;

    // Act
    let domain_pairs = domains.map(|item| (item.name(), item.wire_code()));
    let disposition_pairs = dispositions.map(|item| (item.name(), item.wire_code()));
    let pre_effect_pairs = pre_effect_dispositions.map(|item| (item.name(), item.wire_code()));
    let slot_pairs = input_slots.map(|item| (item.name(), item.wire_code()));
    let kind_pairs = single_use_kinds.map(|item| (item.name(), item.wire_code()));

    // Assert
    assert_eq!(
        domain_pairs,
        [
            ("error_domain", 1_u8),
            ("chain_forms_disposition", 2_u8),
            ("chain_forms_pre_effect_disposition", 3_u8),
            ("chain_forms_input_slot", 4_u8),
            ("chain_forms_single_use_input_kind", 5_u8),
        ]
    );
    assert_eq!(
        disposition_pairs,
        [
            ("value_refusal", 1_u8),
            ("pre_effect_failure", 2_u8),
            ("settled_post_effect_failure", 3_u8),
            ("ambiguous_in_flight_failure", 4_u8),
        ]
    );
    assert_eq!(
        pre_effect_pairs,
        [("value_refusal", 1_u8), ("pre_effect_failure", 2_u8)]
    );
    assert_eq!(
        slot_pairs,
        [
            ("handshake_key_commitment", 1_u8),
            ("pq_key_commitment", 2_u8),
            ("did_document_anchor", 3_u8),
            ("delivery_statement", 4_u8),
            ("pop_statement", 5_u8),
            ("deployment_hash_card", 6_u8),
            ("content_terms", 7_u8),
            ("payment_asset_id", 8_u8),
            ("deployment_allocation", 9_u8),
            ("target_contract", 10_u8),
            ("acting_identity", 11_u8),
            ("caip2_chain_id", 12_u8),
            ("intent_nonce", 13_u8),
            ("intent_call_payload", 14_u8),
            ("unsigned_intent_transcript", 15_u8),
            ("signer_key_commitment", 16_u8),
            ("intent_signature", 17_u8),
            ("signed_intent", 18_u8),
            ("claim_voucher", 19_u8),
            ("statement_transcript", 20_u8),
            ("compatibility_suite", 21_u8),
        ]
    );
    assert_eq!(
        kind_pairs,
        [
            ("boundary_single_use_wrapper", 1_u8),
            ("signed_intent_product", 2_u8),
            ("claim_voucher_product", 3_u8),
        ]
    );
    for item in domains {
        assert_eq!(item.to_string(), item.name());
    }
    for item in dispositions {
        assert_eq!(item.to_string(), item.name());
    }
    for item in pre_effect_dispositions {
        assert_eq!(item.to_string(), item.name());
    }
    for item in input_slots {
        assert_eq!(item.to_string(), item.name());
    }
    for item in single_use_kinds {
        assert_eq!(item.to_string(), item.name());
    }
} // closed_error_identifiers_project_canonical_spellings_wire_codes_and_display

/// Covers: CR-09@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared spelling and nonzero wire code across all five closed identifier enums.
/// Arrange: ALL slices of ChainFormsErrorDomain, ChainFormsDisposition, ChainFormsPreEffectDisposition, ChainFormsInputSlot, and ChainFormsSingleUseInputKind.
/// Act: admit each variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every call returns Ok(variant).
#[test]
fn closed_error_identifiers_admit_every_declared_name_and_wire_code() {
    // Arrange
    let domains = ChainFormsErrorDomain::ALL;
    let dispositions = ChainFormsDisposition::ALL;
    let pre_effect_dispositions = ChainFormsPreEffectDisposition::ALL;
    let input_slots = ChainFormsInputSlot::ALL;
    let single_use_kinds = ChainFormsSingleUseInputKind::ALL;

    // Act
    let domain_names = domains.map(|item| ChainFormsErrorDomain::try_from_name(item.name()));
    let slot_codes =
        input_slots.map(|item| ChainFormsInputSlot::try_from_wire_code(item.wire_code()));

    // Assert
    assert_eq!(domain_names, domains.map(Ok));
    assert_eq!(slot_codes, input_slots.map(Ok));
    for item in domains {
        assert_eq!(ChainFormsErrorDomain::try_from(item.name()), Ok(item));
        assert_eq!(
            ChainFormsErrorDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(ChainFormsErrorDomain::try_from(item.wire_code()), Ok(item));
    }
    for item in dispositions {
        assert_eq!(ChainFormsDisposition::try_from_name(item.name()), Ok(item));
        assert_eq!(ChainFormsDisposition::try_from(item.name()), Ok(item));
        assert_eq!(
            ChainFormsDisposition::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(ChainFormsDisposition::try_from(item.wire_code()), Ok(item));
    }
    for item in pre_effect_dispositions {
        assert_eq!(
            ChainFormsPreEffectDisposition::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsPreEffectDisposition::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsPreEffectDisposition::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsPreEffectDisposition::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in input_slots {
        assert_eq!(ChainFormsInputSlot::try_from_name(item.name()), Ok(item));
        assert_eq!(ChainFormsInputSlot::try_from(item.name()), Ok(item));
        assert_eq!(ChainFormsInputSlot::try_from(item.wire_code()), Ok(item));
    }
    for item in single_use_kinds {
        assert_eq!(
            ChainFormsSingleUseInputKind::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsSingleUseInputKind::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsSingleUseInputKind::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsSingleUseInputKind::try_from(item.wire_code()),
            Ok(item)
        );
    }
} // closed_error_identifiers_admit_every_declared_name_and_wire_code

/// Covers: CR-09@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-INVALID-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> fail closed with UnrecognizedIdentifierName or InvalidWireCode tagged with the target ChainFormsErrorDomain when handed empty, uppercase, whitespace-padded, unknown, 0_u8, or out-of-range inputs.
/// Arrange: invalid boundary text cases and reserved 0_u8 / out-of-range wire codes across all five closed identifier enums.
/// Act: evaluate try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on each invalid boundary input.
/// Assert: every call returns Err(ChainFormsErrorIdentifierError) carrying the exact target ChainFormsErrorDomain and rejected spelling or wire code.
#[test]
fn closed_error_identifiers_refuse_unrecognized_names_and_invalid_wire_codes() {
    // Arrange
    let bad_domain = "ERROR_DOMAIN";
    let bad_disposition = " value_refusal ";
    let bad_pre_effect = "settled_post_effect_failure";
    let bad_slot = "";
    let bad_kind = "unknown_single_use_kind";

    // Act
    let domain_name_err = ChainFormsErrorDomain::try_from_name(bad_domain);
    let disposition_name_err = ChainFormsDisposition::try_from(bad_disposition);
    let pre_effect_name_err = ChainFormsPreEffectDisposition::try_from_name(bad_pre_effect);
    let slot_name_err = ChainFormsInputSlot::try_from(bad_slot);
    let kind_name_err = ChainFormsSingleUseInputKind::try_from_name(bad_kind);
    let domain_zero_err = ChainFormsErrorDomain::try_from_wire_code(0_u8);
    let domain_high_err = ChainFormsErrorDomain::try_from(6_u8);
    let disposition_zero_err = ChainFormsDisposition::try_from_wire_code(0_u8);
    let disposition_high_err = ChainFormsDisposition::try_from(5_u8);
    let pre_effect_high_err = ChainFormsPreEffectDisposition::try_from_wire_code(3_u8);
    let slot_zero_err = ChainFormsInputSlot::try_from_wire_code(0_u8);
    let slot_high_err = ChainFormsInputSlot::try_from(22_u8);
    let kind_high_err = ChainFormsSingleUseInputKind::try_from_wire_code(u8::MAX);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(ChainFormsErrorIdentifierError::UnrecognizedIdentifierName {
            domain: ChainFormsErrorDomain::ErrorDomain,
            unrecognized_name: bad_domain.to_owned(),
        })
    );
    assert_eq!(
        disposition_name_err,
        Err(ChainFormsErrorIdentifierError::UnrecognizedIdentifierName {
            domain: ChainFormsErrorDomain::Disposition,
            unrecognized_name: bad_disposition.to_owned(),
        })
    );
    assert_eq!(
        pre_effect_name_err,
        Err(ChainFormsErrorIdentifierError::UnrecognizedIdentifierName {
            domain: ChainFormsErrorDomain::PreEffectDisposition,
            unrecognized_name: bad_pre_effect.to_owned(),
        })
    );
    assert_eq!(
        slot_name_err,
        Err(ChainFormsErrorIdentifierError::UnrecognizedIdentifierName {
            domain: ChainFormsErrorDomain::InputSlot,
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        kind_name_err,
        Err(ChainFormsErrorIdentifierError::UnrecognizedIdentifierName {
            domain: ChainFormsErrorDomain::SingleUseInputKind,
            unrecognized_name: bad_kind.to_owned(),
        })
    );
    assert_eq!(
        domain_zero_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::ErrorDomain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_high_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::ErrorDomain,
            wire_code: 6_u8,
        })
    );
    assert_eq!(
        disposition_zero_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::Disposition,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        disposition_high_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::Disposition,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        pre_effect_high_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::PreEffectDisposition,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        slot_zero_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::InputSlot,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        slot_high_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::InputSlot,
            wire_code: 22_u8,
        })
    );
    assert_eq!(
        kind_high_err,
        Err(ChainFormsErrorIdentifierError::InvalidWireCode {
            domain: ChainFormsErrorDomain::SingleUseInputKind,
            wire_code: u8::MAX,
        })
    );
} // closed_error_identifiers_refuse_unrecognized_names_and_invalid_wire_codes

/// Covers: CR-09@v2, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERY-ADMITTED, BRANCH-DISPOSITION-POST-CUSTODY-RECOVERY-FORBIDDEN, BRANCH-PRE-EFFECT-DISPOSITION-INTO-DISPOSITION
/// Contract: ValueRefusal and PreEffectFailure admit single-use recovery and project to ChainFormsPreEffectDisposition, SettledPostEffectFailure and AmbiguousInFlightFailure forbid single-use recovery, and into_disposition embeds both pre-effect variants back into ChainFormsDisposition.
/// Arrange: all four ChainFormsDisposition variants and both ChainFormsPreEffectDisposition variants.
/// Act: evaluate admits_single_use_recovery(), as_pre_effect(), and into_disposition().
/// Assert: ValueRefusal and PreEffectFailure return (true, Some(..)) and round-trip into_disposition(), while SettledPostEffectFailure and AmbiguousInFlightFailure return (false, None).
#[test]
fn dispositions_partition_pre_effect_single_use_recovery_eligibility() {
    // Arrange
    let dispositions = ChainFormsDisposition::ALL;
    let pre_effects = ChainFormsPreEffectDisposition::ALL;

    // Act
    let eligibility = dispositions.map(|d| (d.admits_single_use_recovery(), d.as_pre_effect()));
    let embedded = pre_effects.map(ChainFormsPreEffectDisposition::into_disposition);

    // Assert
    assert_eq!(
        eligibility,
        [
            (true, Some(ChainFormsPreEffectDisposition::ValueRefusal)),
            (true, Some(ChainFormsPreEffectDisposition::PreEffectFailure)),
            (false, None),
            (false, None),
        ]
    );
    assert_eq!(
        embedded,
        [
            ChainFormsDisposition::ValueRefusal,
            ChainFormsDisposition::PreEffectFailure,
        ]
    );
} // dispositions_partition_pre_effect_single_use_recovery_eligibility

/// Covers: CR-09@v2, BRANCH-CONTEXT-OPTIONAL-PROJECTIONS
/// Contract: ChainFormsMemberContext::identifier projects Unbound to None and Selected(id) to Some(id), and ChainFormsStageKeyContext::stage_key projects Absent to None and Bound(key) to Some(&key).
/// Arrange: Unbound, Selected(Evm), Selected(Pq), Absent, and Bound(stage_key) built via build_stage_idempotency_key.
/// Act: call identifier() on each member context and stage_key() on each stage-key context.
/// Assert: Unbound and Absent return None while Selected and Bound return their exact carried values.
#[test]
fn member_and_stage_key_contexts_project_optional_attribution() {
    // Arrange
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let unbound = ChainFormsMemberContext::Unbound;
    let selected_evm = ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm);
    let selected_pq = ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq);
    let absent = ChainFormsStageKeyContext::Absent;
    let bound = ChainFormsStageKeyContext::Bound(key);

    // Act
    let unbound_id = unbound.identifier();
    let evm_id = selected_evm.identifier();
    let pq_id = selected_pq.identifier();
    let absent_key = absent.stage_key();
    let bound_key = bound.stage_key();

    // Assert
    assert_eq!(unbound_id, None);
    assert_eq!(evm_id, Some(ChainFormsIdentifier::Evm));
    assert_eq!(pq_id, Some(ChainFormsIdentifier::Pq));
    assert_eq!(absent_key, None);
    assert_eq!(bound_key, Some(&key));
} // member_and_stage_key_contexts_project_optional_attribution

/// Covers: CR-09@v2, BRANCH-REFUSAL-DETAIL-SINGLE-USE-RECOVERY-ADMITTED, BRANCH-REFUSAL-DETAIL-SINGLE-USE-RECOVERY-FORBIDDEN
/// Contract: ChainFormsRefusalDetail::admits_single_use_recovery returns true for ReceiptFormRefusal, UnselectedIdentifier, LiveLeaseConflict, and KeyPayloadMismatch, and false for ReplayedFailure and AlreadyClaimedSingleUseOutput.
/// Arrange: all six ChainFormsRefusalDetail variants including a data-only SettlementOutcomeEnvelope from build_settlement_outcome_envelope.
/// Act: evaluate admits_single_use_recovery() on every variant.
/// Assert: the four pre-custody variants return true and ReplayedFailure / AlreadyClaimedSingleUseOutput return false.
#[test]
fn refusal_details_classify_single_use_recovery_eligibility() {
    // Arrange
    let outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let details = [
        ChainFormsRefusalDetail::ReceiptFormRefusal {
            expected_slot: ChainFormsInputSlot::SignedIntent,
        },
        ChainFormsRefusalDetail::UnselectedIdentifier {
            identifier: ChainFormsIdentifier::Pq,
        },
        ChainFormsRefusalDetail::LiveLeaseConflict,
        ChainFormsRefusalDetail::KeyPayloadMismatch,
        ChainFormsRefusalDetail::ReplayedFailure { outcome },
        ChainFormsRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    let results = details.map(|detail| detail.admits_single_use_recovery());

    // Assert
    assert_eq!(results, [true, true, true, true, false, false]);
} // refusal_details_classify_single_use_recovery_eligibility

/// Covers: CR-09@v2, BRANCH-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY, BRANCH-ERROR-TRAIT-SOURCE-NONE
/// Contract: ChainFormsErrorIdentifierError, ChainFormsRefusalDetail, and SampleChainFormsMemberError render secret-free Debug and Display metadata from closed identifier spellings and outcome-envelope scalar metadata, and return None from Error::source.
/// Arrange: both ChainFormsErrorIdentifierError variants, all six ChainFormsRefusalDetail variants with explicit fencing token sequence 7 and settled_at_unix_millis 1_700_000_009_000, and a SampleChainFormsMemberError built with code 4_222.
/// Act: format Debug and Display text and query Error::source() on the error types.
/// Assert: formatted messages carry the canonical identifier spellings, scalar code/wire/envelope metadata, and None Error::source().
#[test]
fn identifier_refusal_and_sample_member_errors_render_secret_free_diagnostics_with_no_error_source()
{
    // Arrange
    let bad_name_err = ChainFormsErrorIdentifierError::UnrecognizedIdentifierName {
        domain: ChainFormsErrorDomain::InputSlot,
        unrecognized_name: "bogus_slot".to_owned(),
    };
    let bad_code_err = ChainFormsErrorIdentifierError::InvalidWireCode {
        domain: ChainFormsErrorDomain::Disposition,
        wire_code: 99,
    };
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(7) },
            )),
            settled_at_unix_millis: Some(1_700_000_009_000),
            payload: None,
        });
    let receipt_refusal = ChainFormsRefusalDetail::ReceiptFormRefusal {
        expected_slot: ChainFormsInputSlot::UnsignedIntentTranscript,
    };
    let unselected_refusal = ChainFormsRefusalDetail::UnselectedIdentifier {
        identifier: ChainFormsIdentifier::Pq,
    };
    let replayed_refusal = ChainFormsRefusalDetail::ReplayedFailure { outcome };
    let lease_refusal = ChainFormsRefusalDetail::LiveLeaseConflict;
    let mismatch_refusal = ChainFormsRefusalDetail::KeyPayloadMismatch;
    let claimed_refusal = ChainFormsRefusalDetail::AlreadyClaimedSingleUseOutput;
    let sample_member =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
            code: Some(4_222),
            detail: Some("synthetic member failure"),
        });

    // Act
    let bad_name_display = bad_name_err.to_string();
    let bad_code_display = bad_code_err.to_string();
    let bad_name_debug = format!("{bad_name_err:?}");
    let receipt_display = receipt_refusal.to_string();
    let unselected_display = unselected_refusal.to_string();
    let replayed_display = replayed_refusal.to_string();
    let replayed_debug = format!("{replayed_refusal:?}");
    let lease_display = lease_refusal.to_string();
    let mismatch_display = mismatch_refusal.to_string();
    let claimed_display = claimed_refusal.to_string();
    let sample_display = sample_member.to_string();
    let sample_debug = format!("{sample_member:?}");

    // Assert
    assert!(bad_name_display.contains("chain_forms_input_slot"));
    assert!(bad_name_display.contains("bogus_slot"));
    assert!(bad_code_display.contains("chain_forms_disposition"));
    assert!(bad_code_display.contains("99"));
    assert!(bad_name_debug.contains("UnrecognizedIdentifierName"));
    assert!(receipt_display.contains("unsigned_intent_transcript"));
    assert!(unselected_display.contains("pq"));
    assert!(replayed_display.contains("v1"));
    assert!(replayed_display.contains('7'));
    assert!(replayed_display.contains("1700000009000"));
    assert!(replayed_debug.contains("ReplayedFailure"));
    assert!(!lease_display.is_empty());
    assert!(!mismatch_display.is_empty());
    assert!(!claimed_display.is_empty());
    assert!(sample_display.contains("4222"));
    assert!(sample_display.contains("synthetic member failure"));
    assert!(sample_debug.contains("SampleChainFormsMemberError"));
    assert!(bad_name_err.source().is_none());
    assert!(bad_code_err.source().is_none());
    assert!(sample_member.source().is_none());
} // identifier_refusal_and_sample_member_errors_render_secret_free_diagnostics_with_no_error_source

/// Covers: CR-09@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier enum in error is strictly ascending under derived Ord and wire_code with BTreeSet reproducing ALL, and parameterized context descriptors order canonically by variant then field.
/// Arrange: ALL slices of the five closed identifier enums plus ordered sequences of ChainFormsMemberContext, ChainFormsStageKeyContext, and ChainFormsErrorContext.
/// Act: check strict ascending Ord and wire_code order, collect reversed ALL slices into BTreeSet, and compare parameterized context sequences.
/// Assert: every ALL slice and context sequence is strictly ascending under Ord and BTreeSet reproduces ALL.
#[test]
fn closed_sets_and_context_descriptors_obey_canonical_ord_and_wire_code_order() {
    // Arrange
    let early_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_001),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let later_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_999),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let member_contexts = [
        ChainFormsMemberContext::Unbound,
        ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
        ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
    ];
    let stage_contexts = [
        ChainFormsStageKeyContext::Absent,
        ChainFormsStageKeyContext::Bound(early_key),
        ChainFormsStageKeyContext::Bound(later_key),
    ];
    let error_contexts = [
        build_chain_forms_error_context(ChainFormsErrorContextOverrides {
            member: Some(ChainFormsMemberContext::Unbound),
            operation: Some(ChainFormsOperationKind::DerivePrincipal),
            stage_key: Some(ChainFormsStageKeyContext::Absent),
        }),
        build_chain_forms_error_context(ChainFormsErrorContextOverrides {
            member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
            operation: Some(ChainFormsOperationKind::DerivePrincipal),
            stage_key: Some(ChainFormsStageKeyContext::Absent),
        }),
        build_chain_forms_error_context(ChainFormsErrorContextOverrides {
            member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
            operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
            stage_key: Some(ChainFormsStageKeyContext::Absent),
        }),
        build_chain_forms_error_context(ChainFormsErrorContextOverrides {
            member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
            operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
            stage_key: Some(ChainFormsStageKeyContext::Bound(early_key)),
        }),
    ];

    // Act
    let domains_ok = is_all_strictly_ascending_with_codes(
        &ChainFormsErrorDomain::ALL,
        ChainFormsErrorDomain::wire_code,
    );
    let dispositions_ok = is_all_strictly_ascending_with_codes(
        &ChainFormsDisposition::ALL,
        ChainFormsDisposition::wire_code,
    );
    let pre_effects_ok = is_all_strictly_ascending_with_codes(
        &ChainFormsPreEffectDisposition::ALL,
        ChainFormsPreEffectDisposition::wire_code,
    );
    let slots_ok = is_all_strictly_ascending_with_codes(
        &ChainFormsInputSlot::ALL,
        ChainFormsInputSlot::wire_code,
    );
    let kinds_ok = is_all_strictly_ascending_with_codes(
        &ChainFormsSingleUseInputKind::ALL,
        ChainFormsSingleUseInputKind::wire_code,
    );
    let members_ok = is_slice_strictly_ascending(&member_contexts);
    let stages_ok = is_slice_strictly_ascending(&stage_contexts);
    let contexts_ok = is_slice_strictly_ascending(&error_contexts);

    // Assert
    assert!(domains_ok);
    assert!(dispositions_ok);
    assert!(pre_effects_ok);
    assert!(slots_ok);
    assert!(kinds_ok);
    assert!(members_ok);
    assert!(stages_ok);
    assert!(contexts_ok);
} // closed_sets_and_context_descriptors_obey_canonical_ord_and_wire_code_order

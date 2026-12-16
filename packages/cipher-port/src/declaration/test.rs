//! Unit tests for closed domain, encoding-version, member, operation, custody, slot, relation, inherited-property, posture, and invariant-violation identifiers (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;

use super::interface::{
    CipherCrashRepetitionBehavior, CipherCrossSlotRelation, CipherDeclarationDomain,
    CipherDeclarationError, CipherDeclarationInvariantViolation, CipherEffectPosture,
    CipherEncodingVersion, CipherIdentifier, CipherInheritedProperty, CipherInnerSelectionPolicy,
    CipherInputSlot, CipherIvCustodyMode, CipherKeyCustodyMode, CipherOperation, CipherOutputSlot,
    CipherSlicePayloadKind,
};

/// Covers: CR-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed identifier enum variant maps to a distinct canonical lowercase snake-case spelling, distinct nonzero wire code, and exact domain projection.
/// Arrange: ALL arrays across all fifteen closed identifier enums in `declaration`.
/// Act: evaluate `name()`, `wire_code()`, and closed projections (`suite_payload_cipher`, `from_suite_payload_cipher`, `input_slice_kind`, `output_slice_kind`, `admits_iv_custody_mode`, `is_single_use`, `is_admitted_for_operation`, `performs_irreversible_effect`).
/// Assert: every `ALL` slice has distinct spellings and consecutive nonzero `1..=N` wire codes (`0_u8` excluded), and operation/custody projections match the specification.
#[test]
fn closed_identifiers_expose_distinct_spellings_nonzero_wire_codes_and_projections() {
    // Arrange
    let encrypt = CipherOperation::Encrypt;
    let decrypt = CipherOperation::Decrypt;
    let multi_iv = CipherIvCustodyMode::MultiUseDeployment;
    let single_iv = CipherIvCustodyMode::SingleUseAllocation;

    // Act
    let all_sets: [Vec<(&'static str, u8)>; 15] = [
        CipherDeclarationDomain::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherEncodingVersion::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherIdentifier::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherOperation::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherIvCustodyMode::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherKeyCustodyMode::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherSlicePayloadKind::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherInputSlot::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherOutputSlot::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherCrossSlotRelation::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherInheritedProperty::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherInnerSelectionPolicy::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherEffectPosture::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherCrashRepetitionBehavior::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
        CipherDeclarationInvariantViolation::ALL
            .into_iter()
            .map(|v| (v.name(), v.wire_code()))
            .collect(),
    ];

    // Assert
    for pairs in &all_sets {
        let unique_names: BTreeSet<&'static str> = pairs.iter().map(|&(name, _)| name).collect();
        assert_eq!(unique_names.len(), pairs.len());
        for (idx, &(name, code)) in pairs.iter().enumerate() {
            assert!(!name.is_empty());
            assert_eq!(usize::from(code), idx + 1);
        }
    }
    assert_eq!(all_sets[0].len(), 19);
    assert_eq!(all_sets[0][0], ("domain", 1_u8));
    assert_eq!(all_sets[0][1], ("encoding_version", 2_u8));
    assert_eq!(all_sets[0][18], ("slice_form", 19_u8));
    assert_eq!(all_sets[14].len(), 13);

    assert_eq!(CipherEncodingVersion::V1.name(), "v1");
    assert_eq!(CipherEncodingVersion::V1.wire_code(), 1_u8);
    assert_eq!(CipherIdentifier::Aes256Ctr.name(), "aes_256_ctr");
    assert_eq!(CipherIdentifier::Aes256Ctr.wire_code(), 1_u8);
    assert_eq!(
        CipherIdentifier::Aes256Ctr.suite_payload_cipher(),
        SuitePayloadCipherIdentifier::Aes256Ctr
    );
    assert_eq!(
        CipherIdentifier::from_suite_payload_cipher(SuitePayloadCipherIdentifier::Aes256Ctr),
        CipherIdentifier::Aes256Ctr
    );

    assert_eq!(
        encrypt.input_slice_kind(),
        CipherSlicePayloadKind::Plaintext
    );
    assert_eq!(
        encrypt.output_slice_kind(),
        CipherSlicePayloadKind::Ciphertext
    );
    assert_eq!(
        decrypt.input_slice_kind(),
        CipherSlicePayloadKind::Ciphertext
    );
    assert_eq!(
        decrypt.output_slice_kind(),
        CipherSlicePayloadKind::Plaintext
    );
    assert!(encrypt.admits_iv_custody_mode(multi_iv));
    assert!(encrypt.admits_iv_custody_mode(single_iv));
    assert!(decrypt.admits_iv_custody_mode(multi_iv));
    assert!(!decrypt.admits_iv_custody_mode(single_iv));

    assert!(!multi_iv.is_single_use());
    assert!(single_iv.is_single_use());
    assert!(multi_iv.is_admitted_for_operation(decrypt));
    assert!(!single_iv.is_admitted_for_operation(decrypt));
    assert!(!CipherKeyCustodyMode::MultiUseInMemory.is_single_use());
    assert!(CipherKeyCustodyMode::SingleUseMoveOnly.is_single_use());
    assert_eq!(CipherInputSlot::ALL.len(), 4);
    assert_eq!(CipherOutputSlot::ALL.len(), 2);
    assert_eq!(CipherCrossSlotRelation::ALL.len(), 7);
    assert_eq!(CipherInheritedProperty::ALL.len(), 3);
    assert_eq!(CipherInnerSelectionPolicy::None.name(), "none");
    assert!(!CipherEffectPosture::PureInProcessTransform.performs_irreversible_effect());
    assert_eq!(
        CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation.name(),
        "deterministic_idempotent_recomputation"
    );
} // closed_identifiers_expose_distinct_spellings_nonzero_wire_codes_and_projections

/// Covers: CR-01, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` admit every declared variant across all fifteen closed identifier sets.
/// Arrange: ALL arrays for all fifteen closed identifier sets.
/// Act: round-trip every variant through `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>`.
/// Assert: every admission across all 61 closed variants returns `Ok(variant)`.
#[test]
fn closed_identifiers_admit_every_known_name_and_wire_code() {
    // Arrange
    fn collect_mismatches<T>(
        all: &[T],
        name_fn: fn(T) -> &'static str,
        code_fn: fn(T) -> u8,
        try_name_fn: fn(&str) -> Result<T, CipherDeclarationError>,
        try_code_fn: fn(u8) -> Result<T, CipherDeclarationError>,
    ) -> (usize, usize)
    where
        T: Copy
            + Eq
            + TryFrom<&'static str, Error = CipherDeclarationError>
            + TryFrom<u8, Error = CipherDeclarationError>,
    {
        let mut checked = 0_usize;
        let mut mismatches = 0_usize;
        for &variant in all {
            checked += 1;
            if try_name_fn(name_fn(variant)) != Ok(variant)
                || T::try_from(name_fn(variant)) != Ok(variant)
                || try_code_fn(code_fn(variant)) != Ok(variant)
                || T::try_from(code_fn(variant)) != Ok(variant)
            {
                mismatches += 1;
            }
        }
        (checked, mismatches)
    }

    // Act
    let counts = [
        collect_mismatches(
            &CipherDeclarationDomain::ALL,
            CipherDeclarationDomain::name,
            CipherDeclarationDomain::wire_code,
            CipherDeclarationDomain::try_from_name,
            CipherDeclarationDomain::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherEncodingVersion::ALL,
            CipherEncodingVersion::name,
            CipherEncodingVersion::wire_code,
            CipherEncodingVersion::try_from_name,
            CipherEncodingVersion::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherIdentifier::ALL,
            CipherIdentifier::name,
            CipherIdentifier::wire_code,
            CipherIdentifier::try_from_name,
            CipherIdentifier::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherOperation::ALL,
            CipherOperation::name,
            CipherOperation::wire_code,
            CipherOperation::try_from_name,
            CipherOperation::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherIvCustodyMode::ALL,
            CipherIvCustodyMode::name,
            CipherIvCustodyMode::wire_code,
            CipherIvCustodyMode::try_from_name,
            CipherIvCustodyMode::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherKeyCustodyMode::ALL,
            CipherKeyCustodyMode::name,
            CipherKeyCustodyMode::wire_code,
            CipherKeyCustodyMode::try_from_name,
            CipherKeyCustodyMode::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherSlicePayloadKind::ALL,
            CipherSlicePayloadKind::name,
            CipherSlicePayloadKind::wire_code,
            CipherSlicePayloadKind::try_from_name,
            CipherSlicePayloadKind::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherInputSlot::ALL,
            CipherInputSlot::name,
            CipherInputSlot::wire_code,
            CipherInputSlot::try_from_name,
            CipherInputSlot::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherOutputSlot::ALL,
            CipherOutputSlot::name,
            CipherOutputSlot::wire_code,
            CipherOutputSlot::try_from_name,
            CipherOutputSlot::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherCrossSlotRelation::ALL,
            CipherCrossSlotRelation::name,
            CipherCrossSlotRelation::wire_code,
            CipherCrossSlotRelation::try_from_name,
            CipherCrossSlotRelation::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherInheritedProperty::ALL,
            CipherInheritedProperty::name,
            CipherInheritedProperty::wire_code,
            CipherInheritedProperty::try_from_name,
            CipherInheritedProperty::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherInnerSelectionPolicy::ALL,
            CipherInnerSelectionPolicy::name,
            CipherInnerSelectionPolicy::wire_code,
            CipherInnerSelectionPolicy::try_from_name,
            CipherInnerSelectionPolicy::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherEffectPosture::ALL,
            CipherEffectPosture::name,
            CipherEffectPosture::wire_code,
            CipherEffectPosture::try_from_name,
            CipherEffectPosture::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherCrashRepetitionBehavior::ALL,
            CipherCrashRepetitionBehavior::name,
            CipherCrashRepetitionBehavior::wire_code,
            CipherCrashRepetitionBehavior::try_from_name,
            CipherCrashRepetitionBehavior::try_from_wire_code,
        ),
        collect_mismatches(
            &CipherDeclarationInvariantViolation::ALL,
            CipherDeclarationInvariantViolation::name,
            CipherDeclarationInvariantViolation::wire_code,
            CipherDeclarationInvariantViolation::try_from_name,
            CipherDeclarationInvariantViolation::try_from_wire_code,
        ),
    ];
    let total_checked: usize = counts.iter().map(|&(checked, _)| checked).sum();
    let total_mismatches: usize = counts.iter().map(|&(_, mismatches)| mismatches).sum();

    // Assert
    assert_eq!(total_checked, 61);
    assert_eq!(total_mismatches, 0);
} // closed_identifiers_admit_every_known_name_and_wire_code

/// Covers: CR-01, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed identifier refuses unrecognized boundary text with `UnknownIdentifierName` and refuses `0_u8` or out-of-range wire codes with `UnknownWireCode` carrying its exact `CipherDeclarationDomain`.
/// Arrange: unknown spelling `"AES_256_GCM"` and reserved/out-of-range wire codes `0_u8` and `250_u8` across all fifteen closed identifier sets.
/// Act: invoke `try_from_name` and `try_from_wire_code` across all fifteen identifier sets.
/// Assert: every call returns `Err(UnknownIdentifierName)` or `Err(UnknownWireCode)` naming that set's `CipherDeclarationDomain`.
#[test]
fn closed_identifiers_refuse_unknown_names_and_reserved_or_out_of_range_wire_codes() {
    // Arrange
    struct RefusalRow<'a> {
        label: &'a str,
        domain: CipherDeclarationDomain,
        name_res: Result<(), CipherDeclarationError>,
        zero_res: Result<(), CipherDeclarationError>,
        high_res: Result<(), CipherDeclarationError>,
    }

    fn check_refusals<'a, T>(
        label: &'a str,
        domain: CipherDeclarationDomain,
        bad_name: &str,
        try_name: fn(&str) -> Result<T, CipherDeclarationError>,
        try_code: fn(u8) -> Result<T, CipherDeclarationError>,
    ) -> RefusalRow<'a> {
        RefusalRow {
            label,
            domain,
            name_res: try_name(bad_name).map(drop),
            zero_res: try_code(0_u8).map(drop),
            high_res: try_code(250_u8).map(drop),
        }
    }

    let bad_name = "AES_256_GCM";
    let zero_code = 0_u8;
    let high_code = 250_u8;

    // Act
    let refusal_outcomes: [RefusalRow<'_>; 15] = [
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: domain",
            CipherDeclarationDomain::Domain,
            bad_name,
            CipherDeclarationDomain::try_from_name,
            CipherDeclarationDomain::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: encoding_version",
            CipherDeclarationDomain::EncodingVersion,
            bad_name,
            CipherEncodingVersion::try_from_name,
            CipherEncodingVersion::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: member",
            CipherDeclarationDomain::Member,
            bad_name,
            CipherIdentifier::try_from_name,
            CipherIdentifier::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: operation",
            CipherDeclarationDomain::Operation,
            bad_name,
            CipherOperation::try_from_name,
            CipherOperation::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: iv_custody_mode",
            CipherDeclarationDomain::IvCustodyMode,
            bad_name,
            CipherIvCustodyMode::try_from_name,
            CipherIvCustodyMode::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: key_custody_mode",
            CipherDeclarationDomain::KeyCustodyMode,
            bad_name,
            CipherKeyCustodyMode::try_from_name,
            CipherKeyCustodyMode::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: slice_payload_kind",
            CipherDeclarationDomain::SlicePayloadKind,
            bad_name,
            CipherSlicePayloadKind::try_from_name,
            CipherSlicePayloadKind::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: input_slot",
            CipherDeclarationDomain::InputSlot,
            bad_name,
            CipherInputSlot::try_from_name,
            CipherInputSlot::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: output_slot",
            CipherDeclarationDomain::OutputSlot,
            bad_name,
            CipherOutputSlot::try_from_name,
            CipherOutputSlot::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: cross_slot_relation",
            CipherDeclarationDomain::CrossSlotRelation,
            bad_name,
            CipherCrossSlotRelation::try_from_name,
            CipherCrossSlotRelation::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: inherited_property",
            CipherDeclarationDomain::InheritedProperty,
            bad_name,
            CipherInheritedProperty::try_from_name,
            CipherInheritedProperty::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: inner_selection_policy",
            CipherDeclarationDomain::InnerSelectionPolicy,
            bad_name,
            CipherInnerSelectionPolicy::try_from_name,
            CipherInnerSelectionPolicy::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: effect_posture",
            CipherDeclarationDomain::EffectPosture,
            bad_name,
            CipherEffectPosture::try_from_name,
            CipherEffectPosture::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: crash_repetition",
            CipherDeclarationDomain::CrashRepetition,
            bad_name,
            CipherCrashRepetitionBehavior::try_from_name,
            CipherCrashRepetitionBehavior::try_from_wire_code,
        ),
        check_refusals(
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME / BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE: invariant_violation",
            CipherDeclarationDomain::InvariantViolation,
            bad_name,
            CipherDeclarationInvariantViolation::try_from_name,
            CipherDeclarationInvariantViolation::try_from_wire_code,
        ),
    ];

    // Assert
    for row in refusal_outcomes {
        assert_eq!(
            row.name_res,
            Err(CipherDeclarationError::UnknownIdentifierName {
                domain: row.domain,
                unrecognized_name: String::from(bad_name),
            }),
            "{}",
            row.label
        );
        assert_eq!(
            row.zero_res,
            Err(CipherDeclarationError::UnknownWireCode {
                domain: row.domain,
                wire_code: zero_code,
            }),
            "{}",
            row.label
        );
        assert_eq!(
            row.high_res,
            Err(CipherDeclarationError::UnknownWireCode {
                domain: row.domain,
                wire_code: high_code,
            }),
            "{}",
            row.label
        );
    }
} // closed_identifiers_refuse_unknown_names_and_reserved_or_out_of_range_wire_codes

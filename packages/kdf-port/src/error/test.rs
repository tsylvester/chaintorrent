//! Unit tests for closed error-identifier sets, disposition recovery rules, and canonical closed-set ordering.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KdfContextFormDescriptor, KdfCrossSlotRelation,
    KdfKeyInputFormDescriptor, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
};

use super::{
    KdfCauseKind, KdfDisposition, KdfErrorDomain, KdfErrorInvariantError, KdfReceiptFormMismatch,
    KdfReceiptMismatchKind, KdfRefusalKind,
};

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-WIRE-CODE
/// Contract: every variant across all five closed error-identifier sets exposes its distinct canonical lowercase snake-case spelling and nonzero wire code (1..=N).
/// Arrange: independent literal tables pairing every variant in KdfErrorDomain, KdfDisposition, KdfCauseKind, KdfRefusalKind, and KdfReceiptMismatchKind with its expected spelling and wire code.
/// Act: evaluate name() and wire_code() over every variant in ALL for each of the five sets.
/// Assert: actual (variant, name, wire_code) triples equal the independent expected tables with zero duplicate spellings and zero 0_u8 codes.
#[test]
fn identifier_name_and_wire_code_are_distinct_and_nonzero_across_all_sets() {
    // Arrange
    let expected_domains = [
        (KdfErrorDomain::Domain, "domain", 1_u8),
        (KdfErrorDomain::Disposition, "disposition", 2_u8),
        (KdfErrorDomain::CauseKind, "cause_kind", 3_u8),
        (KdfErrorDomain::RefusalKind, "refusal_kind", 4_u8),
        (
            KdfErrorDomain::ReceiptMismatchKind,
            "receipt_mismatch_kind",
            5_u8,
        ),
    ];
    let expected_dispositions = [
        (KdfDisposition::ValueRefusal, "value_refusal", 1_u8),
        (KdfDisposition::PreEffectFailure, "pre_effect_failure", 2_u8),
        (
            KdfDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            3_u8,
        ),
        (
            KdfDisposition::AmbiguousInFlightFailure,
            "ambiguous_in_flight_failure",
            4_u8,
        ),
    ];
    let expected_cause_kinds = [
        (
            KdfCauseKind::OpaqueMemberSource,
            "opaque_member_source",
            1_u8,
        ),
        (KdfCauseKind::FamilyRefusal, "family_refusal", 2_u8),
    ];
    let expected_refusal_kinds = [
        (
            KdfRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal",
            1_u8,
        ),
        (
            KdfRefusalKind::UnselectedIdentifier,
            "unselected_identifier",
            2_u8,
        ),
        (KdfRefusalKind::ReplayedFailure, "replayed_failure", 3_u8),
        (
            KdfRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
            4_u8,
        ),
        (
            KdfRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
            5_u8,
        ),
        (
            KdfRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
            6_u8,
        ),
    ];
    let expected_mismatch_kinds = [
        (
            KdfReceiptMismatchKind::UnacceptedKeyInputForm,
            "unaccepted_key_input_form",
            1_u8,
        ),
        (
            KdfReceiptMismatchKind::MissingSecondaryKey,
            "missing_secondary_key",
            2_u8,
        ),
        (
            KdfReceiptMismatchKind::UnexpectedSecondaryKey,
            "unexpected_secondary_key",
            3_u8,
        ),
        (
            KdfReceiptMismatchKind::UnacceptedContextForm,
            "unaccepted_context_form",
            4_u8,
        ),
        (
            KdfReceiptMismatchKind::DeploymentOrParameterSetIdentityMismatch,
            "deployment_or_parameter_set_identity_mismatch",
            5_u8,
        ),
        (
            KdfReceiptMismatchKind::PieceGroupGeometryMismatch,
            "piece_group_geometry_mismatch",
            6_u8,
        ),
        (
            KdfReceiptMismatchKind::SidecarOrCapsuleSuiteMismatch,
            "sidecar_or_capsule_suite_mismatch",
            7_u8,
        ),
        (
            KdfReceiptMismatchKind::OutputFormOrPieceGroupTargetMismatch,
            "output_form_or_piece_group_target_mismatch",
            8_u8,
        ),
        (
            KdfReceiptMismatchKind::CrossSlotRelationViolation,
            "cross_slot_relation_violation",
            9_u8,
        ),
    ];

    // Act
    let actual_domains = KdfErrorDomain::ALL.map(|v| (v, v.name(), v.wire_code()));
    let actual_dispositions = KdfDisposition::ALL.map(|v| (v, v.name(), v.wire_code()));
    let actual_cause_kinds = KdfCauseKind::ALL.map(|v| (v, v.name(), v.wire_code()));
    let actual_refusal_kinds = KdfRefusalKind::ALL.map(|v| (v, v.name(), v.wire_code()));
    let actual_mismatch_kinds = KdfReceiptMismatchKind::ALL.map(|v| (v, v.name(), v.wire_code()));

    // Assert
    assert_eq!(actual_domains, expected_domains);
    assert_eq!(actual_dispositions, expected_dispositions);
    assert_eq!(actual_cause_kinds, expected_cause_kinds);
    assert_eq!(actual_refusal_kinds, expected_refusal_kinds);
    assert_eq!(actual_mismatch_kinds, expected_mismatch_kinds);
} // identifier_name_and_wire_code_are_distinct_and_nonzero_across_all_sets

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared spelling and nonzero wire code across all five error-identifier sets.
/// Arrange: ALL slices for KdfErrorDomain, KdfDisposition, KdfCauseKind, KdfRefusalKind, and KdfReceiptMismatchKind.
/// Act: round-trip each variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every admission call returns Ok(expected_variant).
#[test]
fn identifier_admission_round_trips_known_names_and_wire_codes() {
    // Arrange
    let domains = KdfErrorDomain::ALL;
    let dispositions = KdfDisposition::ALL;
    let cause_kinds = KdfCauseKind::ALL;
    let refusal_kinds = KdfRefusalKind::ALL;
    let mismatch_kinds = KdfReceiptMismatchKind::ALL;

    // Act
    let domain_round_trips = domains.map(|variant| {
        (
            variant,
            KdfErrorDomain::try_from_name(variant.name()),
            KdfErrorDomain::try_from(variant.name()),
            KdfErrorDomain::try_from_wire_code(variant.wire_code()),
            KdfErrorDomain::try_from(variant.wire_code()),
        )
    });
    let disposition_round_trips = dispositions.map(|variant| {
        (
            variant,
            KdfDisposition::try_from_name(variant.name()),
            KdfDisposition::try_from(variant.name()),
            KdfDisposition::try_from_wire_code(variant.wire_code()),
            KdfDisposition::try_from(variant.wire_code()),
        )
    });
    let cause_round_trips = cause_kinds.map(|variant| {
        (
            variant,
            KdfCauseKind::try_from_name(variant.name()),
            KdfCauseKind::try_from(variant.name()),
            KdfCauseKind::try_from_wire_code(variant.wire_code()),
            KdfCauseKind::try_from(variant.wire_code()),
        )
    });
    let refusal_round_trips = refusal_kinds.map(|variant| {
        (
            variant,
            KdfRefusalKind::try_from_name(variant.name()),
            KdfRefusalKind::try_from(variant.name()),
            KdfRefusalKind::try_from_wire_code(variant.wire_code()),
            KdfRefusalKind::try_from(variant.wire_code()),
        )
    });
    let mismatch_round_trips = mismatch_kinds.map(|variant| {
        (
            variant,
            KdfReceiptMismatchKind::try_from_name(variant.name()),
            KdfReceiptMismatchKind::try_from(variant.name()),
            KdfReceiptMismatchKind::try_from_wire_code(variant.wire_code()),
            KdfReceiptMismatchKind::try_from(variant.wire_code()),
        )
    });

    // Assert
    for (variant, by_name, try_by_name, by_code, try_by_code) in domain_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_by_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_by_code, Ok(variant));
    }
    for (variant, by_name, try_by_name, by_code, try_by_code) in disposition_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_by_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_by_code, Ok(variant));
    }
    for (variant, by_name, try_by_name, by_code, try_by_code) in cause_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_by_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_by_code, Ok(variant));
    }
    for (variant, by_name, try_by_name, by_code, try_by_code) in refusal_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_by_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_by_code, Ok(variant));
    }
    for (variant, by_name, try_by_name, by_code, try_by_code) in mismatch_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_by_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_by_code, Ok(variant));
    }
} // identifier_admission_round_trips_known_names_and_wire_codes

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: boundary text and wire-code admissions fail closed on unrecognized spellings, reserved 0_u8, and out-of-range u8 codes with domain-typed KdfErrorInvariantError variants.
/// Arrange: invalid candidate spellings ("", "VALUE_REFUSAL", " value_refusal", "unknown_token") and invalid wire codes (0_u8, max_valid + 1, u8::MAX) across all five domains.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across all five closed error-identifier sets.
/// Assert: every call returns the exact Err(KdfErrorInvariantError::UnknownIdentifierName { .. }) or Err(KdfErrorInvariantError::UnknownWireCode { .. }) for its domain.
#[test]
fn identifier_admission_refuses_unknown_names_and_zero_or_out_of_range_wire_codes() {
    // Arrange
    let bad_names = ["", "VALUE_REFUSAL", " domain", "unrecognized_variant"];
    let bad_domain_codes = [0_u8, 6_u8, u8::MAX];
    let bad_disposition_codes = [0_u8, 5_u8, u8::MAX];
    let bad_cause_codes = [0_u8, 3_u8, u8::MAX];
    let bad_refusal_codes = [0_u8, 7_u8, u8::MAX];
    let bad_mismatch_codes = [0_u8, 10_u8, u8::MAX];

    // Act
    let name_outcomes = bad_names.map(|bad| {
        (
            bad,
            (
                KdfErrorDomain::try_from_name(bad),
                KdfErrorDomain::try_from(bad),
            ),
            (
                KdfDisposition::try_from_name(bad),
                KdfDisposition::try_from(bad),
            ),
            (
                KdfCauseKind::try_from_name(bad),
                KdfCauseKind::try_from(bad),
            ),
            (
                KdfRefusalKind::try_from_name(bad),
                KdfRefusalKind::try_from(bad),
            ),
            (
                KdfReceiptMismatchKind::try_from_name(bad),
                KdfReceiptMismatchKind::try_from(bad),
            ),
        )
    });
    let domain_code_outcomes = bad_domain_codes.map(|code| {
        (
            code,
            KdfErrorDomain::try_from_wire_code(code),
            KdfErrorDomain::try_from(code),
        )
    });
    let disposition_code_outcomes = bad_disposition_codes.map(|code| {
        (
            code,
            KdfDisposition::try_from_wire_code(code),
            KdfDisposition::try_from(code),
        )
    });
    let cause_code_outcomes = bad_cause_codes.map(|code| {
        (
            code,
            KdfCauseKind::try_from_wire_code(code),
            KdfCauseKind::try_from(code),
        )
    });
    let refusal_code_outcomes = bad_refusal_codes.map(|code| {
        (
            code,
            KdfRefusalKind::try_from_wire_code(code),
            KdfRefusalKind::try_from(code),
        )
    });
    let mismatch_code_outcomes = bad_mismatch_codes.map(|code| {
        (
            code,
            KdfReceiptMismatchKind::try_from_wire_code(code),
            KdfReceiptMismatchKind::try_from(code),
        )
    });

    // Assert
    for (bad, dom, disp, cause, refusal, mismatch) in name_outcomes {
        let expected_domain = KdfErrorInvariantError::UnknownIdentifierName {
            domain: KdfErrorDomain::Domain,
            unrecognized_name: bad.to_owned(),
        };
        assert_eq!(dom.0, Err(expected_domain.clone()));
        assert_eq!(dom.1, Err(expected_domain));

        let expected_disp = KdfErrorInvariantError::UnknownIdentifierName {
            domain: KdfErrorDomain::Disposition,
            unrecognized_name: bad.to_owned(),
        };
        assert_eq!(disp.0, Err(expected_disp.clone()));
        assert_eq!(disp.1, Err(expected_disp));

        let expected_cause = KdfErrorInvariantError::UnknownIdentifierName {
            domain: KdfErrorDomain::CauseKind,
            unrecognized_name: bad.to_owned(),
        };
        assert_eq!(cause.0, Err(expected_cause.clone()));
        assert_eq!(cause.1, Err(expected_cause));

        let expected_refusal = KdfErrorInvariantError::UnknownIdentifierName {
            domain: KdfErrorDomain::RefusalKind,
            unrecognized_name: bad.to_owned(),
        };
        assert_eq!(refusal.0, Err(expected_refusal.clone()));
        assert_eq!(refusal.1, Err(expected_refusal));

        let expected_mismatch = KdfErrorInvariantError::UnknownIdentifierName {
            domain: KdfErrorDomain::ReceiptMismatchKind,
            unrecognized_name: bad.to_owned(),
        };
        assert_eq!(mismatch.0, Err(expected_mismatch.clone()));
        assert_eq!(mismatch.1, Err(expected_mismatch));
    }

    for (code, by_code, try_by_code) in domain_code_outcomes {
        let expected = KdfErrorInvariantError::UnknownWireCode {
            domain: KdfErrorDomain::Domain,
            wire_code: code,
        };
        assert_eq!(by_code, Err(expected.clone()));
        assert_eq!(try_by_code, Err(expected));
    }
    for (code, by_code, try_by_code) in disposition_code_outcomes {
        let expected = KdfErrorInvariantError::UnknownWireCode {
            domain: KdfErrorDomain::Disposition,
            wire_code: code,
        };
        assert_eq!(by_code, Err(expected.clone()));
        assert_eq!(try_by_code, Err(expected));
    }
    for (code, by_code, try_by_code) in cause_code_outcomes {
        let expected = KdfErrorInvariantError::UnknownWireCode {
            domain: KdfErrorDomain::CauseKind,
            wire_code: code,
        };
        assert_eq!(by_code, Err(expected.clone()));
        assert_eq!(try_by_code, Err(expected));
    }
    for (code, by_code, try_by_code) in refusal_code_outcomes {
        let expected = KdfErrorInvariantError::UnknownWireCode {
            domain: KdfErrorDomain::RefusalKind,
            wire_code: code,
        };
        assert_eq!(by_code, Err(expected.clone()));
        assert_eq!(try_by_code, Err(expected));
    }
    for (code, by_code, try_by_code) in mismatch_code_outcomes {
        let expected = KdfErrorInvariantError::UnknownWireCode {
            domain: KdfErrorDomain::ReceiptMismatchKind,
            wire_code: code,
        };
        assert_eq!(by_code, Err(expected.clone()));
        assert_eq!(try_by_code, Err(expected));
    }
} // identifier_admission_refuses_unknown_names_and_zero_or_out_of_range_wire_codes

/// Covers: CR-07@v2, BRANCH-DISPOSITION-ADMITS-PRE-EFFECT-RECOVERY, BRANCH-DISPOSITION-FORBIDS-POST-CUSTODY-RECOVERY
/// Contract: KdfDisposition::admits_unconsumed_single_use_recovery returns true on ValueRefusal and PreEffectFailure and false on SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: all four closed KdfDisposition variants.
/// Act: evaluate admits_unconsumed_single_use_recovery() on every variant in KdfDisposition::ALL.
/// Assert: ValueRefusal and PreEffectFailure return true while SettledPostEffectFailure and AmbiguousInFlightFailure return false.
#[test]
fn disposition_classifies_pre_effect_vs_post_custody_single_use_recovery() {
    // Arrange
    let cases = [
        (KdfDisposition::ValueRefusal, true),
        (KdfDisposition::PreEffectFailure, true),
        (KdfDisposition::SettledPostEffectFailure, false),
        (KdfDisposition::AmbiguousInFlightFailure, false),
    ];

    // Act
    let actual =
        cases.map(|(disp, expected)| (disp.admits_unconsumed_single_use_recovery(), expected));

    // Assert
    for (observed, expected) in actual {
        assert_eq!(observed, expected);
    }
} // disposition_classifies_pre_effect_vs_post_custody_single_use_recovery

/// Covers: CR-05@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord across all five closed error-identifier sets and KdfReceiptFormMismatch matches declaration and ascending wire_code order and deduplicates deterministically in BTreeSet.
/// Arrange: ALL slices for KdfErrorDomain, KdfDisposition, KdfCauseKind, KdfRefusalKind, and KdfReceiptMismatchKind, plus nine KdfReceiptFormMismatch variants in declared order and two same-variant values differing in field order.
/// Act: check pairwise strict Ord and wire_code ascent across ALL, collect reversed inputs into BTreeSet, and compare KdfReceiptFormMismatch values.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code, BTreeSet iteration equals ALL, and KdfReceiptFormMismatch orders strictly by declared variant then declared field order.
#[test]
fn closed_sets_maintain_strict_ascending_declaration_and_wire_code_order() {
    // Arrange
    let mismatch_variants_in_order = [
        KdfReceiptFormMismatch::UnacceptedKeyInputForm {
            received_form: KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            },
        },
        KdfReceiptFormMismatch::MissingSecondaryKey {
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        },
        KdfReceiptFormMismatch::UnexpectedSecondaryKey {
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
            received_form: KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            },
        },
        KdfReceiptFormMismatch::UnacceptedContextForm {
            received_form: KdfContextFormDescriptor::BoundedPublicTranscript,
        },
        KdfReceiptFormMismatch::DeploymentOrParameterSetIdentityMismatch {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: None,
        },
        KdfReceiptFormMismatch::PieceGroupGeometryMismatch {
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        },
        KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: None,
            capsule_form: None,
        },
        KdfReceiptFormMismatch::OutputFormOrPieceGroupTargetMismatch {
            target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            },
            piece_group_key_form: None,
            requested_width: KdfOutputWidthDescriptor::Bits256,
        },
        KdfReceiptFormMismatch::CrossSlotRelationViolation {
            relation: KdfCrossSlotRelation::DualKemLatticeAndBls12_381Halves,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
            capability_choice: None,
            identity_scope: None,
        },
    ];
    let lower_same_variant = KdfReceiptFormMismatch::MissingSecondaryKey {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
    };
    let higher_same_variant = KdfReceiptFormMismatch::MissingSecondaryKey {
        operation_mode: KdfOperationMode::DualPrfCombine,
    };

    // Act
    let ordered_domains: Vec<KdfErrorDomain> = KdfErrorDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_dispositions: Vec<KdfDisposition> = KdfDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_causes: Vec<KdfCauseKind> = KdfCauseKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_refusals: Vec<KdfRefusalKind> = KdfRefusalKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_mismatch_kinds: Vec<KdfReceiptMismatchKind> = KdfReceiptMismatchKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_mismatches: Vec<KdfReceiptFormMismatch> = mismatch_variants_in_order
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_domains.as_slice(), &KdfErrorDomain::ALL);
    assert_eq!(ordered_dispositions.as_slice(), &KdfDisposition::ALL);
    assert_eq!(ordered_causes.as_slice(), &KdfCauseKind::ALL);
    assert_eq!(ordered_refusals.as_slice(), &KdfRefusalKind::ALL);
    assert_eq!(
        ordered_mismatch_kinds.as_slice(),
        &KdfReceiptMismatchKind::ALL
    );
    assert_eq!(ordered_mismatches.as_slice(), &mismatch_variants_in_order);
    for pair in KdfErrorDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in KdfDisposition::ALL.windows(2) {
        assert!(pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in KdfCauseKind::ALL.windows(2) {
        assert!(pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in KdfRefusalKind::ALL.windows(2) {
        assert!(pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in KdfReceiptMismatchKind::ALL.windows(2) {
        assert!(pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in mismatch_variants_in_order.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(lower_same_variant < higher_same_variant);
} // closed_sets_maintain_strict_ascending_declaration_and_wire_code_order

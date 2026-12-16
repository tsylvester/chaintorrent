//! Unit tests for closed-set ordering, identifier spellings and boundary admissions, and closed kind/descriptor projections.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCustodySubjectOverrides,
    AtRestPlaintextFormDescriptor, AtRestRecoverableInputOverrides, build_at_rest_custody_subject,
    build_at_rest_recoverable_input,
};

use super::interface::InternalErrorIdentifierAdmissionReturn;
use super::{
    AtRestCipherCause, AtRestCipherCauseKind, AtRestCipherDisposition, AtRestCipherErrorDomain,
    AtRestCipherErrorValidationReason, AtRestCipherRefusalDetail, AtRestCipherRefusalKind,
    AtRestReceiptSlot, AtRestRecoverableInputDescriptors,
    AtRestRecoverableInputDescriptorsOverrides, SampleAtRestMemberErrorOverrides,
    build_at_rest_recoverable_input_descriptors, build_opaque_at_rest_member_source,
};

fn assert_strictly_ascending_closed_set<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let reversed: Vec<T> = all.iter().copied().rev().collect();
    let ordered_set: BTreeSet<T> = reversed.into_iter().collect();
    let reproduced: Vec<T> = ordered_set.into_iter().collect();
    assert_eq!(reproduced.as_slice(), all);
}

/// Covers: CR-07, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed error identifier orders strictly in ascending ALL declaration order under derived Ord and BTreeSet, and AtRestRecoverableInputDescriptors orders deterministically by subject_form then pairwise_session_key_form.
/// Arrange: ALL slices of AtRestCipherErrorDomain, AtRestCipherDisposition, AtRestCipherCauseKind, AtRestCipherRefusalKind, and AtRestReceiptSlot, plus single-field variations of AtRestRecoverableInputDescriptors.
/// Act: compare adjacent ALL pairs, collect reversed ALL slices into BTreeSet, and compare descriptor structs differing in subject_form or pairwise_session_key_form.
/// Assert: every ALL slice is strictly ascending under Ord, BTreeSet reproduces ALL identically, and descriptor structs order strictly by declared field order.
#[test]
fn closed_sets_and_recoverable_input_descriptors_order_canonically() {
    // Arrange
    let small_key_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let large_key_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let descriptors_none =
        build_at_rest_recoverable_input_descriptors(AtRestRecoverableInputDescriptorsOverrides {
            subject_form: Some(None),
            pairwise_session_key_form: Some(None),
        });
    let descriptors_key_small =
        build_at_rest_recoverable_input_descriptors(AtRestRecoverableInputDescriptorsOverrides {
            subject_form: Some(None),
            pairwise_session_key_form: Some(Some(small_key_form)),
        });
    let descriptors_key_large =
        build_at_rest_recoverable_input_descriptors(AtRestRecoverableInputDescriptorsOverrides {
            subject_form: Some(None),
            pairwise_session_key_form: Some(Some(large_key_form)),
        });
    let descriptors_with_subject = build_at_rest_recoverable_input_descriptors(
        AtRestRecoverableInputDescriptorsOverrides::default(),
    );

    // Act
    let domain_reproduced: Vec<AtRestCipherErrorDomain> = AtRestCipherErrorDomain::ALL
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_reproduced.as_slice(), &AtRestCipherErrorDomain::ALL);
    assert_strictly_ascending_closed_set(&AtRestCipherErrorDomain::ALL);
    assert_strictly_ascending_closed_set(&AtRestCipherDisposition::ALL);
    assert_strictly_ascending_closed_set(&AtRestCipherCauseKind::ALL);
    assert_strictly_ascending_closed_set(&AtRestCipherRefusalKind::ALL);
    assert_strictly_ascending_closed_set(&AtRestReceiptSlot::ALL);
    assert!(descriptors_none < descriptors_key_small);
    assert!(descriptors_key_small < descriptors_key_large);
    assert!(descriptors_key_large < descriptors_with_subject);
} // closed_sets_and_recoverable_input_descriptors_order_canonically

fn assert_identifier_spellings_and_admission<T>(
    all: &[T],
    expected_spellings: &[&str],
    name_fn: fn(T) -> &'static str,
    admit_fn: fn(&str) -> InternalErrorIdentifierAdmissionReturn<T>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = AtRestCipherErrorValidationReason>,
{
    assert_eq!(all.len(), expected_spellings.len());
    let mut distinct_names = BTreeSet::new();
    for (&variant, &expected_name) in all.iter().zip(expected_spellings.iter()) {
        let actual_name = name_fn(variant);
        assert_eq!(actual_name, expected_name);
        assert!(distinct_names.insert(actual_name));
        assert_eq!(admit_fn(actual_name), Ok(variant));
        assert_eq!(T::try_from(actual_name), Ok(variant));
    }
}

/// Covers: CR-07, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every closed error identifier exposes its distinct canonical snake-case spelling and admits known spellings via try_from_name and TryFrom<&str>.
/// Arrange: canonical spelling tables for AtRestCipherErrorDomain, AtRestCipherDisposition, AtRestCipherCauseKind, AtRestCipherRefusalKind, and AtRestReceiptSlot.
/// Act: evaluate name, try_from_name, and TryFrom<&str> over every variant in each closed identifier's ALL slice.
/// Assert: every variant returns its declared distinct snake-case spelling and both boundary admission entrypoints return Ok(variant).
#[test]
fn closed_error_identifiers_expose_distinct_spellings_and_admit_known_names() {
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "cause_kind",
        "refusal_kind",
        "receipt_slot",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let cause_kind_names = ["member_source", "refusal_detail"];
    let refusal_kind_names = [
        "receipt_form_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
    ];
    let receipt_slot_names = [
        "plaintext_subject",
        "associated_data_context",
        "pairwise_session_key",
        "ciphertext",
        "erasure_reason",
        "erasure_receipt",
    ];

    // Act
    let first_admitted = AtRestCipherDisposition::try_from_name("value_refusal");

    // Assert
    assert_eq!(first_admitted, Ok(AtRestCipherDisposition::ValueRefusal));
    assert_identifier_spellings_and_admission(
        &AtRestCipherErrorDomain::ALL,
        &domain_names,
        AtRestCipherErrorDomain::name,
        AtRestCipherErrorDomain::try_from_name,
    );
    assert_identifier_spellings_and_admission(
        &AtRestCipherDisposition::ALL,
        &disposition_names,
        AtRestCipherDisposition::name,
        AtRestCipherDisposition::try_from_name,
    );
    assert_identifier_spellings_and_admission(
        &AtRestCipherCauseKind::ALL,
        &cause_kind_names,
        AtRestCipherCauseKind::name,
        AtRestCipherCauseKind::try_from_name,
    );
    assert_identifier_spellings_and_admission(
        &AtRestCipherRefusalKind::ALL,
        &refusal_kind_names,
        AtRestCipherRefusalKind::name,
        AtRestCipherRefusalKind::try_from_name,
    );
    assert_identifier_spellings_and_admission(
        &AtRestReceiptSlot::ALL,
        &receipt_slot_names,
        AtRestReceiptSlot::name,
        AtRestReceiptSlot::try_from_name,
    );
} // closed_error_identifiers_expose_distinct_spellings_and_admit_known_names

/// Covers: CR-07, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> fail closed with UnknownIdentifierName carrying the target domain and unrecognized text whenever boundary text matches no canonical spelling.
/// Arrange: unrecognized boundary strings across all five closed error identifier domains.
/// Act: invoke try_from_name and TryFrom<&str> for each unrecognized candidate.
/// Assert: each call returns Err(AtRestCipherErrorValidationReason::UnknownIdentifierName { domain, unrecognized_name }) with exact whole-error equality.
#[test]
fn closed_error_identifiers_refuse_unknown_boundary_names_fail_closed() {
    // Arrange
    let unrecognized_domain = "unknown_domain";
    let unrecognized_disposition = "VALUE_REFUSAL";
    let unrecognized_cause = "";
    let unrecognized_refusal = "vendor_error";
    let unrecognized_slot = "nonce_slot";

    // Act
    let domain_res = AtRestCipherErrorDomain::try_from_name(unrecognized_domain);
    let disposition_res = AtRestCipherDisposition::try_from(unrecognized_disposition);
    let cause_res = AtRestCipherCauseKind::try_from_name(unrecognized_cause);
    let refusal_res = AtRestCipherRefusalKind::try_from(unrecognized_refusal);
    let slot_res = AtRestReceiptSlot::try_from_name(unrecognized_slot);

    // Assert
    assert_eq!(
        domain_res,
        Err(AtRestCipherErrorValidationReason::UnknownIdentifierName {
            domain: AtRestCipherErrorDomain::Domain,
            unrecognized_name: unrecognized_domain.to_owned(),
        })
    );
    assert_eq!(
        disposition_res,
        Err(AtRestCipherErrorValidationReason::UnknownIdentifierName {
            domain: AtRestCipherErrorDomain::Disposition,
            unrecognized_name: unrecognized_disposition.to_owned(),
        })
    );
    assert_eq!(
        cause_res,
        Err(AtRestCipherErrorValidationReason::UnknownIdentifierName {
            domain: AtRestCipherErrorDomain::CauseKind,
            unrecognized_name: unrecognized_cause.to_owned(),
        })
    );
    assert_eq!(
        refusal_res,
        Err(AtRestCipherErrorValidationReason::UnknownIdentifierName {
            domain: AtRestCipherErrorDomain::RefusalKind,
            unrecognized_name: unrecognized_refusal.to_owned(),
        })
    );
    assert_eq!(
        slot_res,
        Err(AtRestCipherErrorValidationReason::UnknownIdentifierName {
            domain: AtRestCipherErrorDomain::ReceiptSlot,
            unrecognized_name: unrecognized_slot.to_owned(),
        })
    );
} // closed_error_identifiers_refuse_unknown_boundary_names_fail_closed

/// Covers: CR-07, BRANCH-DISPOSITION-ADMITS-RECOVERABLE-INPUT, BRANCH-DISPOSITION-FORBIDS-RECOVERABLE-INPUT
/// Contract: AtRestCipherDisposition::admits_recoverable_input returns true for ValueRefusal and PreEffectFailure and false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: table of all four closed AtRestCipherDisposition variants paired with their expected recoverable-input eligibility booleans.
/// Act: evaluate admits_recoverable_input across each row in the table.
/// Assert: ValueRefusal and PreEffectFailure return true while SettledPostEffectFailure and AmbiguousInFlightFailure return false.
#[test]
fn dispositions_classify_recoverable_input_eligibility() {
    // Arrange
    let cases = [
        (
            "BRANCH-DISPOSITION-ADMITS-RECOVERABLE-INPUT: value_refusal",
            AtRestCipherDisposition::ValueRefusal,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-RECOVERABLE-INPUT: pre_effect_failure",
            AtRestCipherDisposition::PreEffectFailure,
            true,
        ),
        (
            "BRANCH-DISPOSITION-FORBIDS-RECOVERABLE-INPUT: settled_post_effect_failure",
            AtRestCipherDisposition::SettledPostEffectFailure,
            false,
        ),
        (
            "BRANCH-DISPOSITION-FORBIDS-RECOVERABLE-INPUT: ambiguous_in_flight_failure",
            AtRestCipherDisposition::AmbiguousInFlightFailure,
            false,
        ),
    ];

    // Act
    let actual: Vec<(&str, bool, bool)> = cases
        .iter()
        .map(|&(label, disposition, expected)| {
            (label, disposition.admits_recoverable_input(), expected)
        })
        .collect();

    // Assert
    for (label, got, expected) in actual {
        assert_eq!(got, expected, "{label}");
    }
} // dispositions_classify_recoverable_input_eligibility

/// Covers: CR-07, BRANCH-CAUSE-AND-REFUSAL-KIND-PROJECTIONS
/// Contract: AtRestCipherRefusalDetail::kind, AtRestCipherCause::kind, and AtRestRecoverableInputDescriptors::from_recoverable_input project closed classifications and form descriptors without reading secret bytes.
/// Arrange: all six AtRestCipherRefusalDetail variants, both AtRestCipherCause arms, and an AtRestRecoverableInput carrying a single-use IssuanceSecret subject and a 32-byte pairwise session key.
/// Act: project kind on each refusal detail and cause arm, and project descriptors via AtRestRecoverableInputDescriptors::from_recoverable_input.
/// Assert: every refusal detail maps to its exact AtRestCipherRefusalKind, both cause arms map to their AtRestCipherCauseKind, and descriptor projection matches both carried form descriptors.
#[test]
fn refusal_detail_cause_and_recoverable_input_project_closed_kinds_and_descriptors() {
    // Arrange
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let refusal_cases = [
        (
            AtRestCipherRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::Ciphertext,
            },
            AtRestCipherRefusalKind::ReceiptFormRefusal,
        ),
        (
            AtRestCipherRefusalDetail::UnselectedIdentifier {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
            AtRestCipherRefusalKind::UnselectedIdentifier,
        ),
        (
            AtRestCipherRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
            AtRestCipherRefusalKind::ReplayedFailure,
        ),
        (
            AtRestCipherRefusalDetail::LiveLeaseConflict,
            AtRestCipherRefusalKind::LiveLeaseConflict,
        ),
        (
            AtRestCipherRefusalDetail::KeyPayloadMismatch,
            AtRestCipherRefusalKind::KeyPayloadMismatch,
        ),
        (
            AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
            AtRestCipherRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
    ];
    let member_cause = AtRestCipherCause::MemberSource {
        member_identifier: AtRestCipherIdentifier::Aes256Gcm,
        source: build_opaque_at_rest_member_source(SampleAtRestMemberErrorOverrides::default()),
    };
    let refusal_cause =
        AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::LiveLeaseConflict);
    let issuance_form = AtRestPlaintextFormDescriptor::IssuanceSecret {
        issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
    };
    let session_key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let recoverable = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        subject: Some(Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(issuance_form),
            },
        ))),
        pairwise_session_key: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(session_key_form),
                secret_bytes: None,
            },
        ))),
    });

    // Act
    let projected_descriptors =
        AtRestRecoverableInputDescriptors::from_recoverable_input(&recoverable);

    // Assert
    for (detail, expected_kind) in &refusal_cases {
        assert_eq!(detail.kind(), *expected_kind);
    }
    assert_eq!(member_cause.kind(), AtRestCipherCauseKind::MemberSource);
    assert_eq!(refusal_cause.kind(), AtRestCipherCauseKind::RefusalDetail);
    assert_eq!(
        projected_descriptors,
        build_at_rest_recoverable_input_descriptors(AtRestRecoverableInputDescriptorsOverrides {
            subject_form: Some(Some(issuance_form)),
            pairwise_session_key_form: Some(Some(session_key_form)),
        })
    );
} // refusal_detail_cause_and_recoverable_input_project_closed_kinds_and_descriptors

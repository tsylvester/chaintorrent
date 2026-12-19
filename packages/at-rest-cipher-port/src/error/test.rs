//! Unit tests for closed-set ordering, identifier spellings and boundary admissions, and closed kind/descriptor projections.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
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
    AtRestLiveRefusalDetail, AtRestPostEffectDisposition, AtRestPreEffectDisposition,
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

/// Covers: CR-07@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every closed error identifier, narrowed subset, live refusal detail, and 3-arm AtRestRecoverableInputDescriptors orders strictly in ascending declaration and field order under derived Ord and BTreeSet.
/// Arrange: ALL slices of AtRestCipherErrorDomain, AtRestCipherDisposition, AtRestPreEffectDisposition, AtRestPostEffectDisposition, AtRestCipherCauseKind, AtRestCipherRefusalKind, and 7-variant AtRestReceiptSlot, plus declared variants and single-field variations of AtRestLiveRefusalDetail and AtRestRecoverableInputDescriptors.
/// Act: compare adjacent ALL pairs, collect reversed ALL slices into BTreeSet, and compare parameterized variants and single-field variations.
/// Assert: every ALL slice is strictly ascending under Ord, BTreeSet reproduces ALL identically, and parameterized AtRestLiveRefusalDetail and AtRestRecoverableInputDescriptors order strictly by discriminant then field order.
#[test]
fn closed_sets_and_recoverable_input_descriptors_order_canonically() {
    // Arrange
    let small_key_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let large_key_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let small_subj_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: small_key_form,
    };
    let large_subj_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: large_key_form,
    };
    let desc_subject_small = AtRestRecoverableInputDescriptors::CustodySubject(small_subj_form);
    let desc_subject_large = AtRestRecoverableInputDescriptors::CustodySubject(large_subj_form);
    let desc_key_small = AtRestRecoverableInputDescriptors::PairwiseSessionKey(small_key_form);
    let desc_key_large = AtRestRecoverableInputDescriptors::PairwiseSessionKey(large_key_form);
    let desc_both =
        build_at_rest_recoverable_input_descriptors(AtRestRecoverableInputDescriptorsOverrides {
            descriptors: None,
            subject_form: Some(large_subj_form),
            pairwise_session_key_form: Some(large_key_form),
        });
    let live_variants = [
        AtRestLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: AtRestReceiptSlot::PlaintextSubject,
        },
        AtRestLiveRefusalDetail::UnselectedIdentifier {
            identifier: AtRestCipherIdentifier::Aes256Gcm,
        },
        AtRestLiveRefusalDetail::LiveLeaseConflict,
        AtRestLiveRefusalDetail::KeyPayloadMismatch,
        AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let live_slot_clock = AtRestLiveRefusalDetail::ReceiptFormRefusal {
        expected_slot: AtRestReceiptSlot::ClockTimestamp,
    };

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
    assert_strictly_ascending_closed_set(&AtRestPreEffectDisposition::ALL);
    assert_strictly_ascending_closed_set(&AtRestPostEffectDisposition::ALL);
    assert_strictly_ascending_closed_set(&AtRestCipherCauseKind::ALL);
    assert_strictly_ascending_closed_set(&AtRestCipherRefusalKind::ALL);
    assert_strictly_ascending_closed_set(&AtRestReceiptSlot::ALL);
    assert_strictly_ascending_closed_set(&live_variants);
    assert!(live_variants[0] < live_slot_clock);
    assert!(desc_subject_small < desc_subject_large);
    assert!(desc_subject_large < desc_key_small);
    assert!(desc_key_small < desc_key_large);
    assert!(desc_key_large < desc_both);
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

/// Covers: CR-07@v2, BRANCH-ERROR-IDENTIFIER-SPELLING@v2, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME@v2
/// Contract: every closed error identifier (including narrowed pre/post-effect disposition subsets and 7-variant AtRestReceiptSlot) exposes its distinct canonical snake-case spelling and admits known boundary spellings via try_from_name and TryFrom<&str>.
/// Arrange: canonical spelling tables for AtRestCipherErrorDomain, AtRestCipherDisposition, AtRestPreEffectDisposition, AtRestPostEffectDisposition, AtRestCipherCauseKind, AtRestCipherRefusalKind, and 7-variant AtRestReceiptSlot.
/// Act: evaluate name across all closed identifiers and narrowed subsets, and try_from_name / TryFrom<&str> over every boundary identifier's ALL slice.
/// Assert: every variant returns its declared distinct snake-case spelling (including "clock_timestamp" and narrowed disposition spellings) and boundary admission entrypoints return Ok(variant).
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
        "clock_timestamp",
    ];

    // Act
    let first_admitted = AtRestCipherDisposition::try_from_name("value_refusal");
    let pre_spellings: Vec<&'static str> = AtRestPreEffectDisposition::ALL
        .iter()
        .map(|d| d.name())
        .collect();
    let post_spellings: Vec<&'static str> = AtRestPostEffectDisposition::ALL
        .iter()
        .map(|d| d.name())
        .collect();

    // Assert
    assert_eq!(first_admitted, Ok(AtRestCipherDisposition::ValueRefusal));
    assert_eq!(pre_spellings, vec!["value_refusal", "pre_effect_failure"]);
    assert_eq!(
        post_spellings,
        vec!["settled_post_effect_failure", "ambiguous_in_flight_failure"]
    );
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

/// Covers: CR-07@v2, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2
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

/// Covers: CR-07@v2, BRANCH-DISPOSITION-ADMITS-RECOVERABLE-INPUT, BRANCH-DISPOSITION-FORBIDS-RECOVERABLE-INPUT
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

/// Covers: CR-07@v2, BRANCH-CAUSE-AND-REFUSAL-KIND-PROJECTIONS@v2
/// Contract: AtRestCipherRefusalDetail::kind, AtRestCipherCause::kind, and 3-arm AtRestRecoverableInputDescriptors::from_recoverable_input / subject_form / pairwise_session_key_form project closed classifications and form descriptors without reading secret bytes.
/// Arrange: all six AtRestCipherRefusalDetail variants (over narrowed ObservedSettlementOutcome), both AtRestCipherCause arms, and all three AtRestRecoverableInput arms (CustodySubject, PairwiseSessionKey, SubjectWithPairwise).
/// Act: project kind on each refusal detail and cause arm, and project descriptors and optional slot forms across all three AtRestRecoverableInput arms.
/// Assert: every refusal detail maps to its exact AtRestCipherRefusalKind, both cause arms map to their AtRestCipherCauseKind, and all three descriptor arms match their exact projected form descriptors.
#[test]
fn refusal_detail_cause_and_recoverable_input_project_closed_kinds_and_descriptors() {
    // Arrange
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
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
    let recoverable_subject = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(issuance_form),
            },
        )),
        pairwise_session_key: None,
    });
    let recoverable_key = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: None,
        pairwise_session_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(session_key_form),
                secret_bytes: None,
            },
        )),
    });
    let recoverable_both = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(issuance_form),
            },
        )),
        pairwise_session_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(session_key_form),
                secret_bytes: None,
            },
        )),
    });

    // Act
    let projected_subject =
        AtRestRecoverableInputDescriptors::from_recoverable_input(&recoverable_subject);
    let projected_key = AtRestRecoverableInputDescriptors::from_recoverable_input(&recoverable_key);
    let projected_both =
        AtRestRecoverableInputDescriptors::from_recoverable_input(&recoverable_both);

    // Assert
    for (detail, expected_kind) in &refusal_cases {
        assert_eq!(detail.kind(), *expected_kind);
    }
    assert_eq!(member_cause.kind(), AtRestCipherCauseKind::MemberSource);
    assert_eq!(refusal_cause.kind(), AtRestCipherCauseKind::RefusalDetail);
    assert_eq!(
        projected_subject,
        AtRestRecoverableInputDescriptors::CustodySubject(issuance_form)
    );
    assert_eq!(projected_subject.subject_form(), Some(issuance_form));
    assert_eq!(projected_subject.pairwise_session_key_form(), None);
    assert_eq!(
        projected_key,
        AtRestRecoverableInputDescriptors::PairwiseSessionKey(session_key_form)
    );
    assert_eq!(projected_key.subject_form(), None);
    assert_eq!(
        projected_key.pairwise_session_key_form(),
        Some(session_key_form)
    );
    assert_eq!(
        projected_both,
        build_at_rest_recoverable_input_descriptors(AtRestRecoverableInputDescriptorsOverrides {
            descriptors: None,
            subject_form: Some(issuance_form),
            pairwise_session_key_form: Some(session_key_form),
        })
    );
    assert_eq!(projected_both.subject_form(), Some(issuance_form));
    assert_eq!(
        projected_both.pairwise_session_key_form(),
        Some(session_key_form)
    );
} // refusal_detail_cause_and_recoverable_input_project_closed_kinds_and_descriptors

/// Covers: CR-07@v2, BRANCH-NARROWED-DISPOSITION-AND-REFUSAL-WIDENING
/// Contract: AtRestPreEffectDisposition::into_disposition, AtRestPostEffectDisposition::into_disposition, and AtRestLiveRefusalDetail::kind / into_refusal_detail widen infallibly to AtRestCipherDisposition, AtRestCipherRefusalKind, and AtRestCipherRefusalDetail across every variant.
/// Arrange: all variants of AtRestPreEffectDisposition, AtRestPostEffectDisposition, and AtRestLiveRefusalDetail (including ReceiptFormRefusal(ClockTimestamp)).
/// Act: evaluate into_disposition on pre/post-effect subsets and kind / into_refusal_detail on all five AtRestLiveRefusalDetail variants.
/// Assert: pre-effect subsets widen to ValueRefusal and PreEffectFailure (admitting recoverable inputs), post-effect subsets widen to SettledPostEffectFailure and AmbiguousInFlightFailure (forbidding recoverable inputs), and live refusal details match exact kinds and widened AtRestCipherRefusalDetail variants.
#[test]
fn narrowed_dispositions_and_live_refusal_details_widen_infallibly() {
    // Arrange
    let live_cases = [
        (
            AtRestLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ClockTimestamp,
            },
            AtRestCipherRefusalKind::ReceiptFormRefusal,
            AtRestCipherRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ClockTimestamp,
            },
        ),
        (
            AtRestLiveRefusalDetail::UnselectedIdentifier {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
            AtRestCipherRefusalKind::UnselectedIdentifier,
            AtRestCipherRefusalDetail::UnselectedIdentifier {
                identifier: AtRestCipherIdentifier::Aes256Gcm,
            },
        ),
        (
            AtRestLiveRefusalDetail::LiveLeaseConflict,
            AtRestCipherRefusalKind::LiveLeaseConflict,
            AtRestCipherRefusalDetail::LiveLeaseConflict,
        ),
        (
            AtRestLiveRefusalDetail::KeyPayloadMismatch,
            AtRestCipherRefusalKind::KeyPayloadMismatch,
            AtRestCipherRefusalDetail::KeyPayloadMismatch,
        ),
        (
            AtRestLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
            AtRestCipherRefusalKind::AlreadyClaimedSingleUseOutput,
            AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let pre_widened = (
        AtRestPreEffectDisposition::ValueRefusal.into_disposition(),
        AtRestPreEffectDisposition::PreEffectFailure.into_disposition(),
    );
    let post_widened = (
        AtRestPostEffectDisposition::SettledPostEffect.into_disposition(),
        AtRestPostEffectDisposition::AmbiguousInFlight.into_disposition(),
    );

    // Assert
    assert_eq!(
        pre_widened,
        (
            AtRestCipherDisposition::ValueRefusal,
            AtRestCipherDisposition::PreEffectFailure
        )
    );
    assert!(pre_widened.0.admits_recoverable_input());
    assert!(pre_widened.1.admits_recoverable_input());
    assert_eq!(
        post_widened,
        (
            AtRestCipherDisposition::SettledPostEffectFailure,
            AtRestCipherDisposition::AmbiguousInFlightFailure
        )
    );
    assert!(!post_widened.0.admits_recoverable_input());
    assert!(!post_widened.1.admits_recoverable_input());
    for (live, expected_kind, expected_widened) in live_cases {
        assert_eq!(live.kind(), expected_kind);
        assert_eq!(live.into_refusal_detail(), expected_widened);
    }
} // narrowed_dispositions_and_live_refusal_details_widen_infallibly

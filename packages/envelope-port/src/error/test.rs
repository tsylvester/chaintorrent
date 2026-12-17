//! Unit tests for closed identifier spellings, boundary text and `u8` wire-code admissions, [`EnvelopeDisposition`] single-use recovery classification, and canonical closed-set total ordering.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::credential_forms::CredentialProductFormDescriptor;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::InternalAdmissionReturn;
use super::{
    EnvelopeCauseKind, EnvelopeDisposition, EnvelopeErrorDomain, EnvelopeErrorValidationFailure,
    EnvelopeRefusalKind, EnvelopeSlotFormDescriptor, EnvelopeSlotFormKind,
    EnvelopeSlotFormMismatch, EnvelopeWrapCoinsSlotForm,
};

/// Verifies canonical spelling bijection, distinctness, `try_from_name`, and `TryFrom<&str>` across an owned closed identifier's `ALL` slice.
fn assert_closed_name_bijection<T>(
    all: &[T],
    expected_spellings: &[&str],
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> InternalAdmissionReturn<T>,
    label: &str,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = EnvelopeErrorValidationFailure>,
{
    assert_eq!(all.len(), expected_spellings.len(), "{label}: ALL length");
    for (index, (&variant, &expected)) in all.iter().zip(expected_spellings.iter()).enumerate() {
        let actual_name = name_fn(variant);
        assert_eq!(actual_name, expected, "{label}[{index}] spelling");
        assert_eq!(
            try_from_name_fn(expected),
            Ok(variant),
            "{label}[{index}] try_from_name"
        );
        assert_eq!(
            T::try_from(expected),
            Ok(variant),
            "{label}[{index}] TryFrom<&str>"
        );
        for (other_idx, &other_variant) in all.iter().enumerate() {
            if other_idx != index {
                assert_ne!(
                    actual_name,
                    name_fn(other_variant),
                    "{label}[{index}] vs [{other_idx}] distinct spelling"
                );
            }
        }
    }
}

/// Covers: CR-04@v2, IW-05@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every owned closed identifier maps each variant in ALL to its distinct canonical snake-case spelling and admits that spelling via try_from_name and TryFrom<&str>.
/// Arrange: independent canonical spelling arrays for EnvelopeErrorDomain, EnvelopeDisposition, EnvelopeCauseKind, EnvelopeRefusalKind, and EnvelopeSlotFormKind.
/// Act: evaluate name(), try_from_name(), and TryFrom<&str> across every variant in ALL for each of the five closed identifiers.
/// Assert: every variant's name() equals its independent literal, spellings are pairwise distinct within each ALL, and both admission entrypoints return Ok(variant).
#[test]
fn closed_identifiers_expose_distinct_canonical_spellings_and_admit_known_names() {
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "cause_kind",
        "refusal_kind",
        "slot_form_kind",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let cause_kind_names = ["member_source", "family_refusal"];
    let refusal_kind_names = [
        "receipt_form_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
    ];
    let slot_form_kind_names = [
        "secret",
        "single_use",
        "commit_mode",
        "compatibility_suite_id",
        "principal_id",
        "parameter_set_digest",
        "handshake_key_commitment",
        "pq_key_commitment",
        "credential_product",
        "envelope_public_key",
        "envelope_secret_key",
        "pop_statement",
        "envelope_product",
        "wrap_coins",
    ];

    // Act
    // Assert
    assert_closed_name_bijection(
        &EnvelopeErrorDomain::ALL,
        &domain_names,
        EnvelopeErrorDomain::name,
        EnvelopeErrorDomain::try_from_name,
        "EnvelopeErrorDomain",
    );
    assert_closed_name_bijection(
        &EnvelopeDisposition::ALL,
        &disposition_names,
        EnvelopeDisposition::name,
        EnvelopeDisposition::try_from_name,
        "EnvelopeDisposition",
    );
    assert_closed_name_bijection(
        &EnvelopeCauseKind::ALL,
        &cause_kind_names,
        EnvelopeCauseKind::name,
        EnvelopeCauseKind::try_from_name,
        "EnvelopeCauseKind",
    );
    assert_closed_name_bijection(
        &EnvelopeRefusalKind::ALL,
        &refusal_kind_names,
        EnvelopeRefusalKind::name,
        EnvelopeRefusalKind::try_from_name,
        "EnvelopeRefusalKind",
    );
    assert_closed_name_bijection(
        &EnvelopeSlotFormKind::ALL,
        &slot_form_kind_names,
        EnvelopeSlotFormKind::name,
        EnvelopeSlotFormKind::try_from_name,
        "EnvelopeSlotFormKind",
    );
} // closed_identifiers_expose_distinct_canonical_spellings_and_admit_known_names

/// Verifies boundary text refusal across `try_from_name` and `TryFrom<&str>`.
fn assert_unknown_name_refused<T>(
    try_from_name_fn: fn(&str) -> InternalAdmissionReturn<T>,
    domain: EnvelopeErrorDomain,
    candidates: &[&str],
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = EnvelopeErrorValidationFailure>,
{
    for &candidate in candidates {
        let expected = Err(EnvelopeErrorValidationFailure::UnknownIdentifierName {
            domain,
            unrecognized_name: candidate.to_owned(),
        });
        assert_eq!(try_from_name_fn(candidate), expected);
        assert_eq!(T::try_from(candidate), expected);
    }
}

/// Covers: CR-04@v2, IW-05@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> fail closed with UnknownIdentifierName carrying the target EnvelopeErrorDomain and unrecognized text when no variant in ALL matches.
/// Arrange: unrecognized boundary strings (empty strings, uppercase spellings, whitespace-padded spellings, and unknown names) across all five closed identifiers.
/// Act: evaluate try_from_name and TryFrom<&str> over each invalid boundary string.
/// Assert: every call returns Err(EnvelopeErrorValidationFailure::UnknownIdentifierName { domain, unrecognized_name }).
#[test]
fn closed_identifiers_refuse_unknown_boundary_names_with_typed_domain_failures() {
    // Arrange
    let bad_names = [
        "",
        "unknown",
        "VALUE_REFUSAL",
        " value_refusal ",
        "mock_disposition",
    ];

    // Act
    // Assert
    assert_unknown_name_refused(
        EnvelopeErrorDomain::try_from_name,
        EnvelopeErrorDomain::Domain,
        &bad_names,
    );
    assert_unknown_name_refused(
        EnvelopeDisposition::try_from_name,
        EnvelopeErrorDomain::Disposition,
        &bad_names,
    );
    assert_unknown_name_refused(
        EnvelopeCauseKind::try_from_name,
        EnvelopeErrorDomain::CauseKind,
        &bad_names,
    );
    assert_unknown_name_refused(
        EnvelopeRefusalKind::try_from_name,
        EnvelopeErrorDomain::RefusalKind,
        &bad_names,
    );
    assert_unknown_name_refused(
        EnvelopeSlotFormKind::try_from_name,
        EnvelopeErrorDomain::SlotFormKind,
        &bad_names,
    );
} // closed_identifiers_refuse_unknown_boundary_names_with_typed_domain_failures

/// Verifies wire-code bijection (`1..=N`) and out-of-range refusals (`0`, `N + 1`, `u8::MAX`).
fn assert_wire_code_bijection_and_refusals<T>(
    all: &[T],
    expected_codes: &[u8],
    code_fn: fn(T) -> u8,
    try_from_code_fn: fn(u8) -> InternalAdmissionReturn<T>,
    domain: EnvelopeErrorDomain,
    invalid_codes: &[u8],
) where
    T: Copy + Eq + std::fmt::Debug + TryFrom<u8, Error = EnvelopeErrorValidationFailure>,
{
    assert_eq!(all.len(), expected_codes.len());
    for (&variant, &expected_code) in all.iter().zip(expected_codes.iter()) {
        assert_ne!(expected_code, 0_u8);
        assert_eq!(code_fn(variant), expected_code);
        assert_eq!(try_from_code_fn(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    for &bad_code in invalid_codes {
        let expected_err = Err(EnvelopeErrorValidationFailure::UnknownWireCode {
            domain,
            wire_code: bad_code,
        });
        assert_eq!(try_from_code_fn(bad_code), expected_err);
        assert_eq!(T::try_from(bad_code), expected_err);
    }
}

/// Covers: CR-04@v2, IW-05@v2, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every owned closed identifier assigns distinct nonzero 1..=N u8 wire codes, admits known codes via try_from_wire_code and TryFrom<u8>, and refuses 0_u8 and out-of-range codes with UnknownWireCode.
/// Arrange: independent expected nonzero wire-code slices and out-of-bounds [0_u8, N + 1, u8::MAX] probes across all five closed identifiers.
/// Act: evaluate wire_code(), try_from_wire_code(), and TryFrom<u8> across valid and invalid codes for all five closed identifiers.
/// Assert: all valid codes match 1_u8..=N_u8 and round-trip to Ok(variant); 0_u8 and out-of-range codes return Err(EnvelopeErrorValidationFailure::UnknownWireCode { domain, wire_code }).
#[test]
fn closed_identifiers_expose_nonzero_wire_codes_and_refuse_zero_or_out_of_range_codes() {
    // Arrange
    let codes_5 = [1_u8, 2, 3, 4, 5];
    let codes_4 = [1_u8, 2, 3, 4];
    let codes_2 = [1_u8, 2];
    let codes_6 = [1_u8, 2, 3, 4, 5, 6];
    let codes_14 = [1_u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

    // Act
    // Assert
    assert_wire_code_bijection_and_refusals(
        &EnvelopeErrorDomain::ALL,
        &codes_5,
        EnvelopeErrorDomain::wire_code,
        EnvelopeErrorDomain::try_from_wire_code,
        EnvelopeErrorDomain::Domain,
        &[0, 6, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeDisposition::ALL,
        &codes_4,
        EnvelopeDisposition::wire_code,
        EnvelopeDisposition::try_from_wire_code,
        EnvelopeErrorDomain::Disposition,
        &[0, 5, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeCauseKind::ALL,
        &codes_2,
        EnvelopeCauseKind::wire_code,
        EnvelopeCauseKind::try_from_wire_code,
        EnvelopeErrorDomain::CauseKind,
        &[0, 3, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeRefusalKind::ALL,
        &codes_6,
        EnvelopeRefusalKind::wire_code,
        EnvelopeRefusalKind::try_from_wire_code,
        EnvelopeErrorDomain::RefusalKind,
        &[0, 7, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeSlotFormKind::ALL,
        &codes_14,
        EnvelopeSlotFormKind::wire_code,
        EnvelopeSlotFormKind::try_from_wire_code,
        EnvelopeErrorDomain::SlotFormKind,
        &[0, 15, u8::MAX],
    );
} // closed_identifiers_expose_nonzero_wire_codes_and_refuse_zero_or_out_of_range_codes

/// Covers: CR-04@v2, IW-05@v2, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: admits_unconsumed_single_use_recovery returns true solely for ValueRefusal and PreEffectFailure and returns false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: table of all four EnvelopeDisposition variants paired with their expected recovery eligibility booleans.
/// Act: evaluate admits_unconsumed_single_use_recovery on each variant.
/// Assert: ValueRefusal and PreEffectFailure return true; SettledPostEffectFailure and AmbiguousInFlightFailure return false.
#[test]
fn envelope_disposition_classifies_pre_effect_and_post_effect_single_use_recovery() {
    // Arrange
    let cases = [
        (
            "BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY:ValueRefusal",
            EnvelopeDisposition::ValueRefusal,
            true,
        ),
        (
            "BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY:PreEffectFailure",
            EnvelopeDisposition::PreEffectFailure,
            true,
        ),
        (
            "BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY:SettledPostEffectFailure",
            EnvelopeDisposition::SettledPostEffectFailure,
            false,
        ),
        (
            "BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY:AmbiguousInFlightFailure",
            EnvelopeDisposition::AmbiguousInFlightFailure,
            false,
        ),
    ];

    // Act
    // Assert
    for (case_name, disposition, expected) in cases {
        assert_eq!(
            disposition.admits_unconsumed_single_use_recovery(),
            expected,
            "{case_name}"
        );
    }
} // envelope_disposition_classifies_pre_effect_and_post_effect_single_use_recovery

/// Verifies that `ALL` is strictly ascending under `Ord` and `wire_code` and that collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
fn assert_canonical_all_order<T>(all: &[T], code_fn: fn(T) -> u8, label: &str)
where
    T: Copy + Ord + std::fmt::Debug,
{
    for pair in all.windows(2) {
        if let [left, right] = pair {
            assert!(left < right, "{label}: {left:?} < {right:?}");
            assert!(
                code_fn(*left) < code_fn(*right),
                "{label} wire_code: {left:?} < {right:?}"
            );
        }
    }
    let ordered_set: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = ordered_set.into_iter().collect();
    assert_eq!(collected.as_slice(), all, "{label}: BTreeSet round-trip");
}

/// Verifies that a slice of parameterized closed-set variants is strictly ascending under `Ord` and that collecting its reversal into `BTreeSet` reproduces canonical order.
fn assert_parameterized_closed_set_order<T>(expected_ascending: &[T], label: &str)
where
    T: Copy + Ord + std::fmt::Debug,
{
    for pair in expected_ascending.windows(2) {
        if let [left, right] = pair {
            assert!(left < right, "{label}: {left:?} < {right:?}");
        }
    }
    let ordered_set: BTreeSet<T> = expected_ascending.iter().rev().copied().collect();
    let collected: Vec<T> = ordered_set.into_iter().collect();
    assert_eq!(
        collected.as_slice(),
        expected_ascending,
        "{label}: BTreeSet round-trip"
    );
}

/// Covers: CR-04@v2, IW-05@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: derived Ord orders every owned closed set in ascending ALL and wire_code order (and variant-then-field order on EnvelopeSlotFormDescriptor, EnvelopeWrapCoinsSlotForm, and EnvelopeSlotFormMismatch), and collecting reversed slices into BTreeSet reproduces canonical order.
/// Arrange: ALL slices of the five closed identifiers, ordered variant sample arrays for EnvelopeSlotFormDescriptor (14 variants), EnvelopeWrapCoinsSlotForm (3 variants), and EnvelopeSlotFormMismatch (14 variants), and intra-variant descriptor pairs differing only in inner field values.
/// Act: verify strict pairwise Ord and wire_code ascent and reversed BTreeSet collection across all eight closed-set types, plus intra-variant field ordering on EnvelopeSlotFormDescriptor, EnvelopeWrapCoinsSlotForm, and EnvelopeSlotFormMismatch.
/// Assert: every ALL slice ascends strictly under Ord and wire_code, every parameterized variant sample array ascends strictly under Ord, reversed BTreeSet collection reproduces each slice, and intra-variant descriptor pairs order by their inner descriptor field.
#[test]
fn closed_sets_and_slot_form_descriptors_satisfy_canonical_total_ordering() {
    // Arrange
    let secret_small = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 32,
    };
    let secret_large = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let single_use_small = SingleUseFormDescriptor::Unscoped {
        secret_form: secret_small,
    };
    let single_use_large = SingleUseFormDescriptor::Unscoped {
        secret_form: secret_large,
    };
    let descriptor_variants_in_order = [
        EnvelopeSlotFormDescriptor::Secret(secret_small),
        EnvelopeSlotFormDescriptor::SingleUse(single_use_small),
        EnvelopeSlotFormDescriptor::CommitMode(SingleUseCommitMode::DurableStoreCustody),
        EnvelopeSlotFormDescriptor::CompatibilitySuiteId(
            CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        ),
        EnvelopeSlotFormDescriptor::PrincipalId(PrincipalIdFormDescriptor::EvmBytes20),
        EnvelopeSlotFormDescriptor::ParameterSetDigest(
            ParameterSetDigestFormDescriptor::CanonicalBytes64,
        ),
        EnvelopeSlotFormDescriptor::HandshakeKeyCommitment(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ),
        EnvelopeSlotFormDescriptor::PqKeyCommitment(
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ),
        EnvelopeSlotFormDescriptor::CredentialProduct(
            CredentialProductFormDescriptor::C12MpCat5Asset,
        ),
        EnvelopeSlotFormDescriptor::EnvelopePublicKey(
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        EnvelopeSlotFormDescriptor::EnvelopeSecretKey(
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        EnvelopeSlotFormDescriptor::PopStatement(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        EnvelopeSlotFormDescriptor::EnvelopeProduct(
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        ),
        EnvelopeSlotFormDescriptor::WrapCoins(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
    ];
    let wrap_coins_slot_forms_in_order = [
        EnvelopeWrapCoinsSlotForm::WrapCoins(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        EnvelopeWrapCoinsSlotForm::SingleUse(single_use_small),
        EnvelopeWrapCoinsSlotForm::CommitMode(SingleUseCommitMode::DurableStoreCustody),
    ];
    let slot_mismatches_in_order = [
        EnvelopeSlotFormMismatch::KeyGenerationSeed(secret_small),
        EnvelopeSlotFormMismatch::CompatibilitySuite(
            CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        ),
        EnvelopeSlotFormMismatch::RecipientPrincipal(PrincipalIdFormDescriptor::EvmBytes20),
        EnvelopeSlotFormMismatch::SignerKeyCommitment(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ),
        EnvelopeSlotFormMismatch::RootPqAnchor(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        EnvelopeSlotFormMismatch::ReaderPqAnchor(
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        ),
        EnvelopeSlotFormMismatch::RecipientPublicKey(
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        EnvelopeSlotFormMismatch::RecipientSecretKey(
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        EnvelopeSlotFormMismatch::PopStatement(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        EnvelopeSlotFormMismatch::ParameterSetDigest(
            ParameterSetDigestFormDescriptor::CanonicalBytes64,
        ),
        EnvelopeSlotFormMismatch::CredentialPayload(
            CredentialProductFormDescriptor::C12MpCat5Asset,
        ),
        EnvelopeSlotFormMismatch::PairwiseSecretsPayload(secret_small),
        EnvelopeSlotFormMismatch::WrapCoins(EnvelopeWrapCoinsSlotForm::WrapCoins(
            WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        )),
        EnvelopeSlotFormMismatch::WrappedEnvelope(
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        ),
    ];

    // Act
    // Assert
    assert_canonical_all_order(
        &EnvelopeErrorDomain::ALL,
        EnvelopeErrorDomain::wire_code,
        "EnvelopeErrorDomain",
    );
    assert_canonical_all_order(
        &EnvelopeDisposition::ALL,
        EnvelopeDisposition::wire_code,
        "EnvelopeDisposition",
    );
    assert_canonical_all_order(
        &EnvelopeCauseKind::ALL,
        EnvelopeCauseKind::wire_code,
        "EnvelopeCauseKind",
    );
    assert_canonical_all_order(
        &EnvelopeRefusalKind::ALL,
        EnvelopeRefusalKind::wire_code,
        "EnvelopeRefusalKind",
    );
    assert_canonical_all_order(
        &EnvelopeSlotFormKind::ALL,
        EnvelopeSlotFormKind::wire_code,
        "EnvelopeSlotFormKind",
    );
    assert_parameterized_closed_set_order(
        &descriptor_variants_in_order,
        "EnvelopeSlotFormDescriptor",
    );
    assert_parameterized_closed_set_order(
        &wrap_coins_slot_forms_in_order,
        "EnvelopeWrapCoinsSlotForm",
    );
    assert_parameterized_closed_set_order(&slot_mismatches_in_order, "EnvelopeSlotFormMismatch");
    assert!(
        EnvelopeSlotFormDescriptor::Secret(secret_small)
            < EnvelopeSlotFormDescriptor::Secret(secret_large)
    );
    assert!(
        EnvelopeSlotFormDescriptor::PrincipalId(PrincipalIdFormDescriptor::EvmBytes20)
            < EnvelopeSlotFormDescriptor::PrincipalId(PrincipalIdFormDescriptor::ProtocolBytes64)
    );
    assert!(
        EnvelopeWrapCoinsSlotForm::WrapCoins(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe)
            < EnvelopeWrapCoinsSlotForm::WrapCoins(
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
            )
    );
    assert!(
        EnvelopeWrapCoinsSlotForm::SingleUse(single_use_small)
            < EnvelopeWrapCoinsSlotForm::SingleUse(single_use_large)
    );
    assert!(
        EnvelopeWrapCoinsSlotForm::CommitMode(SingleUseCommitMode::DurableStoreCustody)
            < EnvelopeWrapCoinsSlotForm::CommitMode(SingleUseCommitMode::OutputEmission)
    );
    assert!(
        EnvelopeSlotFormMismatch::KeyGenerationSeed(secret_small)
            < EnvelopeSlotFormMismatch::KeyGenerationSeed(secret_large)
    );
    assert!(
        EnvelopeSlotFormMismatch::RecipientPrincipal(PrincipalIdFormDescriptor::EvmBytes20)
            < EnvelopeSlotFormMismatch::RecipientPrincipal(
                PrincipalIdFormDescriptor::ProtocolBytes64
            )
    );
    assert!(
        EnvelopeSlotFormMismatch::WrapCoins(EnvelopeWrapCoinsSlotForm::WrapCoins(
            WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        )) < EnvelopeSlotFormMismatch::WrapCoins(EnvelopeWrapCoinsSlotForm::SingleUse(
            single_use_small,
        ))
    );
} // closed_sets_and_slot_form_descriptors_satisfy_canonical_total_ordering

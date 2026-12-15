//! Unit tests for closed identifier spellings, boundary text and `u8` wire-code admissions, and `Q17g` `PairwiseHpkeKemId` IANA code points.

#![allow(clippy::expect_used)]

use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, HPKE_KEM_ID_ML_KEM_1024, HPKE_KEM_ID_MLKEM1024_P384,
};

use super::interface_declaration_and_error::InternalAdmissionReturn;
use super::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeCrossSlotRelation,
    EnvelopeDeclarationDomain, EnvelopeDeclarationError, EnvelopeEffectPosture,
    EnvelopeFinalityMode, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation,
    EnvelopeOutputSlot, PairwiseHpkeKemId, PairwiseSyncedSecretsFormDescriptor,
};

fn assert_closed_name_bijection<T>(
    all: &[T],
    expected_spellings: &[&str],
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> InternalAdmissionReturn<T>,
    label: &str,
) where
    T: Copy + Eq + std::fmt::Debug + for<'a> TryFrom<&'a str, Error = EnvelopeDeclarationError>,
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

/// Covers: CR-04, LC-08, IW-05, S32, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: every owned closed identifier and PairwiseSyncedSecretsFormDescriptor maps each variant in ALL to its distinct canonical snake-case spelling and admits that spelling via try_from_name and TryFrom<&str>.
/// Arrange: independent canonical spelling arrays for all 12 closed identifier and form-descriptor types.
/// Act: evaluate name(), try_from_name(), and TryFrom<&str> across every variant in ALL for each of the 12 types.
/// Assert: every variant's name() equals its independent literal, spellings are pairwise distinct within each ALL, and both admission entrypoints return Ok(variant).
#[test]
fn closed_identifiers_expose_distinct_canonical_spellings_and_admit_known_names() {
    // Arrange
    let domain_names = [
        "domain",
        "member_identifier",
        "channel_role",
        "pairwise_kem_id",
        "operation",
        "input_slot",
        "output_slot",
        "cross_slot_relation",
        "effect_posture",
        "finality_mode",
        "crash_repetition",
        "synced_secrets_form",
    ];
    let member_names = [
        "mlwe_cat5",
        "mlwe_cat3",
        "ml_kem_1024",
        "ml_kem_1024_p384",
        "dual_mlwe_elgamal_bls12_381",
        "elgamal_bls12_381_arkworks",
        "elgamal_bls12_381_halo2curves",
        "elgamal_bn254_arkworks",
        "elgamal_bn254_halo2curves",
    ];
    let role_names = ["recipient_delivery", "pairwise_device_pairing"];
    let kem_names = ["ml_kem_1024", "ml_kem_1024_p384"];
    let op_names = ["generate_keys", "verify_pop", "wrap", "unwrap"];
    let input_slot_names = [
        "key_generation_seed",
        "compatibility_suite",
        "recipient_principal",
        "signer_key_commitment",
        "root_pq_anchor",
        "reader_pq_anchor",
        "recipient_public_key",
        "recipient_secret_key",
        "pop_statement",
        "parameter_set_digest",
        "credential_payload",
        "pairwise_secrets_payload",
        "wrap_coins",
        "wrapped_envelope",
    ];
    let output_slot_names = [
        "generated_public_key",
        "generated_secret_key",
        "registration_pop",
        "verified_pop_binding",
        "wrapped_envelope",
        "wrap_coins_commit_scope",
        "decrypted_credential",
        "synced_envelope_secrets",
    ];
    let relation_names = [
        "public_key_matches_member_algebra",
        "secret_key_matches_member_algebra",
        "pop_matches_public_key_and_commitments",
        "chain_forms_matches_principal_and_handshake",
        "pairwise_anchors_require_initial_ml_dsa_87",
        "credential_matches_envelope_algebra",
        "wrap_coins_matches_envelope_and_commit_mode",
        "pairwise_secrets_require_recipient_envelope_material",
        "unwrap_output_inherits_envelope_form",
    ];
    let effect_names = ["stateless_in_process", "irreversible"];
    let finality_names = ["compensable", "resumable", "terminal"];
    let crash_names = ["deterministic_replay_safe", "single_use_wrap_coins_guarded"];
    let synced_names = ["pairwise_synced_recipient_envelope_secrets"];

    // Act
    // Assert
    assert_closed_name_bijection(
        &EnvelopeDeclarationDomain::ALL,
        &domain_names,
        EnvelopeDeclarationDomain::name,
        EnvelopeDeclarationDomain::try_from_name,
        "EnvelopeDeclarationDomain",
    );
    assert_closed_name_bijection(
        &EnvelopeIdentifier::ALL,
        &member_names,
        EnvelopeIdentifier::name,
        EnvelopeIdentifier::try_from_name,
        "EnvelopeIdentifier",
    );
    assert_closed_name_bijection(
        &EnvelopeChannelRole::ALL,
        &role_names,
        EnvelopeChannelRole::name,
        EnvelopeChannelRole::try_from_name,
        "EnvelopeChannelRole",
    );
    assert_closed_name_bijection(
        &PairwiseHpkeKemId::ALL,
        &kem_names,
        PairwiseHpkeKemId::name,
        PairwiseHpkeKemId::try_from_name,
        "PairwiseHpkeKemId",
    );
    assert_closed_name_bijection(
        &EnvelopeOperation::ALL,
        &op_names,
        EnvelopeOperation::name,
        EnvelopeOperation::try_from_name,
        "EnvelopeOperation",
    );
    assert_closed_name_bijection(
        &EnvelopeInputSlot::ALL,
        &input_slot_names,
        EnvelopeInputSlot::name,
        EnvelopeInputSlot::try_from_name,
        "EnvelopeInputSlot",
    );
    assert_closed_name_bijection(
        &EnvelopeOutputSlot::ALL,
        &output_slot_names,
        EnvelopeOutputSlot::name,
        EnvelopeOutputSlot::try_from_name,
        "EnvelopeOutputSlot",
    );
    assert_closed_name_bijection(
        &EnvelopeCrossSlotRelation::ALL,
        &relation_names,
        EnvelopeCrossSlotRelation::name,
        EnvelopeCrossSlotRelation::try_from_name,
        "EnvelopeCrossSlotRelation",
    );
    assert_closed_name_bijection(
        &EnvelopeEffectPosture::ALL,
        &effect_names,
        EnvelopeEffectPosture::name,
        EnvelopeEffectPosture::try_from_name,
        "EnvelopeEffectPosture",
    );
    assert_closed_name_bijection(
        &EnvelopeFinalityMode::ALL,
        &finality_names,
        EnvelopeFinalityMode::name,
        EnvelopeFinalityMode::try_from_name,
        "EnvelopeFinalityMode",
    );
    assert_closed_name_bijection(
        &EnvelopeCrashRepetitionPolicy::ALL,
        &crash_names,
        EnvelopeCrashRepetitionPolicy::name,
        EnvelopeCrashRepetitionPolicy::try_from_name,
        "EnvelopeCrashRepetitionPolicy",
    );
    assert_closed_name_bijection(
        &PairwiseSyncedSecretsFormDescriptor::ALL,
        &synced_names,
        PairwiseSyncedSecretsFormDescriptor::name,
        PairwiseSyncedSecretsFormDescriptor::try_from_name,
        "PairwiseSyncedSecretsFormDescriptor",
    );
} // closed_identifiers_expose_distinct_canonical_spellings_and_admit_known_names

fn assert_unknown_name_refused<T>(
    try_from_name_fn: fn(&str) -> InternalAdmissionReturn<T>,
    domain: EnvelopeDeclarationDomain,
    candidates: &[&str],
) where
    T: Copy + Eq + std::fmt::Debug + for<'a> TryFrom<&'a str, Error = EnvelopeDeclarationError>,
{
    for &candidate in candidates {
        let expected = Err(EnvelopeDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: candidate.to_owned(),
        });
        assert_eq!(try_from_name_fn(candidate), expected);
        assert_eq!(T::try_from(candidate), expected);
    }
}

/// Covers: CR-04, IW-05, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> fail closed with UnknownIdentifierName carrying the target EnvelopeDeclarationDomain and unrecognized text when no variant in ALL matches.
/// Arrange: unrecognized boundary strings (empty strings, categoryless lattice names, uppercase/whitespace names, and unmapped member names) across all 12 closed identifier and form-descriptor types.
/// Act: evaluate try_from_name and TryFrom<&str> over each invalid boundary string.
/// Assert: every call returns Err(EnvelopeDeclarationError::UnknownIdentifierName { domain, unrecognized_name }).
#[test]
fn closed_identifiers_refuse_unknown_boundary_names_with_typed_domain_errors() {
    // Arrange
    let bad_member_names = ["", "mlwe", "MLWE_CAT5", "ml_kem_768", "mock_envelope"];
    let bad_generic_names = ["", "unknown", " MlweCat5 "];

    // Act
    // Assert
    assert_unknown_name_refused(
        EnvelopeDeclarationDomain::try_from_name,
        EnvelopeDeclarationDomain::Domain,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        EnvelopeIdentifier::try_from_name,
        EnvelopeDeclarationDomain::MemberIdentifier,
        &bad_member_names,
    );
    assert_unknown_name_refused(
        EnvelopeChannelRole::try_from_name,
        EnvelopeDeclarationDomain::ChannelRole,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        PairwiseHpkeKemId::try_from_name,
        EnvelopeDeclarationDomain::PairwiseKemId,
        &["", "x25519_hkdf_sha256", "ml_kem_768"],
    );
    assert_unknown_name_refused(
        EnvelopeOperation::try_from_name,
        EnvelopeDeclarationDomain::Operation,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        EnvelopeInputSlot::try_from_name,
        EnvelopeDeclarationDomain::InputSlot,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        EnvelopeOutputSlot::try_from_name,
        EnvelopeDeclarationDomain::OutputSlot,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        EnvelopeCrossSlotRelation::try_from_name,
        EnvelopeDeclarationDomain::CrossSlotRelation,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        EnvelopeEffectPosture::try_from_name,
        EnvelopeDeclarationDomain::EffectPosture,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        EnvelopeFinalityMode::try_from_name,
        EnvelopeDeclarationDomain::FinalityMode,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        EnvelopeCrashRepetitionPolicy::try_from_name,
        EnvelopeDeclarationDomain::CrashRepetition,
        &bad_generic_names,
    );
    assert_unknown_name_refused(
        PairwiseSyncedSecretsFormDescriptor::try_from_name,
        EnvelopeDeclarationDomain::SyncedSecretsForm,
        &bad_generic_names,
    );
} // closed_identifiers_refuse_unknown_boundary_names_with_typed_domain_errors

fn assert_wire_code_bijection_and_refusals<T>(
    all: &[T],
    expected_codes: &[u8],
    code_fn: fn(T) -> u8,
    try_from_code_fn: fn(u8) -> InternalAdmissionReturn<T>,
    domain: EnvelopeDeclarationDomain,
    invalid_codes: &[u8],
) where
    T: Copy + Eq + std::fmt::Debug + TryFrom<u8, Error = EnvelopeDeclarationError>,
{
    assert_eq!(all.len(), expected_codes.len());
    for (&variant, &expected_code) in all.iter().zip(expected_codes.iter()) {
        assert_ne!(expected_code, 0_u8);
        assert_eq!(code_fn(variant), expected_code);
        assert_eq!(try_from_code_fn(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    for &bad_code in invalid_codes {
        let expected_err = Err(EnvelopeDeclarationError::UnknownWireCode {
            domain,
            wire_code: bad_code,
        });
        assert_eq!(try_from_code_fn(bad_code), expected_err);
        assert_eq!(T::try_from(bad_code), expected_err);
    }
}

/// Covers: CR-04, LC-08, IW-05, S32, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every owned closed identifier and PairwiseSyncedSecretsFormDescriptor assigns distinct nonzero 1..=N u8 wire codes, admits known codes, and refuses 0_u8 and out-of-range codes with UnknownWireCode.
/// Arrange: independent expected nonzero wire-code arrays and out-of-bounds [0_u8, N + 1, u8::MAX] probes across all 12 closed types.
/// Act: evaluate wire_code(), try_from_wire_code(), and TryFrom<u8> across valid and invalid codes for all 12 closed types.
/// Assert: all valid codes match 1_u8..=N_u8 and round-trip to Ok(variant); 0_u8 and out-of-range codes return Err(EnvelopeDeclarationError::UnknownWireCode { domain, wire_code }).
#[test]
fn closed_identifiers_expose_nonzero_wire_codes_and_refuse_zero_or_out_of_range_codes() {
    // Arrange
    let codes_12 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let codes_9 = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    let codes_14 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    let codes_8 = [1, 2, 3, 4, 5, 6, 7, 8];

    // Act
    // Assert
    assert_wire_code_bijection_and_refusals(
        &EnvelopeDeclarationDomain::ALL,
        &codes_12,
        EnvelopeDeclarationDomain::wire_code,
        EnvelopeDeclarationDomain::try_from_wire_code,
        EnvelopeDeclarationDomain::Domain,
        &[0, 13, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeIdentifier::ALL,
        &codes_9,
        EnvelopeIdentifier::wire_code,
        EnvelopeIdentifier::try_from_wire_code,
        EnvelopeDeclarationDomain::MemberIdentifier,
        &[0, 10, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeChannelRole::ALL,
        &[1, 2],
        EnvelopeChannelRole::wire_code,
        EnvelopeChannelRole::try_from_wire_code,
        EnvelopeDeclarationDomain::ChannelRole,
        &[0, 3, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &PairwiseHpkeKemId::ALL,
        &[1, 2],
        PairwiseHpkeKemId::wire_code,
        PairwiseHpkeKemId::try_from_wire_code,
        EnvelopeDeclarationDomain::PairwiseKemId,
        &[0, 3, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeOperation::ALL,
        &[1, 2, 3, 4],
        EnvelopeOperation::wire_code,
        EnvelopeOperation::try_from_wire_code,
        EnvelopeDeclarationDomain::Operation,
        &[0, 5, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeInputSlot::ALL,
        &codes_14,
        EnvelopeInputSlot::wire_code,
        EnvelopeInputSlot::try_from_wire_code,
        EnvelopeDeclarationDomain::InputSlot,
        &[0, 15, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeOutputSlot::ALL,
        &codes_8,
        EnvelopeOutputSlot::wire_code,
        EnvelopeOutputSlot::try_from_wire_code,
        EnvelopeDeclarationDomain::OutputSlot,
        &[0, 9, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeCrossSlotRelation::ALL,
        &codes_9,
        EnvelopeCrossSlotRelation::wire_code,
        EnvelopeCrossSlotRelation::try_from_wire_code,
        EnvelopeDeclarationDomain::CrossSlotRelation,
        &[0, 10, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeEffectPosture::ALL,
        &[1, 2],
        EnvelopeEffectPosture::wire_code,
        EnvelopeEffectPosture::try_from_wire_code,
        EnvelopeDeclarationDomain::EffectPosture,
        &[0, 3, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeFinalityMode::ALL,
        &[1, 2, 3],
        EnvelopeFinalityMode::wire_code,
        EnvelopeFinalityMode::try_from_wire_code,
        EnvelopeDeclarationDomain::FinalityMode,
        &[0, 4, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &EnvelopeCrashRepetitionPolicy::ALL,
        &[1, 2],
        EnvelopeCrashRepetitionPolicy::wire_code,
        EnvelopeCrashRepetitionPolicy::try_from_wire_code,
        EnvelopeDeclarationDomain::CrashRepetition,
        &[0, 3, u8::MAX],
    );
    assert_wire_code_bijection_and_refusals(
        &PairwiseSyncedSecretsFormDescriptor::ALL,
        &[1],
        PairwiseSyncedSecretsFormDescriptor::wire_code,
        PairwiseSyncedSecretsFormDescriptor::try_from_wire_code,
        EnvelopeDeclarationDomain::SyncedSecretsForm,
        &[0, 2, u8::MAX],
    );
} // closed_identifiers_expose_nonzero_wire_codes_and_refuse_zero_or_out_of_range_codes

/// Covers: IW-05, BRANCH-PAIRWISE-HPKE-KEM-CODE-PROJECTION, BRANCH-PAIRWISE-HPKE-KEM-ADMIT-KNOWN-IANA-ID, BRANCH-PAIRWISE-HPKE-KEM-REFUSE-UNKNOWN-IANA-ID
/// Contract: PairwiseHpkeKemId projects PureMlKem1024 and HybridMlKem1024P384 to (0x0042, MlKem1024Pairwise) and (0x0051, MlKem1024P384Pairwise), admits 0x0042 and 0x0051, and refuses all other u16 IANA HPKE KEM IDs.
/// Arrange: PureMlKem1024, HybridMlKem1024P384, valid IANA KEM IDs [0x0042, 0x0051], and unadmitted u16 IDs [0, 0x0010, 0x0020, 0x0041, u16::MAX].
/// Act: evaluate iana_kem_id(), envelope_algebra(), try_from_iana_kem_id(), and TryFrom<u16>.
/// Assert: PureMlKem1024 projects (0x0042, MlKem1024Pairwise) and HybridMlKem1024P384 projects (0x0051, MlKem1024P384Pairwise); valid IDs round-trip to PureMlKem1024 and HybridMlKem1024P384 via try_from_iana_kem_id and TryFrom<u16>; unadmitted IDs return Err(UnknownHpkeKemId { iana_kem_id }).
#[test]
fn pairwise_hpke_kem_id_projects_and_admits_iana_code_points_and_refuses_unknown_codes() {
    // Arrange
    let pure_kem = PairwiseHpkeKemId::PureMlKem1024;
    let hybrid_kem = PairwiseHpkeKemId::HybridMlKem1024P384;
    let unadmitted_ids = [0_u16, 0x0010_u16, 0x0020_u16, 0x0041_u16, u16::MAX];

    // Act
    let pure_admitted = PairwiseHpkeKemId::try_from_iana_kem_id(HPKE_KEM_ID_ML_KEM_1024);
    let hybrid_admitted = PairwiseHpkeKemId::try_from(HPKE_KEM_ID_MLKEM1024_P384);

    // Assert
    assert_eq!(pure_kem.iana_kem_id(), 0x0042_u16);
    assert_eq!(
        pure_kem.envelope_algebra(),
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
    );
    assert_eq!(hybrid_kem.iana_kem_id(), 0x0051_u16);
    assert_eq!(
        hybrid_kem.envelope_algebra(),
        EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
    );
    assert_eq!(pure_admitted, Ok(PairwiseHpkeKemId::PureMlKem1024));
    assert_eq!(
        PairwiseHpkeKemId::try_from(HPKE_KEM_ID_ML_KEM_1024),
        Ok(PairwiseHpkeKemId::PureMlKem1024)
    );
    assert_eq!(hybrid_admitted, Ok(PairwiseHpkeKemId::HybridMlKem1024P384));
    assert_eq!(
        PairwiseHpkeKemId::try_from_iana_kem_id(HPKE_KEM_ID_MLKEM1024_P384),
        Ok(PairwiseHpkeKemId::HybridMlKem1024P384)
    );
    for bad_id in unadmitted_ids {
        let expected = Err(EnvelopeDeclarationError::UnknownHpkeKemId {
            iana_kem_id: bad_id,
        });
        assert_eq!(PairwiseHpkeKemId::try_from_iana_kem_id(bad_id), expected);
        assert_eq!(PairwiseHpkeKemId::try_from(bad_id), expected);
    }
} // pairwise_hpke_kem_id_projects_and_admits_iana_code_points_and_refuses_unknown_codes

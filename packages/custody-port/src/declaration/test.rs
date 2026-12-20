//! Unit tests proving closed-set ordering and boundary admissions across all 24 wire-coded identifiers in [`super`].

use std::collections::BTreeSet;

use super::interface::{
    CompensableRefusalTiming, CustodyBlobVersion, CustodyCrashRepetitionBehavior,
    CustodyCrossSlotRelation, CustodyDeclarationDomain, CustodyDeclarationError,
    CustodyDerivationBranch, CustodyFinalityMode, CustodyIdentifier, CustodyInheritedProperty,
    CustodyInputSlot, CustodyKdfProfile, CustodyOperationKind, CustodyOutputSlot,
    CustodyRecordKind, CustodyRecoveryMode, CustodyUserPresenceMode, DeviceAdmissionCapability,
    DeviceRole, ExpectedWireIdentifierSpec, IdentifierNameAdmissionFn, IdentifierNameOfFn,
    IdentifierWireAdmissionFn, IdentifierWireCodeOfFn, IssuanceCustodyOrigin,
    MultiDeviceCustodyMode, ReaderCustodyRecordKind, ReaderDerivationBranch,
    RecipientEnvelopeAlgebra, WrappingKeyProtectionKind,
};

pub(super) fn assert_strictly_ascending_unit_set<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{:?} must sort before {:?}",
            pair[0],
            pair[1]
        );
    }
    let ordered: Vec<T> = BTreeSet::from_iter(all.iter().copied())
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_wire_coded_identifier<T>(
    all: &[T],
    expected_specs: &[ExpectedWireIdentifierSpec],
    domain: CustodyDeclarationDomain,
    name_of: IdentifierNameOfFn<T>,
    wire_of: IdentifierWireCodeOfFn<T>,
    from_name: IdentifierNameAdmissionFn<T>,
    from_wire: IdentifierWireAdmissionFn<T>,
) where
    T: Copy
        + Eq
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = CustodyDeclarationError>
        + TryFrom<u8, Error = CustodyDeclarationError>,
{
    assert_strictly_ascending_unit_set(all);
    for pair in all.windows(2) {
        assert!(wire_of(pair[0]) < wire_of(pair[1]));
    }
    assert_eq!(all.len(), expected_specs.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (variant, expected) in all.iter().copied().zip(expected_specs.iter().copied()) {
        assert_eq!(name_of(variant), expected.name);
        assert_eq!(wire_of(variant), expected.wire_code);
        assert_ne!(expected.wire_code, 0_u8);
        assert!(seen_names.insert(expected.name));
        assert!(seen_codes.insert(expected.wire_code));
        assert_eq!(from_name(expected.name), Ok(variant));
        assert_eq!(T::try_from(expected.name), Ok(variant));
        assert_eq!(from_wire(expected.wire_code), Ok(variant));
        assert_eq!(T::try_from(expected.wire_code), Ok(variant));
    }
    let unknown = "read-delegate";
    assert_eq!(
        from_name(unknown),
        Err(CustodyDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        T::try_from(unknown),
        Err(CustodyDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: unknown.to_owned(),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(CustodyDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(CustodyDeclarationError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

macro_rules! check_id {
    ($ty:ident, $domain:expr, &[ $( ($name:literal, $code:literal $(,)?) ),+ $(,)? ]) => {
        assert_wire_coded_identifier(
            &$ty::ALL,
            &[ $( ExpectedWireIdentifierSpec { name: $name, wire_code: $code } ),+ ],
            $domain,
            $ty::name,
            $ty::wire_code,
            $ty::try_from_name,
            $ty::try_from_wire_code,
        );
    };
}

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all 24 wire-coded unit closed sets expose strictly ascending ALL and nonzero wire_code order, distinct snake-case spellings, round-tripping boundary admissions, and fail-closed refusals on unknown names and 0/out-of-range wire codes.
/// Arrange: expected (name, wire_code) tables across all 24 wire-coded unit closed-set enums.
/// Act: evaluate ALL, name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and unknown inputs.
/// Assert: every variant round-trips and sorts identically to BTreeSet order while unknown names and codes return UnknownIdentifierName and UnknownWireCode under the target domain.
#[test]
fn wire_coded_identifiers_enforce_ascending_order_and_boundary_admissions() {
    // Arrange & Act & Assert
    check_id!(
        CustodyDeclarationDomain,
        CustodyDeclarationDomain::Domain,
        &[
            ("domain", 1_u8),
            ("identifier", 2_u8),
            ("device_role", 3_u8),
            ("blob_version", 4_u8),
            ("record_kind", 5_u8),
            ("reader_record_kind", 6_u8),
            ("wrapping_key_protection", 7_u8),
            ("kdf_profile", 8_u8),
            ("derivation_branch", 9_u8),
            ("reader_branch", 10_u8),
            ("recipient_algebra", 11_u8),
            ("issuance_origin", 12_u8),
            ("multi_device_mode", 13_u8),
            ("device_admission", 14_u8),
            ("recovery_mode", 15_u8),
            ("user_presence", 16_u8),
            ("finality_mode", 17_u8),
            ("refusal_timing", 18_u8),
            ("crash_repetition", 19_u8),
            ("operation_kind", 20_u8),
            ("input_slot", 21_u8),
            ("output_slot", 22_u8),
            ("inherited_property", 23_u8),
            ("cross_slot_relation", 24_u8),
            ("principal_id_form", 25_u8),
            ("signing_scheme", 26_u8),
            ("handshake_commitment_form", 27_u8),
            ("upgrade_verification_suite", 28_u8),
        ]
    );
    check_id!(
        CustodyIdentifier,
        CustodyDeclarationDomain::Identifier,
        &[("keyring", 1_u8)]
    );
    check_id!(
        DeviceRole,
        CustodyDeclarationDomain::DeviceRole,
        &[("root", 1_u8), ("reader", 2_u8)]
    );
    check_id!(
        CustodyBlobVersion,
        CustodyDeclarationDomain::BlobVersion,
        &[("v1", 1_u8)]
    );
    check_id!(
        CustodyRecordKind,
        CustodyDeclarationDomain::RecordKind,
        &[
            ("holder_seed", 1_u8),
            ("root_identity_signing_key", 2_u8),
            ("root_pq_anchor_key", 3_u8),
            ("publisher_derivation_seed", 4_u8),
            ("erased_rz_issuance_secret", 5_u8),
            ("device_ml_dsa_87_signer_key", 6_u8),
            ("recipient_envelope_secret", 7_u8),
            ("entitlement_envelope_record", 8_u8),
        ]
    );
    check_id!(
        ReaderCustodyRecordKind,
        CustodyDeclarationDomain::ReaderRecordKind,
        &[
            ("device_ml_dsa_87_signer", 1_u8),
            ("recipient_envelope_secret", 2_u8),
            ("entitlement_envelope", 3_u8),
        ]
    );
    check_id!(
        WrappingKeyProtectionKind,
        CustodyDeclarationDomain::WrappingKeyProtection,
        &[
            ("os_native_keystore", 1_u8),
            ("hardware_security_module", 2_u8),
        ]
    );
    check_id!(
        CustodyKdfProfile,
        CustodyDeclarationDomain::KdfProfile,
        &[("kmac256_sp800_185", 1_u8), ("blake3_keyed", 2_u8)]
    );
    check_id!(
        CustodyDerivationBranch,
        CustodyDeclarationDomain::DerivationBranch,
        &[
            ("control_authority", 1_u8),
            ("envelope_secrets", 2_u8),
            ("publisher_issuance", 3_u8),
            ("direct_wrap", 4_u8),
        ]
    );
    check_id!(
        ReaderDerivationBranch,
        CustodyDeclarationDomain::ReaderBranch,
        &[("envelope_secrets", 1_u8), ("direct_wrap", 2_u8)]
    );
    check_id!(
        RecipientEnvelopeAlgebra,
        CustodyDeclarationDomain::RecipientAlgebra,
        &[
            ("module_lwe_cat5", 1_u8),
            ("elgamal_bls12_381", 2_u8),
            ("elgamal_bn254", 3_u8),
            ("dual_module_lwe_bls12_381", 4_u8),
            ("module_lwe_cat3", 5_u8),
        ]
    );
    check_id!(
        IssuanceCustodyOrigin,
        CustodyDeclarationDomain::IssuanceOrigin,
        &[
            ("publisher_seed_derived", 1_u8),
            ("random_escrow_custodian", 2_u8),
        ]
    );
    check_id!(
        MultiDeviceCustodyMode,
        CustodyDeclarationDomain::MultiDeviceMode,
        &[
            ("single_root_only", 1_u8),
            ("account_registry_paired_readers", 2_u8),
        ]
    );
    check_id!(
        DeviceAdmissionCapability,
        CustodyDeclarationDomain::DeviceAdmission,
        &[
            ("disabled", 1_u8),
            ("account_signer_and_role_delegation", 2_u8),
        ]
    );
    check_id!(
        CustodyRecoveryMode,
        CustodyDeclarationDomain::RecoveryMode,
        &[("preserve_bindings", 1_u8), ("explicit_rotation", 2_u8)]
    );
    check_id!(
        CustodyUserPresenceMode,
        CustodyDeclarationDomain::UserPresence,
        &[
            ("interactive_daemon_confirmation", 1_u8),
            ("keystore_and_daemon_prompt", 2_u8),
        ]
    );
    check_id!(
        CustodyFinalityMode,
        CustodyDeclarationDomain::FinalityMode,
        &[("compensable", 1_u8), ("resumable", 2_u8)]
    );
    check_id!(
        CompensableRefusalTiming,
        CustodyDeclarationDomain::RefusalTiming,
        &[
            ("pre_effect_only", 1_u8),
            ("may_follow_provisional_effect", 2_u8),
        ]
    );
    check_id!(
        CustodyCrashRepetitionBehavior,
        CustodyDeclarationDomain::CrashRepetition,
        &[
            ("deduplicated_by_key_and_blob_identity", 1_u8),
            ("may_repeat_requires_plan_admission", 2_u8),
        ]
    );
    check_id!(
        CustodyOperationKind,
        CustodyDeclarationDomain::OperationKind,
        &[
            ("provision_root_authority", 1_u8),
            ("provision_device_and_envelope_secrets", 2_u8),
            ("store_erased_rz_issuance_secret", 3_u8),
            ("persist_entitlement_envelope", 4_u8),
            ("verify_and_stage_in_place_upgrade", 5_u8),
            ("finalize_verified_upgrade", 6_u8),
            ("recover_root_from_holder_seed", 7_u8),
            ("purge_revoked_device_custody", 8_u8),
            ("read_custodied_material", 9_u8),
        ]
    );
    check_id!(
        CustodyInputSlot,
        CustodyDeclarationDomain::InputSlot,
        &[
            ("holder_seed_material", 1_u8),
            ("signing_secret_material", 2_u8),
            ("recipient_envelope_secret", 3_u8),
            ("erased_rz_issuance_secret", 4_u8),
            ("entitlement_envelope", 5_u8),
            ("on_chain_binding_expectation", 6_u8),
            ("blob_header", 7_u8),
        ]
    );
    check_id!(
        CustodyOutputSlot,
        CustodyDeclarationDomain::OutputSlot,
        &[
            ("blob_header", 1_u8),
            ("handshake_commitment", 2_u8),
            ("pq_anchor_commitment", 3_u8),
            ("recipient_envelope_public_key", 4_u8),
            ("custodied_material_view", 5_u8),
            ("upgrade_or_lifecycle_receipt", 6_u8),
        ]
    );
    check_id!(
        CustodyInheritedProperty,
        CustodyDeclarationDomain::InheritedProperty,
        &[
            ("device_role", 1_u8),
            ("blob_version", 2_u8),
            ("principal_id_form", 3_u8),
            ("handshake_commitment_form", 4_u8),
            ("pq_anchor_commitment_form", 5_u8),
            ("recipient_envelope_algebra", 6_u8),
            ("credential_suite", 7_u8),
            ("entitlement_record_forms", 8_u8),
        ]
    );
    check_id!(
        CustodyCrossSlotRelation,
        CustodyDeclarationDomain::CrossSlotRelation,
        &[
            ("role_admits_record_and_derivation_branch", 1_u8),
            ("signing_scheme_admitted_by_handshake_commitment_form", 2_u8),
            ("issuance_secret_matches_parameter_set_digest_suite", 3_u8),
            (
                "held_envelope_suites_covered_by_recipient_envelope_algebras",
                4_u8,
            ),
            (
                "explicit_rotation_recovery_requires_rotation_guarded_ml_dsa_87",
                5_u8,
            ),
        ]
    );
} // wire_coded_identifiers_enforce_ascending_order_and_boundary_admissions

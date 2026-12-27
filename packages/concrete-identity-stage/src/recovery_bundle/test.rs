//! Unit tests covering closed-set `Ord`/`ALL`/spelling/wire-code admission, validated records, and secret-free diagnostics in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::error::RecoveryBundleRefusal;
use crate::settings::Argon2idPresetIdentifier;

use super::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleConstructorParams, HOLDER_SEED_BYTES,
    PassphraseStrengthAdvisory, RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES,
    RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES, RECOVERY_BUNDLE_NONCE_BYTES,
    RECOVERY_BUNDLE_PROVENANCE_CONTEXT, RECOVERY_BUNDLE_SALT_BYTES, RecoveryBundleAadHeader,
    RecoveryBundleAadHeaderConstructorParams, RecoveryBundleAadHeaderOverrides,
    RecoveryBundleBindingStatus, RecoveryBundleCipherProfile, RecoveryBundleKdfParams,
    RecoveryBundleKdfParamsField, RecoveryBundleKdfProfile, RecoveryBundlePqProvenance,
    RecoveryBundlePqProvenanceConstructorParams, RecoveryBundleProvenanceField,
    RecoveryBundleProvenanceStatus, RecoveryBundleSecretMaterial,
    RecoveryBundleSecretMaterialOverrides, RecoveryBundleTopLevelField, RecoveryBundleV2SeamKind,
    RecoveryBundleVersion, RecoveryPassphraseGenerationKind, RecoveryUnlockSecret,
    build_publisher_derivation_seed_wrapper, build_recovery_bundle_aad_header,
    build_recovery_bundle_secret_material,
};

fn assert_closed_set_order_and_codes<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    code_of: fn(T) -> u8,
) {
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    let codes: Vec<u8> = all.iter().map(|&v| code_of(v)).collect();
    assert!(codes.iter().all(|&c| c > 0_u8));
    assert!(codes.windows(2).all(|pair| pair[0] < pair[1]));
    let reversed: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = reversed.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: IW-05, XA-01, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: Every closed recovery-bundle identifier enum declares ALL in strictly ascending derived Ord and nonzero u8 wire_code order matching BTreeSet iteration.
/// Arrange: ALL slices of all 11 closed identifier enums in recovery_bundle.
/// Act: check adjacent Ord pairs, nonzero ascending wire_code values, and reverse-inserted BTreeSet order.
/// Assert: all 11 closed enums have strictly ascending ALL and wire_code orders matching BTreeSet.
#[test]
fn closed_identifiers_have_strictly_ascending_ord_and_nonzero_wire_codes() {
    // Arrange
    let versions = RecoveryBundleVersion::ALL;
    let kdf_profiles = RecoveryBundleKdfProfile::ALL;
    let cipher_profiles = RecoveryBundleCipherProfile::ALL;
    let binding_statuses = RecoveryBundleBindingStatus::ALL;
    let top_fields = RecoveryBundleTopLevelField::ALL;
    let kdf_fields = RecoveryBundleKdfParamsField::ALL;
    let prov_fields = RecoveryBundleProvenanceField::ALL;
    let gen_kinds = RecoveryPassphraseGenerationKind::ALL;
    let advisories = PassphraseStrengthAdvisory::ALL;
    let prov_statuses = RecoveryBundleProvenanceStatus::ALL;
    let v2_seams = RecoveryBundleV2SeamKind::ALL;

    // Act
    assert_closed_set_order_and_codes(&versions, RecoveryBundleVersion::wire_code);
    assert_closed_set_order_and_codes(&kdf_profiles, RecoveryBundleKdfProfile::wire_code);
    assert_closed_set_order_and_codes(&cipher_profiles, RecoveryBundleCipherProfile::wire_code);
    assert_closed_set_order_and_codes(&binding_statuses, RecoveryBundleBindingStatus::wire_code);
    assert_closed_set_order_and_codes(&top_fields, RecoveryBundleTopLevelField::wire_code);
    assert_closed_set_order_and_codes(&kdf_fields, RecoveryBundleKdfParamsField::wire_code);
    assert_closed_set_order_and_codes(&prov_fields, RecoveryBundleProvenanceField::wire_code);
    assert_closed_set_order_and_codes(&gen_kinds, RecoveryPassphraseGenerationKind::wire_code);
    assert_closed_set_order_and_codes(&advisories, PassphraseStrengthAdvisory::wire_code);
    assert_closed_set_order_and_codes(&prov_statuses, RecoveryBundleProvenanceStatus::wire_code);
    assert_closed_set_order_and_codes(&v2_seams, RecoveryBundleV2SeamKind::wire_code);

    // Assert
    assert_eq!(versions.len(), 1);
    assert_eq!(kdf_profiles.len(), 2);
    assert_eq!(cipher_profiles.len(), 1);
    assert_eq!(binding_statuses.len(), 2);
    assert_eq!(top_fields.len(), 19);
    assert_eq!(kdf_fields.len(), 6);
    assert_eq!(prov_fields.len(), 4);
    assert_eq!(gen_kinds.len(), 3);
    assert_eq!(advisories.len(), 2);
    assert_eq!(prov_statuses.len(), 2);
    assert_eq!(v2_seams.len(), 3);
} // closed_identifiers_have_strictly_ascending_ord_and_nonzero_wire_codes

/// Covers: IW-05, XA-01, X33, BRANCH-BUNDLE-IDENTIFIER-SPELLING-AND-ADMIT
/// Contract: Every closed recovery-bundle identifier round-trips its distinct lowercase snake-case name() through try_from_name and TryFrom<&str>, and refuses unknown spellings with the exact RecoveryBundleRefusal variant.
/// Arrange: ALL variants of all 11 closed identifier enums plus unknown spelling "unknown_spelling".
/// Act: round-trip every known variant and evaluate try_from_name on "unknown_spelling" for every enum.
/// Assert: all known spellings are unique and round-trip identically, while unknown spellings return UnsupportedBundleVersion, UnsupportedKdfProfile, UnknownJsonField, or InvalidAadOrCiphertextFraming.
#[test]
fn closed_identifiers_round_trip_spellings_and_refuse_unknown_fail_closed() {
    // Arrange
    let unknown = "unknown_spelling";

    // Act
    let bad_ver = RecoveryBundleVersion::try_from_name(unknown);
    let bad_kdf = RecoveryBundleKdfProfile::try_from_name(unknown);
    let bad_cipher = RecoveryBundleCipherProfile::try_from_name(unknown);
    let bad_binding = RecoveryBundleBindingStatus::try_from_name(unknown);
    let bad_top = RecoveryBundleTopLevelField::try_from_name(unknown);
    let bad_kdf_f = RecoveryBundleKdfParamsField::try_from_name(unknown);
    let bad_prov_f = RecoveryBundleProvenanceField::try_from_name(unknown);
    let bad_gen = RecoveryPassphraseGenerationKind::try_from_name(unknown);
    let bad_adv = PassphraseStrengthAdvisory::try_from_name(unknown);
    let bad_prov_s = RecoveryBundleProvenanceStatus::try_from_name(unknown);
    let bad_v2 = RecoveryBundleV2SeamKind::try_from_name(unknown);

    // Assert
    for v in RecoveryBundleVersion::ALL {
        assert_eq!(RecoveryBundleVersion::try_from_name(v.name()), Ok(v));
        assert_eq!(RecoveryBundleVersion::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleKdfProfile::ALL {
        assert_eq!(RecoveryBundleKdfProfile::try_from_name(v.name()), Ok(v));
        assert_eq!(RecoveryBundleKdfProfile::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleCipherProfile::ALL {
        assert_eq!(RecoveryBundleCipherProfile::try_from_name(v.name()), Ok(v));
        assert_eq!(RecoveryBundleCipherProfile::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleBindingStatus::ALL {
        assert_eq!(RecoveryBundleBindingStatus::try_from_name(v.name()), Ok(v));
        assert_eq!(RecoveryBundleBindingStatus::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleTopLevelField::ALL {
        assert_eq!(RecoveryBundleTopLevelField::try_from_name(v.name()), Ok(v));
        assert_eq!(RecoveryBundleTopLevelField::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleKdfParamsField::ALL {
        assert_eq!(RecoveryBundleKdfParamsField::try_from_name(v.name()), Ok(v));
        assert_eq!(RecoveryBundleKdfParamsField::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleProvenanceField::ALL {
        assert_eq!(
            RecoveryBundleProvenanceField::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(RecoveryBundleProvenanceField::try_from(v.name()), Ok(v));
    }
    for v in RecoveryPassphraseGenerationKind::ALL {
        assert_eq!(
            RecoveryPassphraseGenerationKind::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(RecoveryPassphraseGenerationKind::try_from(v.name()), Ok(v));
    }
    for v in PassphraseStrengthAdvisory::ALL {
        assert_eq!(PassphraseStrengthAdvisory::try_from_name(v.name()), Ok(v));
        assert_eq!(PassphraseStrengthAdvisory::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleProvenanceStatus::ALL {
        assert_eq!(
            RecoveryBundleProvenanceStatus::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(RecoveryBundleProvenanceStatus::try_from(v.name()), Ok(v));
    }
    for v in RecoveryBundleV2SeamKind::ALL {
        assert_eq!(RecoveryBundleV2SeamKind::try_from_name(v.name()), Ok(v));
        assert_eq!(RecoveryBundleV2SeamKind::try_from(v.name()), Ok(v));
    }
    assert_eq!(
        bad_ver,
        Err(RecoveryBundleRefusal::UnsupportedBundleVersion {
            version_text: String::from(unknown),
        })
    );
    assert_eq!(
        bad_kdf,
        Err(RecoveryBundleRefusal::UnsupportedKdfProfile {
            profile_text: String::from(unknown),
        })
    );
    assert_eq!(
        bad_cipher,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        bad_binding,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        bad_top,
        Err(RecoveryBundleRefusal::UnknownJsonField {
            field_name: String::from(unknown),
        })
    );
    assert_eq!(
        bad_kdf_f,
        Err(RecoveryBundleRefusal::UnknownJsonField {
            field_name: String::from(unknown),
        })
    );
    assert_eq!(
        bad_prov_f,
        Err(RecoveryBundleRefusal::UnknownJsonField {
            field_name: String::from(unknown),
        })
    );
    assert_eq!(
        bad_gen,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        bad_adv,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        bad_prov_s,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        bad_v2,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
} // closed_identifiers_round_trip_spellings_and_refuse_unknown_fail_closed

/// Covers: IW-05, CR-07, X33, BRANCH-PARSE-INVALID-AAD-OR-CIPHERTEXT-FRAMING
/// Contract: Record constructors enforce non-zero salts, nonces, commitments, principals, valid CAIP-2 syntax, ML-DSA-87 provenance widths, and ciphertext lengths, while secret carriers render form-descriptor-only Debug and Display.
/// Arrange: invalid KDF salt, invalid provenance widths, invalid AAD header fields, invalid ciphertext width, and secret carriers holding sentinel bytes.
/// Act: invoke try_new on each record and format Debug/Display on RecoveryBundleSecretMaterial and RecoveryUnlockSecret.
/// Assert: all invalid records refuse with InvalidAadOrCiphertextFraming and Debug/Display omit sentinel secret bytes.
#[test]
fn validated_records_enforce_invariants_and_secret_carriers_omit_raw_bytes() {
    // Arrange
    let zero_salt = [0_u8; RECOVERY_BUNDLE_SALT_BYTES];
    let header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides::default());
    let sentinel_holder = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: HOLDER_SEED_BYTES,
        }),
        secret_bytes: Some(b"SENTINEL_HOLDER_SEED_NEVER_SHOWN".to_vec()),
    });
    let sentinel_pass = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 24,
        }),
        secret_bytes: Some(b"SENTINEL_PASSPHRASE_TEXT".to_vec()),
    });
    let secrets = build_recovery_bundle_secret_material(RecoveryBundleSecretMaterialOverrides {
        holder_seed: Some(sentinel_holder),
        publisher_derivation_seed: Some(Some(build_publisher_derivation_seed_wrapper(0x42_u8))),
    });
    let unlock = RecoveryUnlockSecret::Passphrase(sentinel_pass);

    // Act
    let r_zero_argon_salt = RecoveryBundleKdfParams::try_new_argon2id(
        Argon2idPresetIdentifier::LowRam19MiB.parameter_set(),
        zero_salt,
    );
    let r_zero_rk_salt = RecoveryBundleKdfParams::try_new_recovery_key(zero_salt);
    let r_bad_prov =
        RecoveryBundlePqProvenance::try_new(RecoveryBundlePqProvenanceConstructorParams {
            mldsa87_public_key: vec![0_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
            mldsa87_signature: vec![0x11_u8; ML_DSA_87_SIGNATURE_BYTES],
        });
    let r_valid_prov =
        RecoveryBundlePqProvenance::try_new(RecoveryBundlePqProvenanceConstructorParams {
            mldsa87_public_key: vec![0x22_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
            mldsa87_signature: vec![0x33_u8; ML_DSA_87_SIGNATURE_BYTES],
        });
    let r_bad_header = RecoveryBundleAadHeader::try_new(RecoveryBundleAadHeaderConstructorParams {
        bundle_version: RecoveryBundleVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        principal_id: vec![0x11_u8; 20],
        signing_scheme: SignatureSchemeId::Secp256k1,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        handshake_commitment: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
        pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        pq_anchor_commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
        caip2_chain_id: String::from("eip155:8453"),
        binding_status_at_backup: RecoveryBundleBindingStatus::BoundAtExport,
        has_publisher_derivation_seed: false,
        kdf_params: RecoveryBundleKdfParams::RecoveryKeyKmac256 {
            salt: [0x41_u8; RECOVERY_BUNDLE_SALT_BYTES],
        },
        cipher_profile: RecoveryBundleCipherProfile::Aes256GcmKmac256Cmt4V1,
        nonce: [0x51_u8; RECOVERY_BUNDLE_NONCE_BYTES],
        created_at_utc_secs: 1_750_000_000_u64,
    });
    let r_bad_bundle = AdmittedRecoveryBundle::try_new(AdmittedRecoveryBundleConstructorParams {
        header,
        key_commitment: [0x71_u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES],
        ciphertext: vec![0x61_u8; RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES.saturating_sub(1)],
        pq_provenance: None,
    });
    let secrets_debug = format!("{secrets:?}");
    let secrets_display = format!("{secrets}");
    let unlock_debug = format!("{unlock:?}");
    let unlock_display = format!("{unlock}");

    // Assert
    assert_eq!(
        r_zero_argon_salt,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        r_zero_rk_salt,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        r_bad_prov,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert!(r_valid_prov.is_ok());
    if let Ok(prov) = r_valid_prov {
        assert_eq!(prov.scheme(), SignatureSchemeId::MlDsa87);
        assert_eq!(prov.context(), RECOVERY_BUNDLE_PROVENANCE_CONTEXT);
    }
    assert_eq!(
        r_bad_header,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        r_bad_bundle,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert!(!secrets_debug.contains("SENTINEL_HOLDER_SEED"));
    assert!(!secrets_display.contains("SENTINEL_HOLDER_SEED"));
    assert!(secrets_debug.contains("HolderSeed"));
    assert!(!unlock_debug.contains("SENTINEL_PASSPHRASE"));
    assert!(!unlock_display.contains("SENTINEL_PASSPHRASE"));
    assert!(unlock_debug.contains("Passphrase"));
    let _type_check: fn(&RecoveryBundleSecretMaterial) -> String = |s| format!("{s}");
} // validated_records_enforce_invariants_and_secret_carriers_omit_raw_bytes

//! Seeded `proptest` valid and shrinking malformed generators for [`super`] (`XA-01`).

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::settings::{
    Argon2idParameterSet, Argon2idParameterSetConstructorParams, Argon2idPresetIdentifier,
    MAX_ARGON2ID_LANES, MAX_ARGON2ID_MEMORY_KIB, MAX_ARGON2ID_TIME_COST, MIN_ARGON2ID_LANES,
    MIN_ARGON2ID_MEMORY_KIB, MIN_ARGON2ID_TIME_COST,
};

use super::interface::{
    HOLDER_SEED_BYTES, MAX_RECOVERY_BUNDLE_JSON_BYTES,
    MalformedRecoveryBundleDecryptFramingStrategy, MalformedRecoveryBundleJsonStrategy,
    PUBLISHER_DERIVATION_SEED_BYTES, RECOVERY_BUNDLE_AEAD_KEY_BYTES,
    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES,
    RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES, RECOVERY_BUNDLE_NONCE_BYTES,
    RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1, RECOVERY_BUNDLE_SALT_BYTES, RecoveryBundleBindingStatus,
    RecoveryBundleCipherProfile, RecoveryBundleDecryptFramingRegressionCase,
    RecoveryBundleKdfParams, RecoveryBundleVersion, ValidRecoveryBundleJsonStrategy,
};
use super::mock::{
    AdmittedRecoveryBundleOverrides, RecoveryBundleAadHeaderOverrides,
    RecoveryBundlePqProvenanceOverrides, build_admitted_recovery_bundle,
    build_recovery_bundle_aad_header, build_recovery_bundle_pq_provenance,
};
use super::mock_regressions::encrypt_fixture_ciphertext;
use crate::error::RecoveryBundleRefusal;

fn non_zero_byte() -> impl Strategy<Value = u8> {
    1_u8..=u8::MAX
}

fn arb_valid_argon2_params() -> impl Strategy<Value = Argon2idParameterSet> {
    let min_extreme = Argon2idParameterSet::try_new(Argon2idParameterSetConstructorParams {
        memory_kib: MIN_ARGON2ID_MEMORY_KIB,
        time_cost: MIN_ARGON2ID_TIME_COST,
        lanes: MIN_ARGON2ID_LANES,
    })
    .unwrap_or_else(|_| Argon2idPresetIdentifier::LowRam19MiB.parameter_set());
    let max_lanes_extreme = Argon2idParameterSet::try_new(Argon2idParameterSetConstructorParams {
        memory_kib: MAX_ARGON2ID_MEMORY_KIB,
        time_cost: 4,
        lanes: MAX_ARGON2ID_LANES,
    })
    .unwrap_or_else(|_| Argon2idPresetIdentifier::HighAssurance256MiB.parameter_set());
    let max_time_extreme = Argon2idParameterSet::try_new(Argon2idParameterSetConstructorParams {
        memory_kib: MIN_ARGON2ID_MEMORY_KIB,
        time_cost: MAX_ARGON2ID_TIME_COST,
        lanes: 2,
    })
    .unwrap_or_else(|_| Argon2idPresetIdentifier::LowRam19MiB.parameter_set());

    prop_oneof![
        Just(Argon2idPresetIdentifier::Standard64MiB.parameter_set()),
        Just(Argon2idPresetIdentifier::LowRam19MiB.parameter_set()),
        Just(Argon2idPresetIdentifier::HighAssurance256MiB.parameter_set()),
        Just(min_extreme),
        Just(max_lanes_extreme),
        Just(max_time_extreme),
    ]
}

fn arb_valid_kdf_params() -> impl Strategy<Value = RecoveryBundleKdfParams> {
    prop_oneof![
        (arb_valid_argon2_params(), non_zero_byte()).prop_map(|(params, b)| {
            RecoveryBundleKdfParams::Argon2id {
                params,
                salt: [b; RECOVERY_BUNDLE_SALT_BYTES],
            }
        }),
        non_zero_byte().prop_map(|b| RecoveryBundleKdfParams::RecoveryKeyKmac256 {
            salt: [b; RECOVERY_BUNDLE_SALT_BYTES],
        }),
    ]
}

/// Multi-sample seeded `proptest` generator emitting valid canonical `.ctrecovery.json` `v1` byte documents (`XA-01`).
pub fn arb_valid_recovery_bundle_json() -> ValidRecoveryBundleJsonStrategy {
    let principal_strat = prop_oneof![
        non_zero_byte().prop_map(|b| (
            PrincipalIdFormDescriptor::EvmBytes20,
            vec![b; EVM_PRINCIPAL_ID_BYTES],
            String::from("eip155:8453"),
        )),
        non_zero_byte().prop_map(|b| (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            vec![b; BYTES64_IDENTIFIER_BYTES],
            String::from("chainpq:1"),
        )),
    ];
    let status_strat = prop_oneof![
        Just(RecoveryBundleBindingStatus::UnboundAtExport),
        Just(RecoveryBundleBindingStatus::BoundAtExport),
    ];
    let prov_strat = prop_oneof![
        Just(None),
        (non_zero_byte(), non_zero_byte()).prop_map(|(pk_b, sig_b)| {
            Some(build_recovery_bundle_pq_provenance(
                RecoveryBundlePqProvenanceOverrides {
                    mldsa87_public_key: Some(vec![pk_b; ML_DSA_87_PUBLIC_KEY_BYTES]),
                    mldsa87_signature: Some(vec![sig_b; ML_DSA_87_SIGNATURE_BYTES]),
                },
            ))
        }),
    ];
    let scheme_strat = prop_oneof![
        Just((
            SignatureSchemeId::MlDsa87,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        )),
        Just((
            SignatureSchemeId::Ed25519,
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        )),
    ];

    (
        principal_strat,
        scheme_strat,
        status_strat,
        any::<bool>(),
        arb_valid_kdf_params(),
        non_zero_byte(),
        non_zero_byte(),
        1_u64..=2_000_000_000_u64,
        prov_strat,
    )
        .prop_map(
            |(
                (principal_id_form, principal_id, caip2_chain_id),
                (signing_scheme, handshake_commitment_form),
                binding_status_at_backup,
                has_publisher_derivation_seed,
                kdf_params,
                nonce_byte,
                commit_byte,
                created_at_utc_secs,
                pq_provenance,
            )| {
                let header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
                    bundle_version: Some(RecoveryBundleVersion::V1),
                    principal_id_form: Some(principal_id_form),
                    principal_id: Some(principal_id),
                    signing_scheme: Some(signing_scheme),
                    handshake_commitment_form: Some(handshake_commitment_form),
                    handshake_commitment: Some([commit_byte; BYTES64_IDENTIFIER_BYTES]),
                    pq_anchor_commitment_form: Some(
                        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    ),
                    pq_anchor_commitment: Some([nonce_byte; BYTES64_IDENTIFIER_BYTES]),
                    caip2_chain_id: Some(caip2_chain_id),
                    binding_status_at_backup: Some(binding_status_at_backup),
                    has_publisher_derivation_seed: Some(has_publisher_derivation_seed),
                    kdf_params: Some(kdf_params),
                    cipher_profile: Some(RecoveryBundleCipherProfile::Aes256GcmKmac256Cmt4V1),
                    nonce: Some([nonce_byte; RECOVERY_BUNDLE_NONCE_BYTES]),
                    created_at_utc_secs: Some(created_at_utc_secs),
                });
                let ct_len = if has_publisher_derivation_seed {
                    RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
                } else {
                    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES
                };
                let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                    header: Some(header),
                    key_commitment: Some([commit_byte; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]),
                    ciphertext: Some(vec![commit_byte; ct_len]),
                    pq_provenance: Some(pq_provenance),
                });
                bundle.to_canonical_json_bytes().unwrap_or_default()
            },
        )
        .boxed()
}

fn mutate_valid_json_field(base: &[u8], key: &str, value: serde_json::Value) -> Vec<u8> {
    let Ok(mut doc) = serde_json::from_slice::<serde_json::Value>(base) else {
        return br#"{"bundle_version":"v99"}"#.to_vec();
    };
    if let Some(obj) = doc.as_object_mut() {
        obj.insert(key.to_owned(), value);
    }
    serde_json::to_vec(&doc).unwrap_or_else(|_| br#"{"bundle_version":"v99"}"#.to_vec())
}

/// Shrinking malformed-encoding `proptest` generator targeting `parse_and_admit_recovery_bundle_json` (`XA-01`).
pub fn arb_malformed_recovery_bundle_json() -> MalformedRecoveryBundleJsonStrategy {
    let base_valid = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default())
        .to_canonical_json_bytes()
        .unwrap_or_default();

    let oversized = Just(vec![b' '; MAX_RECOVERY_BUNDLE_JSON_BYTES.saturating_add(1)]);
    let invalid_utf8 = Just(vec![0xFF_u8, 0xFE_u8, 0x80_u8]);
    let deep_nesting = Just(br#"{"a":{"b":{"c":{"d":{"e":1}}}}}"#.to_vec());
    let dup_top = Just(br#"{"bundle_version":"v1","bundle_version":"v1"}"#.to_vec());
    let dup_kdf = Just(br#"{"kdf_params":{"salt":"aa","salt":"bb"}}"#.to_vec());
    let unknown_top = Just(mutate_valid_json_field(
        &base_valid,
        "unexpected_v2_field",
        serde_json::Value::Bool(true),
    ));
    let unsupported_ver = Just(mutate_valid_json_field(
        &base_valid,
        "bundle_version",
        serde_json::Value::String(String::from("v2")),
    ));
    let unsupported_kdf = Just(mutate_valid_json_field(
        &base_valid,
        "kdf_profile",
        serde_json::Value::String(String::from("scrypt_v1")),
    ));
    let bad_argon2_product = Just(mutate_valid_json_field(
        &base_valid,
        "kdf_params",
        serde_json::json!({
            "version": 19,
            "memory_kib": 262_144,
            "time_cost": 16,
            "lanes": 4,
            "salt": "41".repeat(32),
            "output_bytes": 32
        }),
    ));
    let bad_argon2_version = Just(mutate_valid_json_field(
        &base_valid,
        "kdf_params",
        serde_json::json!({
            "version": 16,
            "memory_kib": 65_536,
            "time_cost": 3,
            "lanes": 4,
            "salt": "41".repeat(32),
            "output_bytes": 32
        }),
    ));
    let zero_nonce = Just(mutate_valid_json_field(
        &base_valid,
        "nonce",
        serde_json::Value::String("00".repeat(RECOVERY_BUNDLE_NONCE_BYTES)),
    ));
    let wrong_ct_len = Just(mutate_valid_json_field(
        &base_valid,
        "ciphertext",
        serde_json::Value::String("ab".repeat(30)),
    ));
    let bad_prov_len = Just(mutate_valid_json_field(
        &base_valid,
        "pq_provenance",
        serde_json::json!({
            "scheme": "ml_dsa_87",
            "context": "chaintorrent.recovery-bundle.v1",
            "public_key": "aa".repeat(32),
            "signature": "bb".repeat(64)
        }),
    ));
    let zero_timestamp = Just(mutate_valid_json_field(
        &base_valid,
        "created_at_utc_secs",
        serde_json::Value::from(0_u64),
    ));

    prop_oneof![
        oversized,
        invalid_utf8,
        deep_nesting,
        dup_top,
        dup_kdf,
        unknown_top,
        unsupported_ver,
        unsupported_kdf,
        bad_argon2_product,
        bad_argon2_version,
        zero_nonce,
        wrong_ct_len,
        bad_prov_len,
        zero_timestamp,
    ]
    .boxed()
}

/// Shrinking malformed-framing `proptest` generator targeting `decrypt_recovery_bundle_framing` (`XA-01`, `CR-07`).
pub fn arb_malformed_recovery_bundle_decrypt_framing()
-> MalformedRecoveryBundleDecryptFramingStrategy {
    (non_zero_byte(), non_zero_byte(), any::<bool>(), 0_u8..=5_u8)
        .prop_map(|(key_byte, commit_byte, has_publisher, variant)| {
            let key_arr = [key_byte; RECOVERY_BUNDLE_AEAD_KEY_BYTES];
            let commitment = [commit_byte; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES];
            let header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
                has_publisher_derivation_seed: Some(has_publisher),
                ..RecoveryBundleAadHeaderOverrides::default()
            });

            match variant {
                0 => {
                    let mut wrong_commit = commitment;
                    if let Some(first) = wrong_commit.first_mut() {
                        *first ^= 0xFF_u8;
                    }
                    let mut plain = vec![RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1];
                    plain.extend_from_slice(&[0x33_u8; HOLDER_SEED_BYTES]);
                    if has_publisher {
                        plain.extend_from_slice(&[0x44_u8; PUBLISHER_DERIVATION_SEED_BYTES]);
                    }
                    let ct = encrypt_fixture_ciphertext(&header, &key_arr, &plain);
                    RecoveryBundleDecryptFramingRegressionCase {
                        case_name: String::from("prop_cmt4_mismatch"),
                        bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                            header: Some(header),
                            key_commitment: Some(commitment),
                            ciphertext: Some(ct),
                            pq_provenance: None,
                        }),
                        aead_key_bytes: key_arr.to_vec(),
                        expected_key_commitment: wrong_commit,
                        expected_refusal: RecoveryBundleRefusal::KeyCommitmentMismatch,
                    }
                }
                1 => {
                    let mut plain = vec![RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1];
                    plain.extend_from_slice(&[0x33_u8; HOLDER_SEED_BYTES]);
                    if has_publisher {
                        plain.extend_from_slice(&[0x44_u8; PUBLISHER_DERIVATION_SEED_BYTES]);
                    }
                    let mut ct = encrypt_fixture_ciphertext(&header, &key_arr, &plain);
                    if let Some(last) = ct.last_mut() {
                        *last ^= 0x80_u8;
                    }
                    RecoveryBundleDecryptFramingRegressionCase {
                        case_name: String::from("prop_gcm_tag_flip"),
                        bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                            header: Some(header),
                            key_commitment: Some(commitment),
                            ciphertext: Some(ct),
                            pq_provenance: None,
                        }),
                        aead_key_bytes: key_arr.to_vec(),
                        expected_key_commitment: commitment,
                        expected_refusal: RecoveryBundleRefusal::AeadAuthenticationFailed,
                    }
                }
                2 => {
                    let mut plain = vec![RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1];
                    plain.extend_from_slice(&[0x33_u8; HOLDER_SEED_BYTES]);
                    if has_publisher {
                        plain.extend_from_slice(&[0x44_u8; PUBLISHER_DERIVATION_SEED_BYTES]);
                    }
                    let ct = encrypt_fixture_ciphertext(&header, &key_arr, &plain);
                    let tampered_header =
                        build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
                            has_publisher_derivation_seed: Some(has_publisher),
                            created_at_utc_secs: Some(1_750_000_001_u64),
                            ..RecoveryBundleAadHeaderOverrides::default()
                        });
                    RecoveryBundleDecryptFramingRegressionCase {
                        case_name: String::from("prop_aad_tampered"),
                        bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                            header: Some(tampered_header),
                            key_commitment: Some(commitment),
                            ciphertext: Some(ct),
                            pq_provenance: None,
                        }),
                        aead_key_bytes: key_arr.to_vec(),
                        expected_key_commitment: commitment,
                        expected_refusal: RecoveryBundleRefusal::AeadAuthenticationFailed,
                    }
                }
                3 => {
                    let mut bad_ver = vec![0x09_u8];
                    bad_ver.extend_from_slice(&[0x33_u8; HOLDER_SEED_BYTES]);
                    if has_publisher {
                        bad_ver.extend_from_slice(&[0x44_u8; PUBLISHER_DERIVATION_SEED_BYTES]);
                    }
                    let ct = encrypt_fixture_ciphertext(&header, &key_arr, &bad_ver);
                    RecoveryBundleDecryptFramingRegressionCase {
                        case_name: String::from("prop_bad_plaintext_version"),
                        bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                            header: Some(header),
                            key_commitment: Some(commitment),
                            ciphertext: Some(ct),
                            pq_provenance: None,
                        }),
                        aead_key_bytes: key_arr.to_vec(),
                        expected_key_commitment: commitment,
                        expected_refusal: RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    }
                }
                4 => {
                    let mut zero_holder = vec![RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1];
                    zero_holder.extend_from_slice(&[0x00_u8; HOLDER_SEED_BYTES]);
                    if has_publisher {
                        zero_holder.extend_from_slice(&[0x44_u8; PUBLISHER_DERIVATION_SEED_BYTES]);
                    }
                    let ct = encrypt_fixture_ciphertext(&header, &key_arr, &zero_holder);
                    RecoveryBundleDecryptFramingRegressionCase {
                        case_name: String::from("prop_zero_holder_seed"),
                        bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                            header: Some(header),
                            key_commitment: Some(commitment),
                            ciphertext: Some(ct),
                            pq_provenance: None,
                        }),
                        aead_key_bytes: key_arr.to_vec(),
                        expected_key_commitment: commitment,
                        expected_refusal: RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    }
                }
                _ => {
                    let mut zero_pub = vec![RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1];
                    zero_pub.extend_from_slice(&[0x33_u8; HOLDER_SEED_BYTES]);
                    zero_pub.extend_from_slice(&[0x00_u8; PUBLISHER_DERIVATION_SEED_BYTES]);
                    let pub_header =
                        build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
                            has_publisher_derivation_seed: Some(true),
                            ..RecoveryBundleAadHeaderOverrides::default()
                        });
                    let ct = encrypt_fixture_ciphertext(&pub_header, &key_arr, &zero_pub);
                    RecoveryBundleDecryptFramingRegressionCase {
                        case_name: String::from("prop_zero_publisher_seed"),
                        bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                            header: Some(pub_header),
                            key_commitment: Some(commitment),
                            ciphertext: Some(ct),
                            pq_provenance: None,
                        }),
                        aead_key_bytes: key_arr.to_vec(),
                        expected_key_commitment: commitment,
                        expected_refusal: RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
                    }
                }
            }
        })
        .boxed()
}

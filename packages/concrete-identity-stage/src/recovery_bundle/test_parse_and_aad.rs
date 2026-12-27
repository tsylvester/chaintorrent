//! Unit tests covering `parse_and_admit_recovery_bundle_json`, `encode_canonical_bundle_aad`, and `to_canonical_json_bytes` in [`super`].

use std::iter::repeat_n;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::error::RecoveryBundleRefusal;

use super::{
    AdmittedRecoveryBundleOverrides, MAX_RECOVERY_BUNDLE_JSON_BYTES,
    MAX_RECOVERY_BUNDLE_JSON_DEPTH, MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT,
    RECOVERY_BUNDLE_AAD_DOMAIN_TAG, RECOVERY_BUNDLE_SALT_BYTES, RecoveryBundleAadHeaderOverrides,
    RecoveryBundleBindingStatus, RecoveryBundleKdfParams, RecoveryBundlePqProvenanceOverrides,
    build_admitted_recovery_bundle, build_recovery_bundle_aad_header,
    build_recovery_bundle_pq_provenance, encode_canonical_bundle_aad,
    parse_and_admit_recovery_bundle_json,
};

fn mutate_json(
    base: &[u8],
    f: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) -> Vec<u8> {
    let mut val =
        serde_json::from_slice::<serde_json::Value>(base).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = val.as_object_mut() {
        f(obj);
    }
    serde_json::to_vec(&val).unwrap_or_default()
}

/// Covers: XA-01, IW-05, BRANCH-PARSE-BYTES-EXCEED-MAXIMUM, BRANCH-PARSE-INVALID-UTF8, BRANCH-PARSE-DEPTH-EXCEEDED, BRANCH-PARSE-DUPLICATE-KEY, BRANCH-PARSE-MALFORMED-SYNTAX-OR-SHAPE
/// Contract: parse_and_admit_recovery_bundle_json enforces pre-parse byte ceiling, UTF-8, depth <= 4, duplicate-key refusal, key count <= 64, and syntax/shape checks fail-closed.
/// Arrange: oversized buffer, invalid UTF-8, depth-5 object, duplicate top-level and escaped keys, syntax error, non-object root, and 65-key object.
/// Act: invoke parse_and_admit_recovery_bundle_json on each untrusted buffer.
/// Assert: each malformed buffer returns its exact RecoveryBundleRefusal variant.
#[test]
fn parse_and_admit_enforces_preparse_ceilings_and_structural_limits() {
    // Arrange
    let oversized: Vec<u8> =
        repeat_n(b' ', MAX_RECOVERY_BUNDLE_JSON_BYTES.saturating_add(1)).collect();
    let bad_utf8 = vec![0xFF_u8, 0xFE_u8];
    let deep: Vec<u8> = repeat_n(b'{', 5).chain(repeat_n(b'}', 5)).collect();
    let dup_key = br#"{"bundle_version":"v1","bundle_version":"v1"}"#;
    let dup_escaped = br#"{"bundle_version":"v1","\u0062undle_version":"v1"}"#;
    let bad_syntax = br#"{"bundle_version":"v1""#;
    let non_obj = br#"[1,2,3]"#;
    let mut too_many = serde_json::Map::new();
    for idx in 0..=MAX_RECOVERY_BUNDLE_JSON_KEY_COUNT {
        too_many.insert(format!("k_{idx}"), serde_json::Value::from(1_u64));
    }
    let too_many_bytes =
        serde_json::to_vec(&serde_json::Value::Object(too_many)).unwrap_or_default();

    // Act
    let r_over = parse_and_admit_recovery_bundle_json(&oversized);
    let r_utf8 = parse_and_admit_recovery_bundle_json(&bad_utf8);
    let r_deep = parse_and_admit_recovery_bundle_json(&deep);
    let r_dup = parse_and_admit_recovery_bundle_json(dup_key);
    let r_dup_esc = parse_and_admit_recovery_bundle_json(dup_escaped);
    let r_syntax = parse_and_admit_recovery_bundle_json(bad_syntax);
    let r_non_obj = parse_and_admit_recovery_bundle_json(non_obj);
    let r_many = parse_and_admit_recovery_bundle_json(&too_many_bytes);

    // Assert
    assert_eq!(
        r_over,
        Err(RecoveryBundleRefusal::BytesExceedMaximum {
            actual_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES,
        })
    );
    assert_eq!(r_utf8, Err(RecoveryBundleRefusal::InvalidUtf8));
    assert_eq!(
        r_deep,
        Err(RecoveryBundleRefusal::JsonDepthExceedsMaximum {
            max_depth: MAX_RECOVERY_BUNDLE_JSON_DEPTH,
        })
    );
    assert_eq!(
        r_dup,
        Err(RecoveryBundleRefusal::DuplicateJsonKey {
            key: String::from("bundle_version"),
        })
    );
    assert_eq!(
        r_dup_esc,
        Err(RecoveryBundleRefusal::DuplicateJsonKey {
            key: String::from("bundle_version"),
        })
    );
    assert_eq!(r_syntax, Err(RecoveryBundleRefusal::MalformedSyntax));
    assert_eq!(r_non_obj, Err(RecoveryBundleRefusal::MalformedSyntax));
    assert_eq!(r_many, Err(RecoveryBundleRefusal::MalformedSyntax));
} // parse_and_admit_enforces_preparse_ceilings_and_structural_limits

/// Covers: XA-01, IW-05, NF-M13, BRANCH-PARSE-UNKNOWN-FIELD, BRANCH-PARSE-UNSUPPORTED-VERSION-OR-KDF-PROFILE, BRANCH-PARSE-ARGON2ID-BOUNDS-REFUSED, BRANCH-PARSE-INVALID-AAD-OR-CIPHERTEXT-FRAMING
/// Contract: parse_and_admit_recovery_bundle_json refuses unknown fields, unsupported versions/KDF profiles, out-of-bounds Argon2id parameters, and AAD/ciphertext/provenance framing defects.
/// Arrange: valid canonical v1 JSON mutated across unknown top-level/kdf_params/pq_provenance fields, v2 version, unknown KDF profile, Argon2id m*t overflow and wrong version, invalid CAIP-2, and bad ciphertext length.
/// Act: invoke parse_and_admit_recovery_bundle_json on each mutated JSON document.
/// Assert: every mutation fails closed with its exact RecoveryBundleRefusal variant.
#[test]
fn parse_and_admit_refuses_unknown_fields_version_kdf_and_framing_defects() {
    // Arrange
    let base = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default())
        .to_canonical_json_bytes()
        .unwrap_or_default();
    let unknown_top = mutate_json(&base, |m| {
        m.insert(String::from("extra_v2"), serde_json::Value::Bool(true));
    });
    let unknown_kdf_field = mutate_json(&base, |m| {
        if let Some(kp) = m.get_mut("kdf_params").and_then(|v| v.as_object_mut()) {
            kp.insert(String::from("bad_param"), serde_json::Value::from(1_u64));
        }
    });
    let argon_field_in_rk = mutate_json(&base, |m| {
        m.insert(
            String::from("kdf_profile"),
            serde_json::Value::String(String::from("recovery_key_kmac256")),
        );
    });
    let bad_ver = mutate_json(&base, |m| {
        m.insert(
            String::from("bundle_version"),
            serde_json::Value::String(String::from("v2")),
        );
    });
    let bad_kdf = mutate_json(&base, |m| {
        m.insert(
            String::from("kdf_profile"),
            serde_json::Value::String(String::from("pbkdf2")),
        );
    });
    let bad_argon_ver = mutate_json(&base, |m| {
        if let Some(kp) = m.get_mut("kdf_params").and_then(|v| v.as_object_mut()) {
            kp.insert(String::from("version"), serde_json::Value::from(16_u64));
        }
    });
    let bad_argon_bounds = mutate_json(&base, |m| {
        if let Some(kp) = m.get_mut("kdf_params").and_then(|v| v.as_object_mut()) {
            kp.insert(
                String::from("memory_kib"),
                serde_json::Value::from(262_144_u64),
            );
            kp.insert(String::from("time_cost"), serde_json::Value::from(16_u64));
        }
    });
    let bad_caip2 = mutate_json(&base, |m| {
        m.insert(
            String::from("caip2_chain_id"),
            serde_json::Value::String(String::from("no_colon_here")),
        );
    });
    let bad_ct = mutate_json(&base, |m| {
        m.insert(
            String::from("ciphertext"),
            serde_json::Value::String("ab".repeat(20)),
        );
    });

    // Act
    let r_unk_top = parse_and_admit_recovery_bundle_json(&unknown_top);
    let r_unk_kdf = parse_and_admit_recovery_bundle_json(&unknown_kdf_field);
    let r_rk_extra = parse_and_admit_recovery_bundle_json(&argon_field_in_rk);
    let r_ver = parse_and_admit_recovery_bundle_json(&bad_ver);
    let r_kdf = parse_and_admit_recovery_bundle_json(&bad_kdf);
    let r_a_ver = parse_and_admit_recovery_bundle_json(&bad_argon_ver);
    let r_a_bounds = parse_and_admit_recovery_bundle_json(&bad_argon_bounds);
    let r_caip2 = parse_and_admit_recovery_bundle_json(&bad_caip2);
    let r_ct = parse_and_admit_recovery_bundle_json(&bad_ct);

    // Assert
    assert_eq!(
        r_unk_top,
        Err(RecoveryBundleRefusal::UnknownJsonField {
            field_name: String::from("extra_v2"),
        })
    );
    assert_eq!(
        r_unk_kdf,
        Err(RecoveryBundleRefusal::UnknownJsonField {
            field_name: String::from("bad_param"),
        })
    );
    assert!(matches!(
        r_rk_extra,
        Err(RecoveryBundleRefusal::UnknownJsonField { .. })
    ));
    assert_eq!(
        r_ver,
        Err(RecoveryBundleRefusal::UnsupportedBundleVersion {
            version_text: String::from("v2"),
        })
    );
    assert_eq!(
        r_kdf,
        Err(RecoveryBundleRefusal::UnsupportedKdfProfile {
            profile_text: String::from("pbkdf2"),
        })
    );
    assert_eq!(r_a_ver, Err(RecoveryBundleRefusal::Argon2idBoundsRefused));
    assert_eq!(
        r_a_bounds,
        Err(RecoveryBundleRefusal::Argon2idBoundsRefused)
    );
    assert_eq!(
        r_caip2,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
    assert_eq!(
        r_ct,
        Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    );
} // parse_and_admit_refuses_unknown_fields_version_kdf_and_framing_defects

/// Covers: IW-05, CR-07, XA-01, X33, BRANCH-PARSE-ADMITTED, BRANCH-ENCODE-AAD-CANONICAL, BRANCH-SERIALIZE-BUNDLE-CANONICAL-JSON
/// Contract: Valid bundles across Argon2id/RecoveryKeyKmac256, EvmBytes20/ProtocolBytes64, with/without publisher seed and ML-DSA-87 provenance serialize deterministically <= 32_768 B, round-trip parse_and_admit_recovery_bundle_json identically, and encode distinct canonical binary AAD starting with RECOVERY_BUNDLE_AAD_DOMAIN_TAG.
/// Arrange: an EvmBytes20 Argon2id holder-only bundle without provenance and a ProtocolBytes64 RecoveryKeyKmac256 bundle with publisher seed and ML-DSA-87 provenance.
/// Act: serialize both to canonical JSON, parse back via parse_and_admit_recovery_bundle_json, and encode canonical binary AAD for both.
/// Assert: both JSON encodings stay <= MAX_RECOVERY_BUNDLE_JSON_BYTES, parse back equal to the originals, and produce distinct AAD bytes prefixed by RECOVERY_BUNDLE_AAD_DOMAIN_TAG.
#[test]
fn canonical_json_round_trip_and_binary_aad_encoding_are_deterministic() {
    // Arrange
    let evm_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
    let pq_header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
        principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        caip2_chain_id: Some(String::from("chainpq:1")),
        binding_status_at_backup: Some(RecoveryBundleBindingStatus::UnboundAtExport),
        has_publisher_derivation_seed: Some(true),
        kdf_params: Some(RecoveryBundleKdfParams::RecoveryKeyKmac256 {
            salt: [0x99_u8; RECOVERY_BUNDLE_SALT_BYTES],
        }),
        ..RecoveryBundleAadHeaderOverrides::default()
    });
    let pq_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(pq_header),
        pq_provenance: Some(Some(build_recovery_bundle_pq_provenance(
            RecoveryBundlePqProvenanceOverrides::default(),
        ))),
        ..AdmittedRecoveryBundleOverrides::default()
    });

    // Act
    let evm_json = evm_bundle.to_canonical_json_bytes();
    let pq_json = pq_bundle.to_canonical_json_bytes();
    let evm_aad = encode_canonical_bundle_aad(evm_bundle.header());
    let pq_aad = pq_bundle.encode_canonical_aad();

    // Assert
    assert!(evm_json.is_ok());
    assert!(pq_json.is_ok());
    if let (Ok(evm_bytes), Ok(pq_bytes)) = (evm_json, pq_json) {
        assert!(evm_bytes.len() <= MAX_RECOVERY_BUNDLE_JSON_BYTES);
        assert!(pq_bytes.len() <= MAX_RECOVERY_BUNDLE_JSON_BYTES);
        assert_eq!(
            parse_and_admit_recovery_bundle_json(&evm_bytes),
            Ok(evm_bundle)
        );
        assert_eq!(
            parse_and_admit_recovery_bundle_json(&pq_bytes),
            Ok(pq_bundle)
        );
    }
    assert!(evm_aad.is_ok());
    assert!(pq_aad.is_ok());
    if let (Ok(a1), Ok(a2)) = (evm_aad, pq_aad) {
        assert!(a1.starts_with(RECOVERY_BUNDLE_AAD_DOMAIN_TAG));
        assert!(a2.starts_with(RECOVERY_BUNDLE_AAD_DOMAIN_TAG));
        assert_ne!(a1, a2);
    }
} // canonical_json_round_trip_and_binary_aad_encoding_are_deterministic

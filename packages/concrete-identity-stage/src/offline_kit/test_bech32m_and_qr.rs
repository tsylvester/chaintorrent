//! Unit tests covering encrypted paper QR binary record framing and pure-Rust chunked BIP-350 Bech32m encoding/decoding in [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};

use crate::error::OfflineKitRefusal;
use crate::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES,
    RECOVERY_BUNDLE_SALT_BYTES, RecoveryBundleAadHeaderOverrides, RecoveryBundleBindingStatus,
    RecoveryBundleKdfParams, build_admitted_recovery_bundle, build_recovery_bundle_aad_header,
    build_recovery_bundle_pq_provenance,
};

use super::bech32m::encode_chunked_bech32m_lines_for_test_payload;
use super::{
    EncodedEncryptedPaperQrRecordOverrides, MAX_BECH32M_CHUNKS, MAX_BECH32M_LINE_CHARS,
    MAX_QR_V16_EC_M_BYTES, MAX_QR_V16_EC_Q_BYTES, MIN_QR_RECORD_BYTES,
    OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG, OFFLINE_KIT_QR_RECORD_VERSION_V1, QrErrorCorrectionLevel,
    build_encoded_encrypted_paper_qr_record, decode_chunked_bech32m_lines,
    decode_encrypted_paper_qr_record, encode_chunked_bech32m_lines,
    encode_encrypted_paper_qr_record,
};

/// Covers: IW-05, XA-01, BRANCH-QR-ENCODE-SUCCESS, BRANCH-QR-DECODE-VALID
/// Contract: encode_encrypted_paper_qr_record and decode_encrypted_paper_qr_record round-trip minimum (293 B) and full ProtocolBytes64 + Argon2id + publisher-seed bundles losslessly while omitting pq_provenance.
/// Arrange: minimum RecoveryKeyKmac256 EvmBytes20 bundle (293 B) and a ProtocolBytes64 Argon2id bundle with publisher seed and optional pq_provenance.
/// Act: encode each bundle under Medium EC level and decode the resulting binary record bytes.
/// Assert: minimum record is exactly MIN_QR_RECORD_BYTES (293), both decode identically to the input bundle with pq_provenance set to None.
#[test]
fn qr_record_encode_and_decode_roundtrip_min_and_pq_bundles() {
    // Arrange
    let min_header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
        principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        principal_id: Some(vec![0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
        caip2_chain_id: Some(String::from("a:1")),
        binding_status_at_backup: Some(RecoveryBundleBindingStatus::UnboundAtExport),
        has_publisher_derivation_seed: Some(false),
        kdf_params: Some(RecoveryBundleKdfParams::RecoveryKeyKmac256 {
            salt: [0x21_u8; RECOVERY_BUNDLE_SALT_BYTES],
        }),
        ..RecoveryBundleAadHeaderOverrides::default()
    });
    let min_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(min_header),
        pq_provenance: Some(None),
        ..AdmittedRecoveryBundleOverrides::default()
    });
    let pq_header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
        principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        principal_id: Some(vec![0x44_u8; BYTES64_IDENTIFIER_BYTES]),
        caip2_chain_id: Some(String::from("ctpq:1")),
        binding_status_at_backup: Some(RecoveryBundleBindingStatus::BoundAtExport),
        has_publisher_derivation_seed: Some(true),
        ..RecoveryBundleAadHeaderOverrides::default()
    });
    let pq_bundle_with_prov = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(pq_header.clone()),
        ciphertext: Some(vec![
            0x77_u8;
            RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
        ]),
        pq_provenance: Some(Some(build_recovery_bundle_pq_provenance(
            crate::recovery_bundle::RecoveryBundlePqProvenanceOverrides::default(),
        ))),
        ..AdmittedRecoveryBundleOverrides::default()
    });
    let pq_bundle_expected = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(pq_header),
        ciphertext: Some(vec![
            0x77_u8;
            RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
        ]),
        pq_provenance: Some(None),
        ..AdmittedRecoveryBundleOverrides::default()
    });

    // Act
    let encoded_min = encode_encrypted_paper_qr_record(&min_bundle, QrErrorCorrectionLevel::Medium);
    let encoded_pq =
        encode_encrypted_paper_qr_record(&pq_bundle_with_prov, QrErrorCorrectionLevel::Medium);
    let decoded_min = encoded_min
        .as_ref()
        .ok()
        .map(|rec| decode_encrypted_paper_qr_record(rec.record_bytes()));
    let decoded_pq = encoded_pq
        .as_ref()
        .ok()
        .map(|rec| decode_encrypted_paper_qr_record(rec.record_bytes()));

    // Assert
    assert!(encoded_min.is_ok());
    assert!(encoded_pq.is_ok());
    if let Ok(rec) = encoded_min {
        assert_eq!(rec.record_bytes().len(), MIN_QR_RECORD_BYTES);
        assert_eq!(rec.ec_level(), QrErrorCorrectionLevel::Medium);
    }
    assert_eq!(decoded_min, Some(Ok(min_bundle)));
    assert_eq!(decoded_pq, Some(Ok(pq_bundle_expected)));
} // qr_record_encode_and_decode_roundtrip_min_and_pq_bundles

/// Covers: IW-05, XA-01, BRANCH-QR-ENCODE-CAPACITY-EXCEEDED
/// Contract: encode_encrypted_paper_qr_record refuses bundles whose binary record exceeds the target EC level's QR v16 capacity with exact QrCapacityExceeded bounds.
/// Arrange: a ProtocolBytes64 bundle exceeding Quartile (322 B) and an EvmBytes20 bundle with a 128-byte CAIP-2 ID + publisher seed exceeding Medium (450 B).
/// Act: encode the ProtocolBytes64 bundle under Quartile and the long-CAIP-2 bundle under Medium.
/// Assert: both return Err(OfflineKitRefusal::QrCapacityExceeded { actual_bytes, max_bytes }) with exact bounds.
#[test]
fn qr_record_encode_refuses_quartile_and_medium_capacity_overflow() {
    // Arrange
    let pq_header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
        principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        principal_id: Some(vec![0x55_u8; BYTES64_IDENTIFIER_BYTES]),
        ..RecoveryBundleAadHeaderOverrides::default()
    });
    let pq_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(pq_header),
        ..AdmittedRecoveryBundleOverrides::default()
    });
    let long_caip2 = format!("eip155:{}", "9".repeat(121));
    let huge_header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
        principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        principal_id: Some(vec![0x56_u8; BYTES64_IDENTIFIER_BYTES]),
        caip2_chain_id: Some(long_caip2),
        has_publisher_derivation_seed: Some(true),
        ..RecoveryBundleAadHeaderOverrides::default()
    });
    let huge_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(huge_header),
        ciphertext: Some(vec![
            0x88_u8;
            RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
        ]),
        ..AdmittedRecoveryBundleOverrides::default()
    });

    // Act
    let q_res = encode_encrypted_paper_qr_record(&pq_bundle, QrErrorCorrectionLevel::Quartile);
    let m_res = encode_encrypted_paper_qr_record(&huge_bundle, QrErrorCorrectionLevel::Medium);

    // Assert
    assert!(matches!(
        q_res,
        Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes,
            max_bytes: MAX_QR_V16_EC_Q_BYTES,
        }) if actual_bytes > MAX_QR_V16_EC_Q_BYTES
    ));
    assert!(matches!(
        m_res,
        Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes,
            max_bytes: MAX_QR_V16_EC_M_BYTES,
        }) if actual_bytes > MAX_QR_V16_EC_M_BYTES
    ));
} // qr_record_encode_refuses_quartile_and_medium_capacity_overflow

/// Covers: IW-05, CR-07, XA-01, BRANCH-QR-DECODE-FORBIDDEN-PLAINTEXT-TAG, BRANCH-QR-DECODE-CAPACITY-EXCEEDED, BRANCH-QR-DECODE-MALFORMED-RECORD
/// Contract: decode_encrypted_paper_qr_record refuses 0x00 sentinel ahead of framing, > 450 B ahead of allocation, and empty/short/bad-version/reserved-flags/unknown-wire-code/trailing-byte/invalid-Argon2id records with exact refusals.
/// Arrange: valid encoded record plus mutated variants for each refusal class.
/// Act: invoke decode_encrypted_paper_qr_record on each malformed byte slice.
/// Assert: 0x00 returns PlaintextHolderSeedForbidden, 451 B returns QrCapacityExceeded, and all structural/wire-code/Argon2id corruptions return InvalidBech32mEncoding.
#[test]
fn qr_record_decode_refuses_sentinel_capacity_and_malformed_records() {
    // Arrange
    let base =
        build_encoded_encrypted_paper_qr_record(EncodedEncryptedPaperQrRecordOverrides::default())
            .record_bytes()
            .to_vec();
    let sentinel = vec![OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG; 32];
    let oversized = vec![OFFLINE_KIT_QR_RECORD_VERSION_V1; MAX_QR_V16_EC_M_BYTES.saturating_add(1)];
    let mut bad_version = base.clone();
    if let Some(slot) = bad_version.first_mut() {
        *slot = 0x02_u8;
    }
    let mut bad_flags = base.clone();
    if let Some(slot) = bad_flags.get_mut(1) {
        *slot |= 0x08_u8;
    }
    let mut bad_principal_form = base.clone();
    if let Some(slot) = bad_principal_form.get_mut(2) {
        *slot = 0xFF_u8;
    }
    let mut trailing = base.clone();
    trailing.push(0xAA_u8);
    let mut bad_argon = base;
    if let Some(mem_slice) = bad_argon.get_mut(167..171) {
        mem_slice.copy_from_slice(&1_024_u32.to_be_bytes());
    }

    // Act
    let r_sentinel = decode_encrypted_paper_qr_record(&sentinel);
    let r_oversized = decode_encrypted_paper_qr_record(&oversized);
    let r_empty = decode_encrypted_paper_qr_record(&[]);
    let r_version = decode_encrypted_paper_qr_record(&bad_version);
    let r_flags = decode_encrypted_paper_qr_record(&bad_flags);
    let r_form = decode_encrypted_paper_qr_record(&bad_principal_form);
    let r_trailing = decode_encrypted_paper_qr_record(&trailing);
    let r_argon = decode_encrypted_paper_qr_record(&bad_argon);

    // Assert
    assert_eq!(
        r_sentinel,
        Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)
    );
    assert_eq!(
        r_oversized,
        Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: MAX_QR_V16_EC_M_BYTES.saturating_add(1),
            max_bytes: MAX_QR_V16_EC_M_BYTES,
        })
    );
    assert_eq!(r_empty, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_version, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_flags, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_form, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_trailing, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_argon, Err(OfflineKitRefusal::InvalidBech32mEncoding));
} // qr_record_decode_refuses_sentinel_capacity_and_malformed_records

/// Covers: IW-05, XA-01, BRANCH-BECH32M-ENCODE-EMPTY-OR-EXCEEDS-CAPACITY, BRANCH-BECH32M-ENCODE-CHUNKED-LINES, BRANCH-BECH32M-DECODE-REASSEMBLED
/// Contract: encode_chunked_bech32m_lines refuses empty and > 450 B payloads, emits <= 65-char lowercase BIP-350 lines, and decode_chunked_bech32m_lines reassembles out-of-order and uppercase single-case chunks losslessly.
/// Arrange: empty slice, 451-byte slice, and a valid 450-byte payload.
/// Act: encode all three, reverse the valid chunk order, uppercase one copy, and decode both.
/// Assert: empty returns InvalidBech32mEncoding, 451 B returns QrCapacityExceeded, every valid line is <= 65 chars, and both reversed and uppercase copies reassemble identically to the 450-byte payload.
#[test]
fn bech32m_encode_bounds_and_out_of_order_reassembly() {
    // Arrange
    let oversized = vec![0x42_u8; MAX_QR_V16_EC_M_BYTES.saturating_add(1)];
    let max_valid: Vec<u8> = (0_usize..MAX_QR_V16_EC_M_BYTES)
        .map(|i| u8::try_from(i.checked_rem(251).unwrap_or(0)).unwrap_or(1_u8))
        .collect();

    // Act
    let r_empty = encode_chunked_bech32m_lines(&[]);
    let r_over = encode_chunked_bech32m_lines(&oversized);
    let encoded = encode_chunked_bech32m_lines(&max_valid);
    let mut reversed_lines = encoded.clone().unwrap_or_default();
    reversed_lines.reverse();
    let reversed_refs: Vec<&str> = reversed_lines.iter().map(String::as_str).collect();
    let upper_lines: Vec<String> = reversed_lines.iter().map(|s| s.to_uppercase()).collect();
    let upper_refs: Vec<&str> = upper_lines.iter().map(String::as_str).collect();
    let decoded_rev = decode_chunked_bech32m_lines(&reversed_refs);
    let decoded_upper = decode_chunked_bech32m_lines(&upper_refs);

    // Assert
    assert_eq!(r_empty, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(
        r_over,
        Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: MAX_QR_V16_EC_M_BYTES.saturating_add(1),
            max_bytes: MAX_QR_V16_EC_M_BYTES,
        })
    );
    assert!(encoded.is_ok());
    if let Ok(lines) = encoded {
        assert_eq!(lines.len(), 17);
        assert!(lines.iter().all(|l| l.len() <= MAX_BECH32M_LINE_CHARS));
        assert!(lines.iter().all(|l| l.starts_with("ctrk11")));
    }
    assert_eq!(decoded_rev, Ok(max_valid.clone()));
    assert_eq!(decoded_upper, Ok(max_valid));
} // bech32m_encode_bounds_and_out_of_order_reassembly

/// Covers: IW-05, XA-01, BRANCH-BECH32M-DECODE-EMPTY-INPUT, BRANCH-BECH32M-DECODE-LINE-LENGTH-EXCEEDED, BRANCH-BECH32M-DECODE-INVALID-ENCODING-OR-HEADER, BRANCH-BECH32M-DECODE-INCOMPLETE-SEQUENCE, BRANCH-BECH32M-DECODE-CAPACITY-EXCEEDED
/// Contract: decode_chunked_bech32m_lines enforces empty-input, > 65-char line limit, > 32 chunk cap, mixed-case, bad-checksum, duplicate-chunk, mismatched-tag, incomplete-sequence, and > 450 B reassembled capacity refusals.
/// Arrange: valid multi-chunk sequence, a second distinct backup sequence, an overlong 66-char line, a 33-line array, and a 459-byte valid 17-chunk sequence.
/// Act: invoke decode_chunked_bech32m_lines on every malformed sequence category.
/// Assert: every refusal matches the exact OfflineKitRefusal variant and bounds.
#[test]
fn bech32m_decode_refuses_empty_overlong_invalid_incomplete_and_overcapacity() {
    // Arrange
    let payload_a = vec![0x11_u8; 60];
    let payload_b = vec![0x22_u8; 60];
    let lines_a = encode_chunked_bech32m_lines(&payload_a).unwrap_or_default();
    let lines_b = encode_chunked_bech32m_lines(&payload_b).unwrap_or_default();
    let overlong = format!(
        "ctrk11{}",
        "q".repeat(MAX_BECH32M_LINE_CHARS.saturating_sub(5))
    );
    let too_many_count = usize::from(MAX_BECH32M_CHUNKS).saturating_add(1);
    let too_many: Vec<&str> = vec!["ctrk11qqqqqq"; too_many_count];
    let mut mixed = lines_a.clone();
    if let Some(first) = mixed.first_mut() {
        *first = first.replacen("ctrk1", "Ctrk1", 1);
    }
    let mut bad_checksum = lines_a.clone();
    if let Some(first) = bad_checksum.first_mut() {
        let replacement = if first.ends_with('q') { 'p' } else { 'q' };
        first.pop();
        first.push(replacement);
    }
    let dup_refs: Vec<&str> = vec![
        lines_a.first().map(String::as_str).unwrap_or(""),
        lines_a.first().map(String::as_str).unwrap_or(""),
    ];
    let cross_backup_refs: Vec<&str> = vec![
        lines_a.first().map(String::as_str).unwrap_or(""),
        lines_b.get(1).map(String::as_str).unwrap_or(""),
        lines_a.get(2).map(String::as_str).unwrap_or(""),
    ];
    let incomplete_refs: Vec<&str> = lines_a.iter().take(2).map(String::as_str).collect();
    let oversized_payload = vec![0x5A_u8; MAX_QR_V16_EC_M_BYTES.saturating_add(9)];
    let oversized_lines =
        encode_chunked_bech32m_lines_for_test_payload(&oversized_payload).unwrap_or_default();
    let oversized_refs: Vec<&str> = oversized_lines.iter().map(String::as_str).collect();
    let mixed_refs: Vec<&str> = mixed.iter().map(String::as_str).collect();
    let bad_ck_refs: Vec<&str> = bad_checksum.iter().map(String::as_str).collect();

    // Act
    let r_empty = decode_chunked_bech32m_lines(&[]);
    let r_overlong = decode_chunked_bech32m_lines(&[overlong.as_str()]);
    let r_too_many = decode_chunked_bech32m_lines(&too_many);
    let r_mixed = decode_chunked_bech32m_lines(&mixed_refs);
    let r_bad_ck = decode_chunked_bech32m_lines(&bad_ck_refs);
    let r_dup = decode_chunked_bech32m_lines(&dup_refs);
    let r_cross = decode_chunked_bech32m_lines(&cross_backup_refs);
    let r_incomplete = decode_chunked_bech32m_lines(&incomplete_refs);
    let r_overcap = decode_chunked_bech32m_lines(&oversized_refs);

    // Assert
    assert_eq!(
        r_empty,
        Err(OfflineKitRefusal::IncompleteBech32mSequence {
            expected_chunks: 1,
            observed_chunks: 0,
        })
    );
    assert_eq!(
        r_overlong,
        Err(OfflineKitRefusal::Bech32mLineLengthExceeded {
            actual_chars: overlong.len(),
            max_chars: MAX_BECH32M_LINE_CHARS,
        })
    );
    assert_eq!(r_too_many, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_mixed, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_bad_ck, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_dup, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(r_cross, Err(OfflineKitRefusal::InvalidBech32mEncoding));
    assert_eq!(
        r_incomplete,
        Err(OfflineKitRefusal::IncompleteBech32mSequence {
            expected_chunks: 3,
            observed_chunks: 2,
        })
    );
    assert_eq!(
        r_overcap,
        Err(OfflineKitRefusal::QrCapacityExceeded {
            actual_bytes: oversized_payload.len(),
            max_bytes: MAX_QR_V16_EC_M_BYTES,
        })
    );
} // bech32m_decode_refuses_empty_overlong_invalid_incomplete_and_overcapacity

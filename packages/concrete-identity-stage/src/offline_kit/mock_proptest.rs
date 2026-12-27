//! Seeded multi-sample valid and shrinking malformed `proptest` strategies for [`super`].

use proptest::collection::vec as prop_vec;
use proptest::prelude::{Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES,
    RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES, RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES,
    RECOVERY_BUNDLE_NONCE_BYTES, RECOVERY_BUNDLE_SALT_BYTES, RecoveryBundleAadHeaderOverrides,
    RecoveryBundleBindingStatus, RecoveryBundleKdfParams, build_admitted_recovery_bundle,
    build_recovery_bundle_aad_header,
};
use crate::settings::Argon2idPresetIdentifier;

use super::bech32m::{encode_chunked_bech32m_lines, encode_chunked_bech32m_lines_for_test_payload};
use super::interface::{
    MAX_BECH32M_LINE_CHARS, MAX_COMPANION_SHEET_LABEL_BYTES, MAX_QR_V16_EC_M_BYTES,
    MalformedOfflineKitInputStrategy, OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG,
    OFFLINE_KIT_QR_RECORD_VERSION_V1, OfflineKitMalformedInput, OfflineKitValidSample,
    QrErrorCorrectionLevel, ValidOfflineKitBundleStrategy,
};
use super::mock::{
    EncodedEncryptedPaperQrRecordOverrides, build_encoded_encrypted_paper_qr_record,
};

/// Multi-sample seeded `proptest` valid generator covering `EvmBytes20`/`ProtocolBytes64`, `Argon2idV0x13`/`RecoveryKeyKmac256`, `UnboundAtExport`/`BoundAtExport`, with and without `publisher_derivation_seed`, across `Medium` and `Quartile` EC levels and valid storage labels (`XA-01`).
pub fn arb_valid_offline_kit_bundle() -> ValidOfflineKitBundleStrategy {
    let principal_strat = prop_oneof![
        (1_u8..=254_u8).prop_map(|fill| (
            PrincipalIdFormDescriptor::EvmBytes20,
            vec![fill; EVM_PRINCIPAL_ID_BYTES],
        )),
        (1_u8..=254_u8).prop_map(|fill| (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            vec![fill; BYTES64_IDENTIFIER_BYTES],
        )),
    ];
    let kdf_strat = prop_oneof![
        (
            prop_oneof![
                proptest::strategy::Just(Argon2idPresetIdentifier::LowRam19MiB),
                proptest::strategy::Just(Argon2idPresetIdentifier::Standard64MiB),
                proptest::strategy::Just(Argon2idPresetIdentifier::HighAssurance256MiB),
            ],
            1_u8..=254_u8,
        )
            .prop_map(|(preset, fill)| RecoveryBundleKdfParams::Argon2id {
                params: preset.parameter_set(),
                salt: [fill; RECOVERY_BUNDLE_SALT_BYTES],
            }),
        (1_u8..=254_u8).prop_map(|fill| RecoveryBundleKdfParams::RecoveryKeyKmac256 {
            salt: [fill; RECOVERY_BUNDLE_SALT_BYTES],
        }),
    ];
    let binding_strat = prop_oneof![
        proptest::strategy::Just(RecoveryBundleBindingStatus::UnboundAtExport),
        proptest::strategy::Just(RecoveryBundleBindingStatus::BoundAtExport),
    ];
    let chain_strat = prop_oneof![
        proptest::strategy::Just(String::from("eip155:1")),
        proptest::strategy::Just(String::from("eip155:8453")),
        proptest::strategy::Just(String::from("ctpq:1")),
        proptest::strategy::Just(String::from("eip155:11155111")),
    ];
    let label_strat = prop_oneof![
        proptest::strategy::Just(None),
        proptest::strategy::Just(Some(String::from("Home Fireproof Safe"))),
        proptest::strategy::Just(Some(String::from("Vault <Binder> & \"Copy\" '1'"))),
    ];
    let ec_strat = prop_oneof![
        proptest::strategy::Just(QrErrorCorrectionLevel::Medium),
        proptest::strategy::Just(QrErrorCorrectionLevel::Quartile),
    ];

    (
        principal_strat,
        kdf_strat,
        binding_strat,
        any::<bool>(),
        chain_strat,
        1_u8..=254_u8,
        1_u64..=1_900_000_000_u64,
        ec_strat,
        label_strat,
    )
        .prop_map(
            |(
                (principal_id_form, principal_id),
                kdf_params,
                binding_status_at_backup,
                has_publisher_derivation_seed,
                caip2_chain_id,
                fill_byte,
                created_at_utc_secs,
                ec_level,
                storage_label,
            )| {
                let ct_len = if has_publisher_derivation_seed {
                    RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
                } else {
                    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES
                };
                let header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
                    principal_id_form: Some(principal_id_form),
                    principal_id: Some(principal_id),
                    signing_scheme: Some(SignatureSchemeId::MlDsa87),
                    handshake_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ),
                    handshake_commitment: Some([fill_byte; BYTES64_IDENTIFIER_BYTES]),
                    pq_anchor_commitment_form: Some(
                        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    ),
                    pq_anchor_commitment: Some(
                        [fill_byte.wrapping_add(1).max(1); BYTES64_IDENTIFIER_BYTES],
                    ),
                    caip2_chain_id: Some(caip2_chain_id),
                    binding_status_at_backup: Some(binding_status_at_backup),
                    has_publisher_derivation_seed: Some(has_publisher_derivation_seed),
                    kdf_params: Some(kdf_params),
                    nonce: Some([fill_byte; RECOVERY_BUNDLE_NONCE_BYTES]),
                    created_at_utc_secs: Some(created_at_utc_secs),
                    ..RecoveryBundleAadHeaderOverrides::default()
                });
                let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                    header: Some(header),
                    key_commitment: Some([fill_byte; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]),
                    ciphertext: Some(vec![fill_byte; ct_len]),
                    pq_provenance: Some(None),
                });
                OfflineKitValidSample {
                    bundle,
                    ec_level,
                    storage_label,
                }
            },
        )
        .boxed()
}

/// Shrinking malformed-input `proptest` generator composing `0x00` sentinels, oversized QR records, truncated/corrupted binary headers, invalid Argon2id bounds, overlong/mixed-case/bad-HRP/bad-checksum/duplicate/missing/mismatched Bech32m lines, and invalid companion-sheet labels (`XA-01`).
pub fn arb_malformed_offline_kit_input() -> MalformedOfflineKitInputStrategy {
    let base_record =
        build_encoded_encrypted_paper_qr_record(EncodedEncryptedPaperQrRecordOverrides::default())
            .record_bytes()
            .to_vec();
    let base_record_for_trunc = base_record.clone();
    let base_record_for_flags = base_record.clone();
    let base_record_for_argon = base_record.clone();
    let base_record_for_bech = base_record.clone();

    let qr_plaintext_sentinel = prop_vec(any::<u8>(), 0..=64).prop_map(|mut tail| {
        let mut bytes = Vec::with_capacity(tail.len().saturating_add(1));
        bytes.push(OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG);
        bytes.append(&mut tail);
        OfflineKitMalformedInput::QrRecordBytes(bytes)
    });

    let qr_oversized = (1_usize..=64_usize).prop_map(|extra| {
        let len = MAX_QR_V16_EC_M_BYTES.saturating_add(extra);
        OfflineKitMalformedInput::QrRecordBytes(vec![OFFLINE_KIT_QR_RECORD_VERSION_V1; len])
    });

    let qr_truncated = (0_usize..292_usize).prop_map(move |cut| {
        let slice = base_record_for_trunc
            .get(..cut)
            .unwrap_or(&base_record_for_trunc);
        OfflineKitMalformedInput::QrRecordBytes(slice.to_vec())
    });

    let qr_corrupted_flags = (1_u8..=31_u8).prop_map(move |hi_bits| {
        let mut rec = base_record_for_flags.clone();
        if let Some(slot) = rec.get_mut(1) {
            *slot |= hi_bits.wrapping_shl(3);
        }
        OfflineKitMalformedInput::QrRecordBytes(rec)
    });

    let qr_invalid_argon2id = (0_u32..19_456_u32).prop_map(move |bad_mem| {
        let mut rec = base_record_for_argon.clone();
        // Default fixture uses EvmBytes20 (20 B) + "eip155:8453" (11 B) + Argon2id.
        // Offset to memory_kib: 1 + 1 + 1 + 20 + 2 + 1 + 64 + 1 + 64 + 1 + 11 = 167.
        if let Some(mem_slice) = rec.get_mut(167..171) {
            mem_slice.copy_from_slice(&bad_mem.to_be_bytes());
        }
        OfflineKitMalformedInput::QrRecordBytes(rec)
    });

    let bech32m_overlong = (1_usize..=32_usize).prop_map(|extra| {
        let body_len = MAX_BECH32M_LINE_CHARS
            .saturating_sub(6)
            .saturating_add(extra);
        OfflineKitMalformedInput::Bech32mLines(vec![format!("ctrk11{}", "q".repeat(body_len))])
    });

    let bech32m_corrupted_lines = (0_u8..=5_u8).prop_map(move |mode| {
        let valid_lines = encode_chunked_bech32m_lines(&base_record_for_bech).unwrap_or_default();
        let lines = match mode {
            0 => Vec::new(),
            1 => {
                // Missing last chunk
                let take = valid_lines.len().saturating_sub(1);
                valid_lines.into_iter().take(take).collect()
            }
            2 => {
                // Duplicate chunk 0
                let mut dup = valid_lines;
                if let Some(first) = dup.first().cloned() {
                    dup.push(first);
                }
                dup
            }
            3 => {
                // Mixed case on first line
                let mut mixed = valid_lines;
                if let Some(first) = mixed.first_mut() {
                    *first = first.replacen("ctrk1", "Ctrk1", 1);
                }
                mixed
            }
            4 => {
                // Wrong HRP
                let mut bad_hrp = valid_lines;
                if let Some(first) = bad_hrp.first_mut() {
                    *first = first.replacen("ctrk1", "bc1xx", 1);
                }
                bad_hrp
            }
            _ => {
                // Oversized reassembly (> 450 B)
                let big_payload = vec![0x33_u8; MAX_QR_V16_EC_M_BYTES.saturating_add(9)];
                encode_chunked_bech32m_lines_for_test_payload(&big_payload).unwrap_or_default()
            }
        };
        OfflineKitMalformedInput::Bech32mLines(lines)
    });

    let invalid_label = prop_oneof![
        proptest::strategy::Just(String::new()),
        proptest::strategy::Just(String::from("   \t  ")),
        (0_u8..0x20_u8).prop_map(|ctrl| format!("Safe{}Label", char::from(ctrl))),
        (1_usize..=32_usize).prop_map(|extra| {
            "X".repeat(MAX_COMPANION_SHEET_LABEL_BYTES.saturating_add(extra))
        }),
    ]
    .prop_map(OfflineKitMalformedInput::StorageLabel);

    prop_oneof![
        qr_plaintext_sentinel,
        qr_oversized,
        qr_truncated,
        qr_corrupted_flags,
        qr_invalid_argon2id,
        bech32m_overlong,
        bech32m_corrupted_lines,
        invalid_label,
    ]
    .boxed()
}

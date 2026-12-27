//! `test-support` builders and persisted deterministic regression fixtures for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use hashing_port::declaration::BYTES64_DIGEST_BYTE_LENGTH;

use crate::error::OfflineKitRefusal;
use crate::recovery_bundle::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleOverrides, build_admitted_recovery_bundle,
};

use super::bech32m::encode_chunked_bech32m_lines_for_test_payload;
use super::interface::{
    CompanionSheetRenderParams, CompanionSheetWithFingerprintParams, EncodedEncryptedPaperQrRecord,
    EncryptedPaperQrKitRenderParams, MAX_BECH32M_LINE_CHARS, MAX_COMPANION_SHEET_LABEL_BYTES,
    MAX_QR_V16_EC_M_BYTES, OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG, OFFLINE_KIT_QR_RECORD_VERSION_V1,
    OfflineKitMalformedInput, OfflineKitRegressionCase, QrErrorCorrectionLevel, QrSymbolVersion,
};
use super::qr_record::encode_encrypted_paper_qr_record;

/// Overrides for [`build_companion_sheet_render_params`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CompanionSheetRenderParamsOverrides<'a> {
    /// Optional storage label override (`Some(None)` clears the default label).
    pub storage_label: Option<Option<&'a str>>,
    /// Optional forbidden plaintext secret override.
    pub forbidden_plaintext_secret: Option<Option<&'a SecretWrapper>>,
}

/// Builds a [`CompanionSheetRenderParams`] fixture over borrowed `canonical_bundle_json`.
#[must_use]
pub fn build_companion_sheet_render_params<'a>(
    canonical_bundle_json: &'a [u8],
    overrides: CompanionSheetRenderParamsOverrides<'a>,
) -> CompanionSheetRenderParams<'a> {
    CompanionSheetRenderParams {
        canonical_bundle_json,
        storage_label: overrides
            .storage_label
            .unwrap_or(Some("Home Fireproof Safe - Binder A")),
        forbidden_plaintext_secret: overrides.forbidden_plaintext_secret.unwrap_or(None),
    }
}

/// Overrides for [`build_companion_sheet_with_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CompanionSheetWithFingerprintParamsOverrides<'a> {
    /// Optional `64`-byte bundle fingerprint override.
    pub bundle_fingerprint: Option<[u8; BYTES64_DIGEST_BYTE_LENGTH]>,
    /// Optional storage label override (`Some(None)` clears the default label).
    pub storage_label: Option<Option<&'a str>>,
    /// Optional forbidden plaintext secret override.
    pub forbidden_plaintext_secret: Option<Option<&'a SecretWrapper>>,
}

/// Builds a [`CompanionSheetWithFingerprintParams`] fixture over a borrowed [`AdmittedRecoveryBundle`].
#[must_use]
pub fn build_companion_sheet_with_fingerprint_params<'a>(
    bundle: &'a AdmittedRecoveryBundle,
    overrides: CompanionSheetWithFingerprintParamsOverrides<'a>,
) -> CompanionSheetWithFingerprintParams<'a> {
    CompanionSheetWithFingerprintParams {
        bundle,
        bundle_fingerprint: overrides
            .bundle_fingerprint
            .unwrap_or([0xAB_u8; BYTES64_DIGEST_BYTE_LENGTH]),
        storage_label: overrides
            .storage_label
            .unwrap_or(Some("Safety Deposit Box - Folder 1")),
        forbidden_plaintext_secret: overrides.forbidden_plaintext_secret.unwrap_or(None),
    }
}

/// Overrides for [`build_encrypted_paper_qr_kit_render_params`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EncryptedPaperQrKitRenderParamsOverrides<'a> {
    /// Optional QR error correction level override.
    pub ec_level: Option<QrErrorCorrectionLevel>,
    /// Optional storage label override (`Some(None)` clears the default label).
    pub storage_label: Option<Option<&'a str>>,
    /// Optional forbidden plaintext secret override.
    pub forbidden_plaintext_secret: Option<Option<&'a SecretWrapper>>,
}

/// Builds an [`EncryptedPaperQrKitRenderParams`] fixture over borrowed `canonical_bundle_json`.
#[must_use]
pub fn build_encrypted_paper_qr_kit_render_params<'a>(
    canonical_bundle_json: &'a [u8],
    overrides: EncryptedPaperQrKitRenderParamsOverrides<'a>,
) -> EncryptedPaperQrKitRenderParams<'a> {
    EncryptedPaperQrKitRenderParams {
        canonical_bundle_json,
        ec_level: overrides.ec_level.unwrap_or(QrErrorCorrectionLevel::Medium),
        storage_label: overrides
            .storage_label
            .unwrap_or(Some("Fireproof Safe - Paper QR Sheet")),
        forbidden_plaintext_secret: overrides.forbidden_plaintext_secret.unwrap_or(None),
    }
}

/// Overrides for [`build_encoded_encrypted_paper_qr_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodedEncryptedPaperQrRecordOverrides {
    /// Optional admitted recovery bundle to encode.
    pub bundle: Option<AdmittedRecoveryBundle>,
    /// Optional QR error correction level.
    pub ec_level: Option<QrErrorCorrectionLevel>,
}

/// Builds a valid [`EncodedEncryptedPaperQrRecord`] fixture.
#[must_use]
pub fn build_encoded_encrypted_paper_qr_record(
    overrides: EncodedEncryptedPaperQrRecordOverrides,
) -> EncodedEncryptedPaperQrRecord {
    let ec_level = overrides.ec_level.unwrap_or(QrErrorCorrectionLevel::Medium);
    let bundle = overrides.bundle.unwrap_or_else(|| {
        build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default())
    });
    encode_encrypted_paper_qr_record(&bundle, ec_level).unwrap_or_else(|_| {
        let fallback_bundle =
            build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
        encode_encrypted_paper_qr_record(&fallback_bundle, QrErrorCorrectionLevel::Medium)
            .unwrap_or(EncodedEncryptedPaperQrRecord {
                symbol_version: QrSymbolVersion::Thirteen,
                ec_level: QrErrorCorrectionLevel::Medium,
                record_bytes: vec![OFFLINE_KIT_QR_RECORD_VERSION_V1; 300],
            })
    })
}

/// Overrides for [`build_offline_kit_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OfflineKitRegressionCaseOverrides {
    /// Optional case name.
    pub case_name: Option<String>,
    /// Optional malformed input specimen.
    pub input: Option<OfflineKitMalformedInput>,
    /// Optional expected refusal.
    pub expected_refusal: Option<OfflineKitRefusal>,
}

/// Builds a deterministic [`OfflineKitRegressionCase`] fixture.
#[must_use]
pub fn build_offline_kit_regression_case(
    overrides: OfflineKitRegressionCaseOverrides,
) -> OfflineKitRegressionCase {
    OfflineKitRegressionCase {
        case_name: overrides
            .case_name
            .unwrap_or_else(|| String::from("forbidden_plaintext_sentinel_tag")),
        input: overrides
            .input
            .unwrap_or_else(|| OfflineKitMalformedInput::QrRecordBytes(vec![0x00_u8; 32])),
        expected_refusal: overrides
            .expected_refusal
            .unwrap_or(OfflineKitRefusal::PlaintextHolderSeedForbidden),
    }
}

/// Returns persisted deterministic regression fixtures covering every offline-kit refusal class (`XA-01`).
#[must_use]
pub fn persisted_offline_kit_regression_cases() -> Vec<OfflineKitRegressionCase> {
    let oversized_qr_bytes =
        vec![OFFLINE_KIT_QR_RECORD_VERSION_V1; MAX_QR_V16_EC_M_BYTES.saturating_add(1)];
    let overlong_bech32m_line = format!(
        "ctrk11{}",
        "q".repeat(MAX_BECH32M_LINE_CHARS.saturating_sub(5))
    );
    let oversized_reassembled_payload = vec![0x5A_u8; MAX_QR_V16_EC_M_BYTES.saturating_add(9)];
    let oversized_reassembly_lines =
        encode_chunked_bech32m_lines_for_test_payload(&oversized_reassembled_payload);

    let mut cases = vec![
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("qr_forbidden_plaintext_tag_0x00")),
            input: Some(OfflineKitMalformedInput::QrRecordBytes(vec![
                OFFLINE_KIT_FORBIDDEN_PLAINTEXT_TAG;
                300
            ])),
            expected_refusal: Some(OfflineKitRefusal::PlaintextHolderSeedForbidden),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("qr_capacity_exceeded_451_bytes")),
            input: Some(OfflineKitMalformedInput::QrRecordBytes(oversized_qr_bytes)),
            expected_refusal: Some(OfflineKitRefusal::QrCapacityExceeded {
                actual_bytes: MAX_QR_V16_EC_M_BYTES.saturating_add(1),
                max_bytes: MAX_QR_V16_EC_M_BYTES,
            }),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("qr_truncated_short_record")),
            input: Some(OfflineKitMalformedInput::QrRecordBytes(vec![
                OFFLINE_KIT_QR_RECORD_VERSION_V1,
                0x00_u8,
                0x01_u8,
            ])),
            expected_refusal: Some(OfflineKitRefusal::InvalidBech32mEncoding),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("qr_reserved_flags_nonzero")),
            input: Some(OfflineKitMalformedInput::QrRecordBytes({
                let mut record = build_encoded_encrypted_paper_qr_record(
                    EncodedEncryptedPaperQrRecordOverrides::default(),
                )
                .record_bytes()
                .to_vec();
                if let Some(flags_slot) = record.get_mut(1) {
                    *flags_slot |= 0x80_u8;
                }
                record
            })),
            expected_refusal: Some(OfflineKitRefusal::InvalidBech32mEncoding),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("bech32m_empty_sequence")),
            input: Some(OfflineKitMalformedInput::Bech32mLines(Vec::new())),
            expected_refusal: Some(OfflineKitRefusal::IncompleteBech32mSequence {
                expected_chunks: 1,
                observed_chunks: 0,
            }),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("bech32m_line_length_exceeded_66")),
            input: Some(OfflineKitMalformedInput::Bech32mLines(vec![
                overlong_bech32m_line.clone(),
            ])),
            expected_refusal: Some(OfflineKitRefusal::Bech32mLineLengthExceeded {
                actual_chars: overlong_bech32m_line.len(),
                max_chars: MAX_BECH32M_LINE_CHARS,
            }),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("bech32m_mixed_case_rejected")),
            input: Some(OfflineKitMalformedInput::Bech32mLines(vec![String::from(
                "Ctrk11qpzry9x8gf2tvdw0s3jn54khce6mua7l",
            )])),
            expected_refusal: Some(OfflineKitRefusal::InvalidBech32mEncoding),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("label_control_char_rejected")),
            input: Some(OfflineKitMalformedInput::StorageLabel(String::from(
                "Safe\nInjected",
            ))),
            expected_refusal: Some(OfflineKitRefusal::CompanionSheetRenderFailed),
        }),
        build_offline_kit_regression_case(OfflineKitRegressionCaseOverrides {
            case_name: Some(String::from("label_overlong_129_bytes_rejected")),
            input: Some(OfflineKitMalformedInput::StorageLabel(
                "A".repeat(MAX_COMPANION_SHEET_LABEL_BYTES.saturating_add(1)),
            )),
            expected_refusal: Some(OfflineKitRefusal::CompanionSheetRenderFailed),
        }),
    ];

    if let Ok(lines) = oversized_reassembly_lines {
        cases.push(build_offline_kit_regression_case(
            OfflineKitRegressionCaseOverrides {
                case_name: Some(String::from("bech32m_reassembled_exceeds_450_bytes")),
                input: Some(OfflineKitMalformedInput::Bech32mLines(lines)),
                expected_refusal: Some(OfflineKitRefusal::QrCapacityExceeded {
                    actual_bytes: oversized_reassembled_payload.len(),
                    max_bytes: MAX_QR_V16_EC_M_BYTES,
                }),
            },
        ));
    }

    cases
}

//! Unit tests, persisted regression replay, and `proptest` suites covering companion-sheet and encrypted paper QR kit rendering in [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use proptest::proptest;
use proptest::test_runner::{Config as ProptestConfig, FileFailurePersistence};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};

use crate::error::{IdentityLifecycleError, OfflineKitRefusal, RecoveryBundleRefusal};
use crate::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, RecoveryBundleAadHeaderOverrides,
    build_admitted_recovery_bundle, build_recovery_bundle_aad_header,
};

use super::{
    COMPANION_SHEET_ANTI_RESET_WARNING, COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER,
    CompanionSheetRenderParamsOverrides, CompanionSheetWithFingerprintParamsOverrides,
    EncryptedPaperQrKitRenderParamsOverrides, MAX_BECH32M_LINE_CHARS,
    MAX_COMPANION_SHEET_HTML_BYTES, MAX_COMPANION_SHEET_LABEL_BYTES,
    MAX_COMPANION_SHEET_TEXT_BYTES, MAX_QR_V16_EC_Q_BYTES, OfflineKitHashDeps, OfflineKitKind,
    OfflineKitMalformedInput, QrErrorCorrectionLevel, arb_malformed_offline_kit_input,
    arb_valid_offline_kit_bundle, build_companion_sheet_render_params,
    build_companion_sheet_with_fingerprint_params, build_encrypted_paper_qr_kit_render_params,
    decode_chunked_bech32m_lines, decode_encrypted_paper_qr_record, encode_chunked_bech32m_lines,
    encode_encrypted_paper_qr_record, persisted_offline_kit_regression_cases,
    render_companion_sheet, render_companion_sheet_with_fingerprint, render_encrypted_paper_qr_kit,
};

fn wire_ct_merkle_hashing_deps() -> HashingCallDeps {
    let settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    });
    let mut members = BTreeMap::new();
    if let Ok(admitted_settings) = settings {
        let decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
            member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
            admitted_settings: Some(admitted_settings),
        });
        if let Ok(d) = decl {
            let member_decl = d.member_declaration().clone();
            let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
                settings: admitted_settings,
                declaration: d,
            });
            members.insert(
                HashingIdentifier::CtMerkle,
                HashingCallMember {
                    declaration: member_decl,
                    port: Arc::new(concrete),
                },
            );
        }
    }
    HashingCallDeps { members }
}

/// Covers: IW-05, IC-10, CR-07, XA-01, BRANCH-COMPANION-PURE-PLAINTEXT-SECRET-REFUSED, BRANCH-COMPANION-PURE-LABEL-OR-SIZE-REFUSED, BRANCH-COMPANION-PURE-RENDERED
/// Contract: render_companion_sheet_with_fingerprint refuses any SecretWrapper, refuses empty/whitespace/control-char/overlong labels, and renders HTML-escaped WCAG 2.2 AA HTML5 plus exact IC-10 UTF-8 CLI parity.
/// Arrange: an admitted bundle, a forbidden SecretWrapper, invalid storage labels, and a valid label containing HTML metacharacters.
/// Act: call render_companion_sheet_with_fingerprint across the secret refusal, invalid labels, and valid HTML-metacharacter label.
/// Assert: secret returns PlaintextHolderSeedForbidden, invalid labels return CompanionSheetRenderFailed, and valid render escapes HTML while sharing fingerprint, anti-reset warning, and blank passphrase box across HTML and CLI text.
#[test]
fn companion_sheet_pure_refusals_and_html_cli_parity() {
    // Arrange
    let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x99_u8; 32]),
    });
    let overlong_label = "L".repeat(MAX_COMPANION_SHEET_LABEL_BYTES.saturating_add(1));

    // Act
    let r_secret =
        render_companion_sheet_with_fingerprint(build_companion_sheet_with_fingerprint_params(
            &bundle,
            CompanionSheetWithFingerprintParamsOverrides {
                forbidden_plaintext_secret: Some(Some(&secret)),
                ..CompanionSheetWithFingerprintParamsOverrides::default()
            },
        ));
    let r_empty =
        render_companion_sheet_with_fingerprint(build_companion_sheet_with_fingerprint_params(
            &bundle,
            CompanionSheetWithFingerprintParamsOverrides {
                storage_label: Some(Some("   ")),
                ..CompanionSheetWithFingerprintParamsOverrides::default()
            },
        ));
    let r_ctrl =
        render_companion_sheet_with_fingerprint(build_companion_sheet_with_fingerprint_params(
            &bundle,
            CompanionSheetWithFingerprintParamsOverrides {
                storage_label: Some(Some("Binder\x07A")),
                ..CompanionSheetWithFingerprintParamsOverrides::default()
            },
        ));
    let r_overlong =
        render_companion_sheet_with_fingerprint(build_companion_sheet_with_fingerprint_params(
            &bundle,
            CompanionSheetWithFingerprintParamsOverrides {
                storage_label: Some(Some(overlong_label.as_str())),
                ..CompanionSheetWithFingerprintParamsOverrides::default()
            },
        ));
    let rendered =
        render_companion_sheet_with_fingerprint(build_companion_sheet_with_fingerprint_params(
            &bundle,
            CompanionSheetWithFingerprintParamsOverrides {
                storage_label: Some(Some("Vault <A> & \"B\"")),
                ..CompanionSheetWithFingerprintParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(
        r_secret,
        Err(OfflineKitRefusal::PlaintextHolderSeedForbidden)
    );
    assert_eq!(r_empty, Err(OfflineKitRefusal::CompanionSheetRenderFailed));
    assert_eq!(r_ctrl, Err(OfflineKitRefusal::CompanionSheetRenderFailed));
    assert_eq!(
        r_overlong,
        Err(OfflineKitRefusal::CompanionSheetRenderFailed)
    );
    assert!(rendered.is_ok());
    if let Ok(sheet) = rendered {
        assert_eq!(sheet.kit_kind(), OfflineKitKind::CompanionSheet);
        assert_eq!(sheet.bundle_fingerprint_hex().len(), 128);
        assert!(sheet.html_document().len() <= MAX_COMPANION_SHEET_HTML_BYTES);
        assert!(sheet.utf8_cli_text().len() <= MAX_COMPANION_SHEET_TEXT_BYTES);
        assert!(sheet.html_document().contains("lang=\"en\""));
        assert!(
            sheet
                .html_document()
                .contains("Vault &lt;A&gt; &amp; &quot;B&quot;")
        );
        assert!(sheet.utf8_cli_text().contains("Vault <A> & \"B\""));
        assert!(
            sheet
                .html_document()
                .contains(COMPANION_SHEET_ANTI_RESET_WARNING)
        );
        assert!(
            sheet
                .utf8_cli_text()
                .contains(COMPANION_SHEET_ANTI_RESET_WARNING)
        );
        assert!(
            sheet
                .html_document()
                .contains(COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER)
        );
        assert!(
            sheet
                .utf8_cli_text()
                .contains(COMPANION_SHEET_BLANK_PASSPHRASE_BOX_MARKER)
        );
        assert!(
            sheet
                .html_document()
                .contains(sheet.bundle_fingerprint_hex())
        );
        assert!(
            sheet
                .utf8_cli_text()
                .contains(sheet.bundle_fingerprint_hex())
        );
    }
} // companion_sheet_pure_refusals_and_html_cli_parity

/// Covers: IW-05, IC-10, CR-07, XA-01, BRANCH-RENDER-KIT-PLAINTEXT-SECRET-REFUSED, BRANCH-RENDER-KIT-BUNDLE-PARSE-REFUSED, BRANCH-RENDER-KIT-HASHING-ERROR, BRANCH-RENDER-COMPANION-SHEET-SUCCESS
/// Contract: render_companion_sheet refuses plaintext secrets ahead of parsing, refuses invalid JSON via RecoveryBundle, boxes hashing-port failures unchanged into IdentityLifecycleError::Hashing, and renders a fingerprinted companion sheet via wired CtMerkle.
/// Arrange: wired CtMerkle HashingCallDeps, an empty HashingCallDeps to trigger a HashingError, valid canonical bundle JSON, invalid JSON, and a forbidden SecretWrapper.
/// Act: invoke render_companion_sheet across all four paths.
/// Assert: secret returns OfflineKit(PlaintextHolderSeedForbidden), bad JSON returns RecoveryBundle(MalformedSyntax), missing hashing member returns Hashing(_), and valid call returns Ok(RenderedCompanionSheet).
#[test]
fn render_companion_sheet_hashing_and_refusal_paths() {
    // Arrange
    let hashing_deps = wire_ct_merkle_hashing_deps();
    let empty_hashing_deps = HashingCallDeps {
        members: BTreeMap::new(),
    };
    let deps = OfflineKitHashDeps {
        hashing: &hashing_deps,
    };
    let missing_deps = OfflineKitHashDeps {
        hashing: &empty_hashing_deps,
    };
    let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
    let json_bytes = bundle.to_canonical_json_bytes().unwrap_or_default();
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x44_u8; 32]),
    });

    // Act
    let r_secret = render_companion_sheet(
        &deps,
        build_companion_sheet_render_params(
            &json_bytes,
            CompanionSheetRenderParamsOverrides {
                forbidden_plaintext_secret: Some(Some(&secret)),
                ..CompanionSheetRenderParamsOverrides::default()
            },
        ),
    );
    let r_bad_json = render_companion_sheet(
        &deps,
        build_companion_sheet_render_params(
            b"{not-valid-json",
            CompanionSheetRenderParamsOverrides::default(),
        ),
    );
    let r_hash_err = render_companion_sheet(
        &missing_deps,
        build_companion_sheet_render_params(
            &json_bytes,
            CompanionSheetRenderParamsOverrides::default(),
        ),
    );
    let r_ok = render_companion_sheet(
        &deps,
        build_companion_sheet_render_params(
            &json_bytes,
            CompanionSheetRenderParamsOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        r_secret,
        Err(IdentityLifecycleError::OfflineKit(
            OfflineKitRefusal::PlaintextHolderSeedForbidden
        ))
    );
    assert_eq!(
        r_bad_json,
        Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::MalformedSyntax
        ))
    );
    assert!(matches!(
        r_hash_err,
        Err(IdentityLifecycleError::Hashing(_))
    ));
    assert!(r_ok.is_ok());
    if let Ok(sheet) = r_ok {
        assert_eq!(sheet.kit_kind(), OfflineKitKind::CompanionSheet);
        assert_eq!(sheet.bundle_fingerprint_hex().len(), 128);
    }
} // render_companion_sheet_hashing_and_refusal_paths

/// Covers: IW-05, IC-10, CR-07, XA-01, BRANCH-RENDER-ENCRYPTED-PAPER-QR-SUCCESS-OR-CAPACITY-REFUSED
/// Contract: render_encrypted_paper_qr_kit renders full HTML (<pre> Bech32m alternative) + UTF-8 CLI parity + lossless QR/Bech32m round-trip on fitting bundles and refuses over-capacity Quartile bundles with QrCapacityExceeded.
/// Arrange: wired CtMerkle HashingCallDeps, a standard EvmBytes20 bundle JSON, and a ProtocolBytes64 bundle JSON exceeding Quartile capacity.
/// Act: invoke render_encrypted_paper_qr_kit for the EvmBytes20 bundle under Medium and the ProtocolBytes64 bundle under Quartile, and round-trip decode the emitted Bech32m lines into AdmittedRecoveryBundle.
/// Assert: Medium render succeeds with <= 65-char lines embedded in HTML <pre> and CLI text and decodes back to the exact bundle; Quartile over-capacity returns OfflineKit(QrCapacityExceeded).
#[test]
fn render_encrypted_paper_qr_kit_success_and_capacity_refusal() {
    // Arrange
    let hashing_deps = wire_ct_merkle_hashing_deps();
    let deps = OfflineKitHashDeps {
        hashing: &hashing_deps,
    };
    let evm_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());
    let evm_json = evm_bundle.to_canonical_json_bytes().unwrap_or_default();
    let pq_header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides {
        principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        principal_id: Some(vec![0x66_u8; BYTES64_IDENTIFIER_BYTES]),
        ..RecoveryBundleAadHeaderOverrides::default()
    });
    let pq_bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        header: Some(pq_header),
        ..AdmittedRecoveryBundleOverrides::default()
    });
    let pq_json = pq_bundle.to_canonical_json_bytes().unwrap_or_default();

    // Act
    let r_ok = render_encrypted_paper_qr_kit(
        &deps,
        build_encrypted_paper_qr_kit_render_params(
            &evm_json,
            EncryptedPaperQrKitRenderParamsOverrides {
                ec_level: Some(QrErrorCorrectionLevel::Medium),
                ..EncryptedPaperQrKitRenderParamsOverrides::default()
            },
        ),
    );
    let r_overcap = render_encrypted_paper_qr_kit(
        &deps,
        build_encrypted_paper_qr_kit_render_params(
            &pq_json,
            EncryptedPaperQrKitRenderParamsOverrides {
                ec_level: Some(QrErrorCorrectionLevel::Quartile),
                ..EncryptedPaperQrKitRenderParamsOverrides::default()
            },
        ),
    );

    // Assert
    assert!(r_ok.is_ok());
    if let Ok(kit) = r_ok {
        assert_eq!(kit.kit_kind(), OfflineKitKind::EncryptedPaperQr);
        assert_eq!(
            kit.companion_sheet().kit_kind(),
            OfflineKitKind::CompanionSheet
        );
        assert!(
            kit.bech32m_lines()
                .iter()
                .all(|l| l.len() <= MAX_BECH32M_LINE_CHARS)
        );
        assert!(kit.html_document().contains("<pre"));
        for line in kit.bech32m_lines() {
            assert!(kit.html_document().contains(line.as_str()));
            assert!(kit.utf8_cli_text().contains(line.as_str()));
        }
        let line_refs: Vec<&str> = kit.bech32m_lines().iter().map(String::as_str).collect();
        let reassembled = decode_chunked_bech32m_lines(&line_refs);
        assert_eq!(reassembled.as_deref(), Ok(kit.qr_record().record_bytes()));
        if let Ok(raw) = reassembled {
            assert_eq!(decode_encrypted_paper_qr_record(&raw), Ok(evm_bundle));
        }
    }
    assert!(matches!(
        r_overcap,
        Err(IdentityLifecycleError::OfflineKit(
            OfflineKitRefusal::QrCapacityExceeded {
                actual_bytes,
                max_bytes: MAX_QR_V16_EC_Q_BYTES,
            }
        )) if actual_bytes > MAX_QR_V16_EC_Q_BYTES
    ));
} // render_encrypted_paper_qr_kit_success_and_capacity_refusal

/// Covers: IW-05, IC-10, CR-07, XA-01, BRANCH-QR-DECODE-FORBIDDEN-PLAINTEXT-TAG, BRANCH-QR-DECODE-CAPACITY-EXCEEDED, BRANCH-QR-DECODE-MALFORMED-RECORD, BRANCH-BECH32M-DECODE-EMPTY-INPUT, BRANCH-BECH32M-DECODE-LINE-LENGTH-EXCEEDED, BRANCH-BECH32M-DECODE-INVALID-ENCODING-OR-HEADER, BRANCH-BECH32M-DECODE-CAPACITY-EXCEEDED, BRANCH-COMPANION-PURE-LABEL-OR-SIZE-REFUSED
/// Contract: Every persisted OfflineKitRegressionCase replays deterministically to its exact expected OfflineKitRefusal.
/// Arrange: persisted_offline_kit_regression_cases() and a valid baseline bundle for storage-label replay.
/// Act: replay each regression case through its matching public decoder or pure renderer.
/// Assert: every regression case produces Err(case.expected_refusal) identically.
#[test]
fn replay_persisted_offline_kit_regression_cases() {
    // Arrange
    let cases = persisted_offline_kit_regression_cases();
    let baseline = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());

    // Act
    let results: Vec<(String, OfflineKitRefusal, Result<(), OfflineKitRefusal>)> = cases
        .into_iter()
        .map(|case| {
            let outcome = match case.input {
                OfflineKitMalformedInput::QrRecordBytes(bytes) => {
                    decode_encrypted_paper_qr_record(&bytes).map(|_| ())
                }
                OfflineKitMalformedInput::Bech32mLines(lines) => {
                    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
                    decode_chunked_bech32m_lines(&refs).map(|_| ())
                }
                OfflineKitMalformedInput::StorageLabel(label) => {
                    render_companion_sheet_with_fingerprint(
                        build_companion_sheet_with_fingerprint_params(
                            &baseline,
                            CompanionSheetWithFingerprintParamsOverrides {
                                storage_label: Some(Some(label.as_str())),
                                ..CompanionSheetWithFingerprintParamsOverrides::default()
                            },
                        ),
                    )
                    .map(|_| ())
                }
            };
            (case.case_name, case.expected_refusal, outcome)
        })
        .collect();

    // Assert
    assert!(!results.is_empty());
    for (case_name, expected, actual) in results {
        assert_eq!(actual, Err(expected), "regression case failed: {case_name}");
    }
} // replay_persisted_offline_kit_regression_cases

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..ProptestConfig::default()
    })]

    /// Covers: IW-05, IC-10, CR-07, XA-01, BRANCH-QR-ENCODE-SUCCESS, BRANCH-QR-ENCODE-CAPACITY-EXCEEDED, BRANCH-QR-DECODE-VALID, BRANCH-BECH32M-ENCODE-CHUNKED-LINES, BRANCH-BECH32M-DECODE-REASSEMBLED, BRANCH-COMPANION-PURE-RENDERED
    /// Contract: Every generated OfflineKitValidSample renders a valid companion sheet and either encodes + Bech32m-chunks + decodes losslessly or refuses cleanly with QrCapacityExceeded when exceeding Quartile capacity.
    /// Arrange: seeded OfflineKitValidSample from arb_valid_offline_kit_bundle().
    /// Act: render companion sheet, encode encrypted paper QR record, chunk to Bech32m, reassemble, and decode back.
    /// Assert: companion sheet renders cleanly; fitting bundles round-trip losslessly with <= 65-char Bech32m lines, and over-capacity Quartile bundles return QrCapacityExceeded.
    #[test]
    fn proptest_valid_offline_kit_roundtrip(sample in arb_valid_offline_kit_bundle()) {
        // Arrange
        let label_ref = sample.storage_label.as_deref();
        let sheet_params = build_companion_sheet_with_fingerprint_params(
            &sample.bundle,
            CompanionSheetWithFingerprintParamsOverrides {
                storage_label: Some(label_ref),
                ..CompanionSheetWithFingerprintParamsOverrides::default()
            },
        );

        // Act
        let sheet = render_companion_sheet_with_fingerprint(sheet_params);
        let qr_result = encode_encrypted_paper_qr_record(&sample.bundle, sample.ec_level);

        // Assert
        assert!(sheet.is_ok());
        match qr_result {
            Ok(encoded) => {
                let bech = encode_chunked_bech32m_lines(encoded.record_bytes());
                assert!(bech.is_ok());
                if let Ok(lines) = bech {
                    assert!(lines.iter().all(|l| l.len() <= MAX_BECH32M_LINE_CHARS));
                    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
                    let reassembled = decode_chunked_bech32m_lines(&refs);
                    assert_eq!(reassembled.as_deref(), Ok(encoded.record_bytes()));
                    if let Ok(raw) = reassembled {
                        assert_eq!(decode_encrypted_paper_qr_record(&raw), Ok(sample.bundle));
                    }
                }
            }
            Err(OfflineKitRefusal::QrCapacityExceeded {
                actual_bytes,
                max_bytes,
            }) => {
                assert_eq!(max_bytes, sample.ec_level.max_v16_bytes());
                assert!(actual_bytes > max_bytes);
            }
            Err(
                refusal @ (OfflineKitRefusal::PlaintextHolderSeedForbidden
                | OfflineKitRefusal::InvalidBech32mEncoding
                | OfflineKitRefusal::Bech32mLineLengthExceeded { .. }
                | OfflineKitRefusal::IncompleteBech32mSequence { .. }
                | OfflineKitRefusal::CompanionSheetRenderFailed),
            ) => {
                assert_eq!(
                    refusal,
                    OfflineKitRefusal::QrCapacityExceeded {
                        actual_bytes: 0,
                        max_bytes: sample.ec_level.max_v16_bytes(),
                    }
                );
            }
        }
    } // proptest_valid_offline_kit_roundtrip

    /// Covers: IW-05, CR-07, XA-01, BRANCH-QR-DECODE-FORBIDDEN-PLAINTEXT-TAG, BRANCH-QR-DECODE-CAPACITY-EXCEEDED, BRANCH-QR-DECODE-MALFORMED-RECORD, BRANCH-BECH32M-DECODE-EMPTY-INPUT, BRANCH-BECH32M-DECODE-LINE-LENGTH-EXCEEDED, BRANCH-BECH32M-DECODE-INVALID-ENCODING-OR-HEADER, BRANCH-BECH32M-DECODE-INCOMPLETE-SEQUENCE, BRANCH-BECH32M-DECODE-CAPACITY-EXCEEDED, BRANCH-COMPANION-PURE-LABEL-OR-SIZE-REFUSED
    /// Contract: Every malformed specimen from arb_malformed_offline_kit_input() is refused fail-closed without panicking.
    /// Arrange: shrinking OfflineKitMalformedInput specimen and a baseline bundle.
    /// Act: dispatch the specimen to decode_encrypted_paper_qr_record, decode_chunked_bech32m_lines, or render_companion_sheet_with_fingerprint.
    /// Assert: every malformed specimen yields Err(_).
    #[test]
    fn proptest_malformed_offline_kit_refused(malformed in arb_malformed_offline_kit_input()) {
        // Arrange
        let baseline = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default());

        // Act
        let refused = match malformed {
            OfflineKitMalformedInput::QrRecordBytes(bytes) => {
                decode_encrypted_paper_qr_record(&bytes).is_err()
            }
            OfflineKitMalformedInput::Bech32mLines(lines) => {
                let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
                decode_chunked_bech32m_lines(&refs).is_err()
            }
            OfflineKitMalformedInput::StorageLabel(label) => {
                render_companion_sheet_with_fingerprint(
                    build_companion_sheet_with_fingerprint_params(
                        &baseline,
                        CompanionSheetWithFingerprintParamsOverrides {
                            storage_label: Some(Some(label.as_str())),
                            ..CompanionSheetWithFingerprintParamsOverrides::default()
                        },
                    ),
                )
                .is_err()
            }
        };

        // Assert
        assert!(refused);
    } // proptest_malformed_offline_kit_refused
}

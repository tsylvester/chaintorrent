//! Unit tests for closed-set admission identifiers, secret key pattern projections, and boundary key classification in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use chain_port::declaration::PricedSettlementTier;
use pairing_stage_port::declaration::{
    PairingCommitRevealFormDescriptor, PairingSasConfirmationFormDescriptor,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use seed_host_port::declaration::ObjectSeedingDirective;

use crate::declaration::{
    ForbiddenSettingKind, ProtocolFixedFieldKind, SettingIdentifier,
    SettingsLoopbackPortConstructorParamsOverrides, TraceExportTargetIdentifier,
    build_settings_loopback_port,
};

use super::{
    ActiveTraceExportTarget, LoopbackHostKind, MAX_SETTING_KEY_BYTES, MetricsRetentionPreset,
    PublisherCatalogDisclosureKind, SecretKeyPatternKind, SettingsAdmissionKeyClassification,
    SettingsAdmissionTargetKind, ValidatedDeploymentTierFloor,
    ValidatedExplicitFirewallPortRangeConstructorParamsOverrides, ValidatedFirewallPortSelection,
    ValidatedObjectSeedingSpec, ValidatedPairingAntiGrindingPair,
    build_validated_explicit_firewall_port_range,
};

fn assert_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    let set: BTreeSet<T> = all.iter().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected, all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
}

/// Covers: ST-01, ST-03@v2, ST-08, XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed set's ALL array is strictly ascending in derived Ord and matches BTreeSet iteration order, and parameterized closed-set enums order deterministically by variant then fields.
/// Arrange: ALL slices of all seven unit closed sets plus representative variants and field-varying pairs of the four parameterized closed-set enums.
/// Act: compare adjacent ALL pairs, collect into BTreeSet, and compare parameterized enum variants and same-variant field values.
/// Assert: every ALL slice matches sorted BTreeSet order and parameterized enum comparisons follow variant-then-field ordering.
#[test]
fn closed_set_identifiers_and_parameterized_sums_have_canonical_order() {
    // Arrange
    let port_low = build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
        port: Some(12_000),
    });
    let port_high = build_settings_loopback_port(SettingsLoopbackPortConstructorParamsOverrides {
        port: Some(12_001),
    });
    let range = build_validated_explicit_firewall_port_range(
        ValidatedExplicitFirewallPortRangeConstructorParamsOverrides::default(),
    );

    // Act & Assert
    assert_strictly_ascending(&SettingsAdmissionTargetKind::ALL);
    assert_strictly_ascending(&SecretKeyPatternKind::ALL);
    assert_strictly_ascending(&LoopbackHostKind::ALL);
    assert_strictly_ascending(&PublisherCatalogDisclosureKind::ALL);
    assert_strictly_ascending(&ActiveTraceExportTarget::ALL);
    assert_strictly_ascending(&MetricsRetentionPreset::ALL);
    assert_strictly_ascending(&ValidatedPairingAntiGrindingPair::ALL);

    assert!(
        SettingsAdmissionKeyClassification::DeclaredSetting(SettingIdentifier::ConfigDirectoryRoot)
            < SettingsAdmissionKeyClassification::DeclaredSetting(
                SettingIdentifier::PlaintextCasRoot
            )
    );
    assert!(
        SettingsAdmissionKeyClassification::DeclaredSetting(SettingIdentifier::TemporaryRoot)
            < SettingsAdmissionKeyClassification::ProtocolFixedField(
                ProtocolFixedFieldKind::PieceGroupSize
            )
    );
    assert!(
        SettingsAdmissionKeyClassification::KeyCeilingExceeded { actual_bytes: 129 }
            < SettingsAdmissionKeyClassification::KeyCeilingExceeded { actual_bytes: 130 }
    );
    assert!(
        SettingsAdmissionKeyClassification::KeyCeilingExceeded { actual_bytes: 999 }
            < SettingsAdmissionKeyClassification::UnknownKey
    );

    assert!(
        ValidatedFirewallPortSelection::Random
            < ValidatedFirewallPortSelection::ExplicitPort { port: port_low }
    );
    assert!(
        ValidatedFirewallPortSelection::ExplicitPort { port: port_low }
            < ValidatedFirewallPortSelection::ExplicitPort { port: port_high }
    );
    assert!(
        ValidatedFirewallPortSelection::ExplicitPort { port: port_high }
            < ValidatedFirewallPortSelection::ExplicitRange { range }
    );

    assert!(
        ValidatedObjectSeedingSpec::ObligatedSeed
            < ValidatedObjectSeedingSpec::Voluntary {
                directive: ObjectSeedingDirective::Seed,
            }
    );
    assert!(
        ValidatedObjectSeedingSpec::Voluntary {
            directive: ObjectSeedingDirective::Seed,
        } < ValidatedObjectSeedingSpec::Voluntary {
            directive: ObjectSeedingDirective::DoNotSeed,
        }
    );

    assert!(
        ValidatedDeploymentTierFloor::Unpriced {
            minimum_tier: SettlementTierIdentifier::Included,
        } < ValidatedDeploymentTierFloor::Unpriced {
            minimum_tier: SettlementTierIdentifier::Soft,
        }
    );
    assert!(
        ValidatedDeploymentTierFloor::Unpriced {
            minimum_tier: SettlementTierIdentifier::Settled,
        } < ValidatedDeploymentTierFloor::Priced {
            minimum_tier: PricedSettlementTier::Soft,
        }
    );
    assert!(
        ValidatedDeploymentTierFloor::Priced {
            minimum_tier: PricedSettlementTier::Soft,
        } < ValidatedDeploymentTierFloor::Priced {
            minimum_tier: PricedSettlementTier::Hard,
        }
    );
} // closed_set_identifiers_and_parameterized_sums_have_canonical_order

/// Covers: ST-03@v2, LC-03, XA-02, XA-11, BRANCH-ADMISSION-IDENTIFIER-SPELLING
/// Contract: every closed admission identifier variant maps to its distinct canonical snake-case spelling and exact upstream projection.
/// Arrange: every variant across all seven closed admission identifier enums.
/// Act: invoke name() and each type's domain projection method across every variant.
/// Assert: all names are distinct and exact, and every projection matches its declared upstream value.
#[test]
fn admission_identifiers_expose_canonical_spellings_and_projections() {
    // Arrange & Act
    let target_names: Vec<&str> = SettingsAdmissionTargetKind::ALL
        .into_iter()
        .map(SettingsAdmissionTargetKind::name)
        .collect();
    let secret_names: Vec<&str> = SecretKeyPatternKind::ALL
        .into_iter()
        .map(SecretKeyPatternKind::name)
        .collect();
    let loopback_literals: Vec<(&str, &str)> = LoopbackHostKind::ALL
        .into_iter()
        .map(|h| (h.name(), h.host_literal()))
        .collect();
    let disclosure_flags: Vec<(&str, bool)> = PublisherCatalogDisclosureKind::ALL
        .into_iter()
        .map(|d| (d.name(), d.is_public_plaintext()))
        .collect();
    let export_targets: Vec<(&str, TraceExportTargetIdentifier)> = ActiveTraceExportTarget::ALL
        .into_iter()
        .map(|t| (t.name(), t.into_trace_export_target()))
        .collect();
    let retention_presets: Vec<(&str, u32)> = MetricsRetentionPreset::ALL
        .into_iter()
        .map(|p| (p.name(), p.hours()))
        .collect();
    let pairing_pairs: Vec<(
        &str,
        PairingCommitRevealFormDescriptor,
        PairingSasConfirmationFormDescriptor,
    )> = ValidatedPairingAntiGrindingPair::ALL
        .into_iter()
        .map(|p| (p.name(), p.commit_reveal_form(), p.sas_confirmation_form()))
        .collect();

    // Assert
    assert_eq!(
        target_names,
        vec![
            "declared_setting",
            "protocol_fixed_field",
            "forbidden_setting",
            "secret_key_pattern",
            "key_ceiling_exceeded",
            "unknown_key",
        ]
    );
    assert_eq!(
        secret_names,
        vec![
            "private_key",
            "secret_key",
            "holder_seed",
            "mnemonic",
            "passphrase",
            "auth_token",
            "credential_material",
            "decrypted_credential",
            "piece_group_key",
            "wrapping_key",
            "issuance_secret",
        ]
    );
    assert_eq!(
        loopback_literals,
        vec![
            ("127.0.0.1", "127.0.0.1"),
            ("[::1]", "[::1]"),
            ("localhost", "localhost"),
        ]
    );
    assert_eq!(
        disclosure_flags,
        vec![
            ("public_plaintext", true),
            ("confidential_encrypted", false),
        ]
    );
    assert_eq!(
        export_targets,
        vec![
            (
                "otlp_grpc_tls13",
                TraceExportTargetIdentifier::OtlpGrpcTls13
            ),
            (
                "otlp_http_tls13",
                TraceExportTargetIdentifier::OtlpHttpTls13
            ),
        ]
    );
    assert_eq!(
        retention_presets,
        vec![
            ("one_day_24h", 24),
            ("seven_days_168h", 168),
            ("thirty_days_720h", 720),
            ("one_year_8760h", 8_760),
        ]
    );
    assert_eq!(
        pairing_pairs,
        vec![
            (
                "qr_512_with_out_of_band_presence",
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
                PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
            ),
            (
                "qr_512_with_interactive_sas",
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            ),
            (
                "commit_then_reveal_with_interactive_sas",
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            ),
        ]
    );
} // admission_identifiers_expose_canonical_spellings_and_projections

/// Covers: ST-03@v2, ST-08, BRANCH-SECRET-KEY-PATTERN-PROJECTION
/// Contract: SecretKeyPatternKind projects HolderSeed, WrappingKey, IssuanceSecret to CustodyProtected, DecryptedCredential and PieceGroupKey to MemoryOnly, and generic secret tokens to (None, None).
/// Arrange: all eleven SecretKeyPatternKind variants.
/// Act: evaluate (secret_material_kind(), custody_class()) for each variant.
/// Assert: exact expected (Option<SecretMaterialKind>, Option<SecretCustodyClass>) tuples hold across all eleven variants.
#[test]
fn secret_key_pattern_projects_material_kind_and_custody_class() {
    // Arrange
    let expected = [
        (SecretKeyPatternKind::PrivateKey, None, None),
        (SecretKeyPatternKind::SecretKey, None, None),
        (
            SecretKeyPatternKind::HolderSeed,
            Some(SecretMaterialKind::HolderSeed),
            Some(SecretCustodyClass::CustodyProtected),
        ),
        (SecretKeyPatternKind::Mnemonic, None, None),
        (SecretKeyPatternKind::Passphrase, None, None),
        (SecretKeyPatternKind::AuthToken, None, None),
        (SecretKeyPatternKind::CredentialMaterial, None, None),
        (
            SecretKeyPatternKind::DecryptedCredential,
            Some(SecretMaterialKind::DecryptedCredential),
            Some(SecretCustodyClass::MemoryOnly),
        ),
        (
            SecretKeyPatternKind::PieceGroupKey,
            Some(SecretMaterialKind::PieceGroupKey),
            Some(SecretCustodyClass::MemoryOnly),
        ),
        (
            SecretKeyPatternKind::WrappingKey,
            Some(SecretMaterialKind::WrappingKey),
            Some(SecretCustodyClass::CustodyProtected),
        ),
        (
            SecretKeyPatternKind::IssuanceSecret,
            Some(SecretMaterialKind::IssuanceSecret),
            Some(SecretCustodyClass::CustodyProtected),
        ),
    ];

    // Act & Assert
    for (pattern, expected_kind, expected_class) in expected {
        assert_eq!(pattern.secret_material_kind(), expected_kind);
        assert_eq!(pattern.custody_class(), expected_class);
        if let Some(kind) = expected_kind {
            assert_eq!(expected_class, Some(kind.custody_class()));
        }
    }
} // secret_key_pattern_projects_material_kind_and_custody_class

/// Covers: ST-01, ST-03@v2, ST-08, XA-01, FF-04, LC-03, LC-11, S40, X31, X33, XA-11, BRANCH-KEY-CLASSIFY-CEILING-EXCEEDED, BRANCH-KEY-CLASSIFY-FORBIDDEN-SETTING, BRANCH-KEY-CLASSIFY-PROTOCOL-FIXED, BRANCH-KEY-CLASSIFY-SECRET-PATTERN, BRANCH-KEY-CLASSIFY-DECLARED-SETTING, BRANCH-KEY-CLASSIFY-UNKNOWN, BRANCH-KEY-CLASSIFY-TARGET-KIND-PROJECTION
/// Contract: SettingsAdmissionKeyClassification::classify checks key byte ceiling first, then classifies every forbidden setting, protocol-fixed field, SecretMaterialKind/SecretKeyPatternKind token, declared setting, and unknown/empty key, with bijective target_kind projection.
/// Arrange: oversized key, all 14 ForbiddenSettingKind names, all 7 ProtocolFixedFieldKind names, all 16 SecretMaterialKind names, all 11 SecretKeyPatternKind names plus compound secret keys, all 70 SettingIdentifier names, and empty/unknown keys.
/// Act: classify every key via SettingsAdmissionKeyClassification::classify and call target_kind().
/// Assert: every key classifies into its exact expected variant and matching SettingsAdmissionTargetKind.
#[test]
fn key_classification_partitions_ceiling_forbidden_fixed_secret_declared_and_unknown() {
    // Arrange
    let oversized_key = "x".repeat(MAX_SETTING_KEY_BYTES.saturating_add(1));

    // Act & Assert: ceiling first
    let ceiling = SettingsAdmissionKeyClassification::classify(&oversized_key);
    assert_eq!(
        ceiling,
        SettingsAdmissionKeyClassification::KeyCeilingExceeded {
            actual_bytes: MAX_SETTING_KEY_BYTES.saturating_add(1),
        }
    );
    assert_eq!(
        ceiling.target_kind(),
        SettingsAdmissionTargetKind::KeyCeilingExceeded
    );

    // Act & Assert: all 14 forbidden settings
    for kind in ForbiddenSettingKind::ALL {
        let classified = SettingsAdmissionKeyClassification::classify(kind.name());
        assert_eq!(
            classified,
            SettingsAdmissionKeyClassification::ForbiddenSetting(kind)
        );
        assert_eq!(
            classified.target_kind(),
            SettingsAdmissionTargetKind::ForbiddenSetting
        );
    }

    // Act & Assert: all 7 protocol-fixed fields
    for field in ProtocolFixedFieldKind::ALL {
        let classified = SettingsAdmissionKeyClassification::classify(field.name());
        assert_eq!(
            classified,
            SettingsAdmissionKeyClassification::ProtocolFixedField(field)
        );
        assert_eq!(
            classified.target_kind(),
            SettingsAdmissionTargetKind::ProtocolFixedField
        );
    }

    // Act & Assert: all 16 SecretMaterialKind names
    for material in SecretMaterialKind::ALL {
        let classified = SettingsAdmissionKeyClassification::classify(material.name());
        assert_eq!(
            classified.target_kind(),
            SettingsAdmissionTargetKind::SecretKeyPattern
        );
        match classified {
            SettingsAdmissionKeyClassification::SecretKeyPattern {
                material_kind,
                custody_class,
                ..
            } => {
                assert_eq!(material_kind, Some(material));
                assert_eq!(custody_class, Some(material.custody_class()));
            }
            SettingsAdmissionKeyClassification::DeclaredSetting(_)
            | SettingsAdmissionKeyClassification::ProtocolFixedField(_)
            | SettingsAdmissionKeyClassification::ForbiddenSetting(_)
            | SettingsAdmissionKeyClassification::KeyCeilingExceeded { .. }
            | SettingsAdmissionKeyClassification::UnknownKey => {
                panic!("expected SecretKeyPattern for {}", material.name());
            }
        }
    }

    // Act & Assert: all 11 SecretKeyPatternKind names plus compound token matching
    for pattern in SecretKeyPatternKind::ALL {
        let classified = SettingsAdmissionKeyClassification::classify(pattern.name());
        assert_eq!(
            classified,
            SettingsAdmissionKeyClassification::SecretKeyPattern {
                pattern,
                material_kind: pattern.secret_material_kind(),
                custody_class: pattern.custody_class(),
            }
        );
        assert_eq!(
            classified.target_kind(),
            SettingsAdmissionTargetKind::SecretKeyPattern
        );
    }
    let compound_secret = SettingsAdmissionKeyClassification::classify("user_api_auth_token_v2");
    assert_eq!(
        compound_secret,
        SettingsAdmissionKeyClassification::SecretKeyPattern {
            pattern: SecretKeyPatternKind::AuthToken,
            material_kind: None,
            custody_class: None,
        }
    );

    // Act & Assert: all 70 declared catalogue settings
    for setting in SettingIdentifier::ALL {
        let classified = SettingsAdmissionKeyClassification::classify(setting.name());
        assert_eq!(
            classified,
            SettingsAdmissionKeyClassification::DeclaredSetting(setting)
        );
        assert_eq!(
            classified.target_kind(),
            SettingsAdmissionTargetKind::DeclaredSetting
        );
    }

    // Act & Assert: empty and unknown spellings
    for raw in ["", "unknown_setting", "CACHE_ONLY_MODE", "custom.toggle"] {
        let classified = SettingsAdmissionKeyClassification::classify(raw);
        assert_eq!(classified, SettingsAdmissionKeyClassification::UnknownKey);
        assert_eq!(
            classified.target_kind(),
            SettingsAdmissionTargetKind::UnknownKey
        );
    }
} // key_classification_partitions_ceiling_forbidden_fixed_secret_declared_and_unknown

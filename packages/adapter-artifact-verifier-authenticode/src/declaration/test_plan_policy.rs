//! Unit tests for `AuthenticodeVerifierDeclaration::check_plan_params` policy checks.

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    NativeArtifactRole, SignerKeyTrustRuleConstructorParamsOverrides,
    TrustedSignerKeyIdConstructorParamsOverrides, build_artifact_verifier_plan_params,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::settings::{
    AuthenticodeVerifierSettingsOverrides, build_authenticode_verifier_settings,
};

use super::{
    AuthenticodeDeclarationPolicyViolation, AuthenticodeVerifierDeclaration,
    AuthenticodeVerifierDeclarationOverrides, build_authenticode_verifier_declaration,
};

fn build_windows_plan_params(
    overrides: ArtifactVerifierPlanParamsConstructorParamsOverrides,
) -> ArtifactVerifierPlanParams {
    build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
        target_os: Some(overrides.target_os.unwrap_or(ArtifactTargetOs::Windows)),
        max_artifact_bytes: Some(overrides.max_artifact_bytes.unwrap_or(1_048_576)),
        max_signature_bundle_bytes: Some(overrides.max_signature_bundle_bytes.unwrap_or(8_192)),
        max_provenance_payload_bytes: Some(overrides.max_provenance_payload_bytes.unwrap_or(8_192)),
        ..overrides
    })
}

/// Covers: IC-02, S30@v2, BRANCH-CHECK-PLAN-TARGET-OS-NOT-WINDOWS
/// Contract: check_plan_params refuses Linux and Macos target OS fail-closed with TargetOsNotWindows ahead of all other checks.
/// Arrange: default Authenticode declaration and plan params targeting Linux and Macos.
/// Act: evaluate check_plan_params for Linux and Macos.
/// Assert: each returns exact Err(AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows { target_os }).
#[test]
fn check_plan_params_refuses_non_windows_target_os() {
    // Arrange
    let declaration = build_authenticode_verifier_declaration(
        AuthenticodeVerifierDeclarationOverrides::default(),
    );
    let cases = [ArtifactTargetOs::Linux, ArtifactTargetOs::Macos];

    for target_os in cases {
        let plan_params =
            build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
                target_os: Some(target_os),
                ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
            });

        // Act
        let outcome = declaration.check_plan_params(&plan_params);

        // Assert
        assert_eq!(
            outcome,
            Err(AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows { target_os })
        );
    }
}

/// Covers: IC-02, BRANCH-CHECK-PLAN-TARGET-ARCH-NOT-ALLOWED
/// Contract: check_plan_params refuses a Windows plan whose target_arch is excluded by operator-narrowed settings.
/// Arrange: Authenticode declaration admitting only X86_64 and Windows plan params requesting Aarch64.
/// Act: evaluate check_plan_params.
/// Assert: returns exact Err(TargetArchitectureNotAllowed { target_arch: Aarch64 }).
#[test]
fn check_plan_params_refuses_disallowed_target_architecture() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        allowed_target_architectures: Some(BTreeSet::from([ArtifactTargetArchitecture::X86_64])),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);
    let plan_params =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            target_arch: Some(ArtifactTargetArchitecture::Aarch64),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let outcome = declaration.check_plan_params(&plan_params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            AuthenticodeDeclarationPolicyViolation::TargetArchitectureNotAllowed {
                target_arch: ArtifactTargetArchitecture::Aarch64,
            }
        )
    );
}

/// Covers: SI-04@v2, IC-02, BRANCH-CHECK-PLAN-ARTIFACT-ROLE-NOT-ALLOWED
/// Contract: check_plan_params refuses a Windows plan whose expected_artifact_role is excluded by settings.
/// Arrange: Authenticode declaration admitting only StandaloneExecutable and Windows plan params requesting AtomicUpdatePackage.
/// Act: evaluate check_plan_params.
/// Assert: returns exact Err(ArtifactRoleNotAllowed { artifact_role: AtomicUpdatePackage }).
#[test]
fn check_plan_params_refuses_disallowed_artifact_role() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        allowed_artifact_roles: Some(BTreeSet::from([NativeArtifactRole::StandaloneExecutable])),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);
    let plan_params =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            expected_artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let outcome = declaration.check_plan_params(&plan_params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            AuthenticodeDeclarationPolicyViolation::ArtifactRoleNotAllowed {
                artifact_role: NativeArtifactRole::AtomicUpdatePackage,
            }
        )
    );
}

/// Covers: XA-08@v2, BRANCH-CHECK-PLAN-UPDATE-CHANNEL-NOT-ALLOWED
/// Contract: check_plan_params refuses a Windows plan whose required_update_channel is excluded by settings.
/// Arrange: default Authenticode declaration (Stable channel only) and Windows plan params requesting Candidate.
/// Act: evaluate check_plan_params.
/// Assert: returns exact Err(UpdateChannelNotAllowed { update_channel: Candidate }).
#[test]
fn check_plan_params_refuses_disallowed_update_channel() {
    // Arrange
    let declaration = build_authenticode_verifier_declaration(
        AuthenticodeVerifierDeclarationOverrides::default(),
    );
    let plan_params =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            required_update_channel: Some(ArtifactUpdateChannel::Candidate),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let outcome = declaration.check_plan_params(&plan_params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            AuthenticodeDeclarationPolicyViolation::UpdateChannelNotAllowed {
                update_channel: ArtifactUpdateChannel::Candidate,
            }
        )
    );
}

/// Covers: SI-04@v2, BRANCH-CHECK-PLAN-ARTIFACT-CEILING-EXCEEDS-SETTINGS
/// Contract: check_plan_params refuses a Windows plan whose max_artifact_bytes strictly exceeds settings.max_artifact_bytes.
/// Arrange: Authenticode declaration capped at 1_000_000 artifact bytes and Windows plan params requesting 1_000_001 bytes.
/// Act: evaluate check_plan_params.
/// Assert: returns exact Err(ArtifactByteCeilingExceedsSettings { plan_max_bytes: 1_000_001, settings_max_bytes: 1_000_000 }).
#[test]
fn check_plan_params_refuses_artifact_ceiling_exceeding_settings() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        max_artifact_bytes: Some(1_000_000),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);
    let plan_params =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            max_artifact_bytes: Some(1_000_001),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let outcome = declaration.check_plan_params(&plan_params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            AuthenticodeDeclarationPolicyViolation::ArtifactByteCeilingExceedsSettings {
                plan_max_bytes: 1_000_001,
                settings_max_bytes: 1_000_000,
            }
        )
    );
}

/// Covers: SI-04@v2, BRANCH-CHECK-PLAN-SIGNATURE-BUNDLE-CEILING-EXCEEDS-SETTINGS
/// Contract: check_plan_params refuses a Windows plan whose max_signature_bundle_bytes strictly exceeds settings.max_signature_bundle_bytes.
/// Arrange: Authenticode declaration capped at 4_096 signature-bundle bytes and Windows plan params requesting 4_097 bytes.
/// Act: evaluate check_plan_params.
/// Assert: returns exact Err(SignatureBundleByteCeilingExceedsSettings { plan_max_bytes: 4_097, settings_max_bytes: 4_096 }).
#[test]
fn check_plan_params_refuses_signature_bundle_ceiling_exceeding_settings() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        max_signature_bundle_bytes: Some(4_096),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);
    let plan_params =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            max_signature_bundle_bytes: Some(4_097),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let outcome = declaration.check_plan_params(&plan_params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            AuthenticodeDeclarationPolicyViolation::SignatureBundleByteCeilingExceedsSettings {
                plan_max_bytes: 4_097,
                settings_max_bytes: 4_096,
            }
        )
    );
}

/// Covers: SI-04@v2, XA-08@v2, BRANCH-CHECK-PLAN-PROVENANCE-CEILING-EXCEEDS-SETTINGS
/// Contract: check_plan_params refuses a Windows plan whose max_provenance_payload_bytes strictly exceeds settings.max_provenance_payload_bytes.
/// Arrange: Authenticode declaration capped at 2_048 provenance bytes and Windows plan params requesting 2_049 bytes.
/// Act: evaluate check_plan_params.
/// Assert: returns exact Err(ProvenancePayloadByteCeilingExceedsSettings { plan_max_bytes: 2_049, settings_max_bytes: 2_048 }).
#[test]
fn check_plan_params_refuses_provenance_ceiling_exceeding_settings() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        max_provenance_payload_bytes: Some(2_048),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);
    let plan_params =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            max_provenance_payload_bytes: Some(2_049),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let outcome = declaration.check_plan_params(&plan_params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            AuthenticodeDeclarationPolicyViolation::ProvenancePayloadByteCeilingExceedsSettings {
                plan_max_bytes: 2_049,
                settings_max_bytes: 2_048,
            }
        )
    );
}

/// Covers: XA-08@v2, BRANCH-CHECK-PLAN-TRUSTED-SIGNER-COUNT-EXCEEDS-SETTINGS
/// Contract: check_plan_params refuses a Windows plan whose trusted_signers count strictly exceeds settings.max_trusted_signer_keys.
/// Arrange: Authenticode declaration capped at 1 trusted signer key and Windows plan params carrying 2 distinct trusted signer keys.
/// Act: evaluate check_plan_params.
/// Assert: returns exact Err(TrustedSignerCountExceedsSettings { plan_signer_count: 2, settings_max_signers: 1 }).
#[test]
fn check_plan_params_refuses_trusted_signer_count_exceeding_settings() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        max_trusted_signer_keys: Some(1),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);
    let signer_a = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        key_commitment: Some([0x11; BYTES64_IDENTIFIER_BYTES]),
        ..TrustedSignerKeyIdConstructorParamsOverrides::default()
    });
    let signer_b = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        key_commitment: Some([0x22; BYTES64_IDENTIFIER_BYTES]),
        ..TrustedSignerKeyIdConstructorParamsOverrides::default()
    });
    let rule = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default());
    let plan_params =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            trusted_signers: Some(BTreeMap::from([(signer_a, rule), (signer_b, rule)])),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let outcome = declaration.check_plan_params(&plan_params);

    // Assert
    assert_eq!(
        outcome,
        Err(
            AuthenticodeDeclarationPolicyViolation::TrustedSignerCountExceedsSettings {
                plan_signer_count: 2,
                settings_max_signers: 1,
            }
        )
    );
}

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CHECK-PLAN-PARAMS-ADMITTED
/// Contract: check_plan_params admits a Windows plan whose architecture, role, and channel are in settings allowlists and whose payload ceilings and trusted-signer count are at or below settings bounds.
/// Arrange: Authenticode declaration with exact ceilings and 2-signer cap, and Windows plan params at exact equality boundary and strictly below boundary.
/// Act: evaluate check_plan_params for both boundary-equal and strictly-narrower plan params.
/// Assert: both return Ok(()).
#[test]
fn check_plan_params_admits_windows_plan_within_settings_bounds() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        allowed_target_architectures: Some(BTreeSet::from([ArtifactTargetArchitecture::Aarch64])),
        allowed_artifact_roles: Some(BTreeSet::from([NativeArtifactRole::SystemInstaller])),
        allowed_update_channels: Some(BTreeSet::from([ArtifactUpdateChannel::Rehearsal])),
        max_artifact_bytes: Some(2_000_000),
        max_signature_bundle_bytes: Some(8_192),
        max_provenance_payload_bytes: Some(4_096),
        max_trusted_signer_keys: Some(2),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);
    let signer_a = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        key_commitment: Some([0x33; BYTES64_IDENTIFIER_BYTES]),
        ..TrustedSignerKeyIdConstructorParamsOverrides::default()
    });
    let signer_b = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        key_commitment: Some([0x44; BYTES64_IDENTIFIER_BYTES]),
        ..TrustedSignerKeyIdConstructorParamsOverrides::default()
    });
    let rule = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default());
    let exact_boundary_plan =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            target_os: Some(ArtifactTargetOs::Windows),
            target_arch: Some(ArtifactTargetArchitecture::Aarch64),
            expected_artifact_role: Some(NativeArtifactRole::SystemInstaller),
            required_update_channel: Some(ArtifactUpdateChannel::Rehearsal),
            max_artifact_bytes: Some(2_000_000),
            max_signature_bundle_bytes: Some(8_192),
            max_provenance_payload_bytes: Some(4_096),
            trusted_signers: Some(BTreeMap::from([(signer_a, rule), (signer_b, rule)])),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });
    let stricter_plan =
        build_windows_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            target_os: Some(ArtifactTargetOs::Windows),
            target_arch: Some(ArtifactTargetArchitecture::Aarch64),
            expected_artifact_role: Some(NativeArtifactRole::SystemInstaller),
            required_update_channel: Some(ArtifactUpdateChannel::Rehearsal),
            max_artifact_bytes: Some(1_000_000),
            max_signature_bundle_bytes: Some(4_096),
            max_provenance_payload_bytes: Some(2_048),
            trusted_signers: Some(BTreeMap::from([(signer_a, rule)])),
            ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
        });

    // Act
    let exact_outcome = declaration.check_plan_params(&exact_boundary_plan);
    let stricter_outcome = declaration.check_plan_params(&stricter_plan);

    // Assert
    assert_eq!(exact_outcome, Ok(()));
    assert_eq!(stricter_outcome, Ok(()));
}

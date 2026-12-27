//! Unit tests for `adapter-artifact-verifier-authenticode::declaration` covering canonical port declaration, settings-bound declaration construction, and `AuthenticodeDeclarationPolicyViolation` formatting.

use std::collections::BTreeSet;
use std::error::Error as StdError;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrashRepetition, ArtifactVerifierCrossSlotRelation,
    ArtifactVerifierIdentifier, ArtifactVerifierInnerSelectionPolicy,
    ArtifactVerifierSideEffectDeclaration, NativeArtifactRole, SignedArtifactBundleFormDescriptor,
    VerifiedArtifactAttestationFormDescriptor, VerifiedAttestationSlotInheritance,
};
use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::settings::{
    AUTHENTICODE_VERIFIER_BUNDLE_FORM, AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER,
    AUTHENTICODE_VERIFIER_PROVENANCE_FORM, AUTHENTICODE_VERIFIER_TARGET_OS,
    AuthenticodeRevocationCheckMode, AuthenticodeVerifierSettingsOverrides,
    build_authenticode_verifier_settings,
};

use super::{
    AUTHENTICODE_INNER_SELECTION_POLICY, AUTHENTICODE_OUTPUT_INHERITANCE,
    AUTHENTICODE_SIDE_EFFECT_DECLARATION, AuthenticodeDeclarationPolicyViolation,
    AuthenticodeVerifierDeclaration, AuthenticodeVerifierDeclarationOverrides,
    DeclareAuthenticodeVerifierDeps, DeclareAuthenticodeVerifierFn,
    DeclareAuthenticodeVerifierParams, DeclareAuthenticodeVerifierPayloadOverrides,
    build_authenticode_verifier_declaration, build_declare_authenticode_verifier_payload,
    declare_authenticode_verifier, mock_declare_authenticode_verifier,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CANONICAL-PORT-DECLARATION
/// Contract: AuthenticodeVerifierDeclaration::canonical_port_declaration returns the canonical Windows-only Authenticode ArtifactVerifierDeclaration infallibly and static posture constants match port declarations.
/// Arrange: expected canonical sets and static posture constants for Authenticode.
/// Act: invoke AuthenticodeVerifierDeclaration::canonical_port_declaration and inspect static constants and thread-safety bounds.
/// Assert: identifier, bundle/provenance forms, Windows-only OS set, ALL slot sets, canonical output inheritance, ZeroInnerFamilies, and NonIrreversiblePreExecutionCheck match exactly.
#[test]
fn canonical_port_declaration_binds_windows_only_authenticode_profile() {
    // Arrange
    assert_send_sync_static::<AuthenticodeVerifierDeclaration>();
    assert_send_sync_static::<AuthenticodeDeclarationPolicyViolation>();
    let expected_bundles =
        BTreeSet::from([SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary]);
    let expected_provenance =
        BTreeSet::from([ArtifactProvenanceFormDescriptor::TimestampedCounterSignature]);
    let expected_oses = BTreeSet::from([ArtifactTargetOs::Windows]);
    let expected_suites: BTreeSet<_> = CompatibilitySuiteIdFormDescriptor::ALL
        .into_iter()
        .collect();
    let expected_signers: BTreeSet<_> = HandshakeKeyCommitmentFormDescriptor::ALL
        .into_iter()
        .collect();
    let expected_rotations: BTreeSet<_> = PqKeyCommitmentFormDescriptor::ALL.into_iter().collect();
    let expected_tickets: BTreeSet<_> = SingleUsePayloadKind::ALL.into_iter().collect();
    let expected_relations: BTreeSet<_> =
        ArtifactVerifierCrossSlotRelation::ALL.into_iter().collect();

    // Act
    let port_decl = AuthenticodeVerifierDeclaration::canonical_port_declaration();

    // Assert
    assert_eq!(
        port_decl.identifier(),
        ArtifactVerifierIdentifier::Authenticode
    );
    assert_eq!(port_decl.accepted_bundle_forms(), &expected_bundles);
    assert_eq!(port_decl.accepted_provenance_forms(), &expected_provenance);
    assert_eq!(port_decl.accepted_target_oses(), &expected_oses);
    assert_eq!(
        port_decl.accepted_compatibility_suite_forms(),
        &expected_suites
    );
    assert_eq!(
        port_decl.accepted_signer_commitment_forms(),
        &expected_signers
    );
    assert_eq!(
        port_decl.accepted_rotation_anchor_forms(),
        &expected_rotations
    );
    assert_eq!(
        port_decl.accepted_single_use_payload_kinds(),
        &expected_tickets
    );
    assert_eq!(
        port_decl.required_cross_slot_relations(),
        &expected_relations
    );
    assert_eq!(
        port_decl.output_inheritance(),
        VerifiedAttestationSlotInheritance::canonical()
    );
    assert_eq!(
        port_decl.inner_selection_policy(),
        AUTHENTICODE_INNER_SELECTION_POLICY
    );
    assert_eq!(
        port_decl.side_effect_declaration(),
        AUTHENTICODE_SIDE_EFFECT_DECLARATION
    );
    assert_eq!(
        AUTHENTICODE_INNER_SELECTION_POLICY,
        ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies
    );
    assert_eq!(
        AUTHENTICODE_SIDE_EFFECT_DECLARATION,
        ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck
    );
    assert!(!AUTHENTICODE_SIDE_EFFECT_DECLARATION.performs_irreversible_effect());
    assert_eq!(
        AUTHENTICODE_SIDE_EFFECT_DECLARATION.crash_repetition(),
        ArtifactVerifierCrashRepetition::StatelessIdempotentVerification
    );
    assert!(AUTHENTICODE_SIDE_EFFECT_DECLARATION.can_raise_post_admission_refusal());
    assert!(!AUTHENTICODE_SIDE_EFFECT_DECLARATION.refusal_can_follow_own_effect());
    assert_eq!(
        AUTHENTICODE_OUTPUT_INHERITANCE,
        VerifiedAttestationSlotInheritance::canonical()
    );
}

/// Covers: SI-04@v2, IC-02, BRANCH-FROM-VALIDATED-INSTALL-ROLES-ONLY
/// Contract: AuthenticodeVerifierDeclaration::from_validated narrows emitted_attestation_forms strictly to {FreshInstallActivation} when allowed_artifact_roles contains only StandaloneExecutable and/or SystemInstaller.
/// Arrange: validated settings covering StandaloneExecutable only, SystemInstaller only, and both install roles with narrowed architecture and OnlineOcspOrCrlFailClosed mode.
/// Act: construct declarations via from_validated and declare_authenticode_verifier.
/// Assert: emitted_attestation_forms is strictly {FreshInstallActivation} and all read-only identity, posture, and set accessors reflect settings and canonical Authenticode posture.
#[test]
fn from_validated_install_roles_only_emits_fresh_install_activation_alone() {
    // Arrange
    let cases = [
        BTreeSet::from([NativeArtifactRole::StandaloneExecutable]),
        BTreeSet::from([NativeArtifactRole::SystemInstaller]),
        BTreeSet::from([
            NativeArtifactRole::StandaloneExecutable,
            NativeArtifactRole::SystemInstaller,
        ]),
    ];
    let expected_emitted =
        BTreeSet::from([VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation]);
    let narrowed_arches = BTreeSet::from([ArtifactTargetArchitecture::X86_64]);
    let narrowed_channels = BTreeSet::from([ArtifactUpdateChannel::Rehearsal]);

    for roles in cases {
        let settings =
            build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
                allowed_target_architectures: Some(narrowed_arches.clone()),
                allowed_artifact_roles: Some(roles.clone()),
                allowed_update_channels: Some(narrowed_channels.clone()),
                revocation_check_mode: Some(
                    AuthenticodeRevocationCheckMode::OnlineOcspOrCrlFailClosed,
                ),
                ..AuthenticodeVerifierSettingsOverrides::default()
            });
        let payload = build_declare_authenticode_verifier_payload(
            DeclareAuthenticodeVerifierPayloadOverrides {
                settings: Some(settings.clone()),
            },
        );

        // Act
        let via_ctor = AuthenticodeVerifierDeclaration::from_validated(settings.clone());
        let via_fn = declare_authenticode_verifier(
            &DeclareAuthenticodeVerifierDeps {},
            DeclareAuthenticodeVerifierParams {},
            payload,
        );

        // Assert
        assert_eq!(via_ctor, via_fn);
        assert_eq!(via_ctor.emitted_attestation_forms(), &expected_emitted);
        assert_eq!(via_ctor.settings(), &settings);
        assert_eq!(
            via_ctor.port_declaration(),
            &AuthenticodeVerifierDeclaration::canonical_port_declaration()
        );
        assert_eq!(
            via_ctor.member_id(),
            AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER
        );
        assert_eq!(via_ctor.target_os(), AUTHENTICODE_VERIFIER_TARGET_OS);
        assert_eq!(via_ctor.bundle_form(), AUTHENTICODE_VERIFIER_BUNDLE_FORM);
        assert_eq!(
            via_ctor.provenance_form(),
            AUTHENTICODE_VERIFIER_PROVENANCE_FORM
        );
        assert_eq!(
            via_ctor.inner_selection_policy(),
            AUTHENTICODE_INNER_SELECTION_POLICY
        );
        assert_eq!(
            via_ctor.side_effect_declaration(),
            AUTHENTICODE_SIDE_EFFECT_DECLARATION
        );
        assert_eq!(
            via_ctor.output_inheritance(),
            AUTHENTICODE_OUTPUT_INHERITANCE
        );
        assert_eq!(
            via_ctor.revocation_check_mode(),
            AuthenticodeRevocationCheckMode::OnlineOcspOrCrlFailClosed
        );
        assert_eq!(via_ctor.accepted_target_architectures(), &narrowed_arches);
        assert_eq!(via_ctor.accepted_artifact_roles(), &roles);
        assert_eq!(via_ctor.accepted_update_channels(), &narrowed_channels);
    }
}

/// Covers: SI-04@v2, IC-02, BRANCH-FROM-VALIDATED-UPGRADE-ROLE-ONLY
/// Contract: AuthenticodeVerifierDeclaration::from_validated narrows emitted_attestation_forms strictly to {AtomicUpgradeCutover} when allowed_artifact_roles contains only AtomicUpdatePackage.
/// Arrange: validated settings admitting only NativeArtifactRole::AtomicUpdatePackage.
/// Act: construct declaration via AuthenticodeVerifierDeclaration::from_validated.
/// Assert: emitted_attestation_forms equals {AtomicUpgradeCutover} and excludes FreshInstallActivation.
#[test]
fn from_validated_upgrade_role_only_emits_atomic_upgrade_cutover_alone() {
    // Arrange
    let settings = build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
        allowed_artifact_roles: Some(BTreeSet::from([NativeArtifactRole::AtomicUpdatePackage])),
        ..AuthenticodeVerifierSettingsOverrides::default()
    });
    let expected =
        BTreeSet::from([VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover]);

    // Act
    let declaration = AuthenticodeVerifierDeclaration::from_validated(settings);

    // Assert
    assert_eq!(declaration.emitted_attestation_forms(), &expected);
    assert!(
        !declaration
            .emitted_attestation_forms()
            .contains(&VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation)
    );
}

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-FROM-VALIDATED-BOTH-INSTALL-AND-UPGRADE-ROLES
/// Contract: AuthenticodeVerifierDeclaration::from_validated emits both FreshInstallActivation and AtomicUpgradeCutover when allowed_artifact_roles includes AtomicUpdatePackage alongside any install role, and exposes all canonical port slot sets and four-slot function-pointer compatibility.
/// Arrange: default settings (NativeArtifactRole::ALL) and explicit {StandaloneExecutable, AtomicUpdatePackage} settings, plus DeclareAuthenticodeVerifierFn pointers for real and mock functions.
/// Act: construct declarations via from_validated, declare_authenticode_verifier, build_authenticode_verifier_declaration, and mock_declare_authenticode_verifier.
/// Assert: emitted_attestation_forms equals {FreshInstallActivation, AtomicUpgradeCutover} and all port slot-set accessors match canonical_port_declaration.
#[test]
fn from_validated_mixed_roles_emits_both_attestation_forms_and_exposes_slot_sets() {
    // Arrange
    let default_decl = build_authenticode_verifier_declaration(
        AuthenticodeVerifierDeclarationOverrides::default(),
    );
    let partial_mixed_settings =
        build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
            allowed_artifact_roles: Some(BTreeSet::from([
                NativeArtifactRole::StandaloneExecutable,
                NativeArtifactRole::AtomicUpdatePackage,
            ])),
            ..AuthenticodeVerifierSettingsOverrides::default()
        });
    let expected_emitted = BTreeSet::from([
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
    ]);
    let real_fn: DeclareAuthenticodeVerifierFn = declare_authenticode_verifier;
    let mock_fn: DeclareAuthenticodeVerifierFn = mock_declare_authenticode_verifier;
    let payload =
        build_declare_authenticode_verifier_payload(DeclareAuthenticodeVerifierPayloadOverrides {
            settings: Some(partial_mixed_settings),
        });

    // Act
    let via_real = real_fn(
        &DeclareAuthenticodeVerifierDeps {},
        DeclareAuthenticodeVerifierParams {},
        payload.clone(),
    );
    let via_mock = mock_fn(
        &DeclareAuthenticodeVerifierDeps {},
        DeclareAuthenticodeVerifierParams {},
        payload,
    );
    let port_decl = AuthenticodeVerifierDeclaration::canonical_port_declaration();

    // Assert
    assert_eq!(default_decl.emitted_attestation_forms(), &expected_emitted);
    assert_eq!(via_real.emitted_attestation_forms(), &expected_emitted);
    assert_eq!(via_mock, default_decl);
    assert_eq!(
        via_real.accepted_compatibility_suite_forms(),
        port_decl.accepted_compatibility_suite_forms()
    );
    assert_eq!(
        via_real.accepted_signer_commitment_forms(),
        port_decl.accepted_signer_commitment_forms()
    );
    assert_eq!(
        via_real.accepted_rotation_anchor_forms(),
        port_decl.accepted_rotation_anchor_forms()
    );
    assert_eq!(
        via_real.accepted_single_use_payload_kinds(),
        port_decl.accepted_single_use_payload_kinds()
    );
    assert_eq!(
        via_real.required_cross_slot_relations(),
        port_decl.required_cross_slot_relations()
    );
}

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-POLICY-VIOLATION-DISPLAY-AND-SOURCE
/// Contract: every AuthenticodeDeclarationPolicyViolation variant formats a secret-free diagnostic carrying canonical identifier names and numeric bounds alone and returns None from std::error::Error::source.
/// Arrange: all eight AuthenticodeDeclarationPolicyViolation variants.
/// Act: format each variant with Display and inspect StdError::source.
/// Assert: each Display message includes the exact canonical identifier name or numeric bounds and StdError::source returns None.
#[test]
fn policy_violation_display_is_secret_free_and_source_is_none() {
    // Arrange
    let cases = [
        (
            AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows {
                target_os: ArtifactTargetOs::Linux,
            },
            "linux",
        ),
        (
            AuthenticodeDeclarationPolicyViolation::TargetArchitectureNotAllowed {
                target_arch: ArtifactTargetArchitecture::Aarch64,
            },
            "aarch64",
        ),
        (
            AuthenticodeDeclarationPolicyViolation::ArtifactRoleNotAllowed {
                artifact_role: NativeArtifactRole::AtomicUpdatePackage,
            },
            "atomic_update_package",
        ),
        (
            AuthenticodeDeclarationPolicyViolation::UpdateChannelNotAllowed {
                update_channel: ArtifactUpdateChannel::Candidate,
            },
            "candidate",
        ),
        (
            AuthenticodeDeclarationPolicyViolation::ArtifactByteCeilingExceedsSettings {
                plan_max_bytes: 2048,
                settings_max_bytes: 1024,
            },
            "2048",
        ),
        (
            AuthenticodeDeclarationPolicyViolation::SignatureBundleByteCeilingExceedsSettings {
                plan_max_bytes: 4097,
                settings_max_bytes: 4096,
            },
            "4097",
        ),
        (
            AuthenticodeDeclarationPolicyViolation::ProvenancePayloadByteCeilingExceedsSettings {
                plan_max_bytes: 8193,
                settings_max_bytes: 8192,
            },
            "8193",
        ),
        (
            AuthenticodeDeclarationPolicyViolation::TrustedSignerCountExceedsSettings {
                plan_signer_count: 5,
                settings_max_signers: 4,
            },
            "5",
        ),
    ];

    for (violation, expected_fragment) in cases {
        // Act
        let rendered = violation.to_string();
        let source = violation.source();

        // Assert
        assert!(rendered.contains(expected_fragment));
        assert!(source.is_none());
    }
}

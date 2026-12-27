//! Unit tests proving all requirements (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`) and branch contracts for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclaration,
    ArtifactVerifierIdentifier, ArtifactVerifierInnerSelectionPolicy,
    ArtifactVerifierSideEffectDeclaration, CanonicalMemberDeclarationParams, NativeArtifactRole,
    SignedArtifactBundleFormDescriptor, VerifiedArtifactAttestationFormDescriptor,
    VerifiedAttestationSlotInheritance,
};
use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::settings::{
    AppleNotarizationVerifierSettingsConstructorParamsOverrides, BOUND_PROVENANCE_FORM,
    BOUND_SIGNED_BUNDLE_FORM, BOUND_TARGET_OS, BOUND_VERIFIER_IDENTIFIER, HistoricalSignerPolicy,
    StapledTicketPolicy, build_apple_notarization_verifier_settings,
};

use super::{
    APPLE_NOTARIZATION_INNER_SELECTION_POLICY, APPLE_NOTARIZATION_OUTPUT_INHERITANCE,
    APPLE_NOTARIZATION_PROVENANCE_FORM, APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION,
    APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM, APPLE_NOTARIZATION_TARGET_OS,
    APPLE_NOTARIZATION_VERIFIER_IDENTIFIER, AppleNotarizationDeclarationDeps,
    AppleNotarizationDeclarationDepsOverrides, AppleNotarizationDeclarationFn,
    AppleNotarizationDeclarationParams, AppleNotarizationDeclarationParamsOverrides,
    AppleNotarizationDeclarationPayload, AppleNotarizationDeclarationPayloadOverrides,
    AppleNotarizationMemberDeclaration, AppleNotarizationMemberDeclarationOverrides,
    AppleNotarizationMemberDeclarationParams, AppleNotarizationMemberDeclarationParamsOverrides,
    build_apple_notarization_declaration_deps, build_apple_notarization_declaration_params,
    build_apple_notarization_declaration_payload, build_apple_notarization_member_declaration,
    build_apple_notarization_member_declaration_params, declare_apple_notarization_verifier,
    mock_declare_apple_notarization_verifier,
};

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CANONICAL-DECLARATION
/// Contract: compile-time declaration constants bind the Apple Notarization adapter profile to a single source of truth aligned with settings and port constants.
/// Arrange: reference the seven compile-time declaration constants alongside settings and port constants.
/// Act: compare each declaration constant against its canonical port and settings binding.
/// Assert: every constant equals its exact Apple Notarization, macOS-only, zero-inner-family, non-irreversible, and canonical-inheritance value.
#[test]
fn static_declaration_constants_bind_apple_notarization_profile() {
    // Arrange
    let expected_inheritance = VerifiedAttestationSlotInheritance::canonical();

    // Act
    let identifier = APPLE_NOTARIZATION_VERIFIER_IDENTIFIER;
    let target_os = APPLE_NOTARIZATION_TARGET_OS;
    let bundle_form = APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM;
    let provenance_form = APPLE_NOTARIZATION_PROVENANCE_FORM;
    let inner_policy = APPLE_NOTARIZATION_INNER_SELECTION_POLICY;
    let side_effects = APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION;
    let inheritance = APPLE_NOTARIZATION_OUTPUT_INHERITANCE;

    // Assert
    assert_eq!(identifier, BOUND_VERIFIER_IDENTIFIER);
    assert_eq!(identifier, ArtifactVerifierIdentifier::AppleNotarization);
    assert_eq!(target_os, BOUND_TARGET_OS);
    assert_eq!(target_os, ArtifactTargetOs::Macos);
    assert_eq!(bundle_form, BOUND_SIGNED_BUNDLE_FORM);
    assert_eq!(
        bundle_form,
        SignedArtifactBundleFormDescriptor::AppleNotarizedTicket
    );
    assert_eq!(provenance_form, BOUND_PROVENANCE_FORM);
    assert_eq!(
        provenance_form,
        ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt
    );
    assert_eq!(
        inner_policy,
        ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies
    );
    assert_eq!(
        side_effects,
        ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck
    );
    assert!(!side_effects.performs_irreversible_effect());
    assert_eq!(inheritance, expected_inheritance);
} // static_declaration_constants_bind_apple_notarization_profile

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CANONICAL-DECLARATION
/// Contract: canonical_declaration delegates infallibly to ArtifactVerifierDeclaration::from_profile for AppleNotarization and binds every macOS-only slot set, cross-slot relation, inner-selection policy, and side-effect declaration.
/// Arrange: build the expected upstream ArtifactVerifierDeclaration via ArtifactVerifierDeclaration::from_profile for AppleNotarization.
/// Act: invoke AppleNotarizationMemberDeclaration::canonical_declaration.
/// Assert: returned declaration equals the upstream canonical profile, restricts bundle/provenance/OS strictly to AppleNotarizedTicket, StapledNotarizationReceipt, and Macos (excluding Linux and Windows), and populates every remaining slot set with ALL variants.
#[test]
fn canonical_declaration_binds_macos_only_apple_notarization_profile() {
    // Arrange
    let expected = ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams {
        identifier: ArtifactVerifierIdentifier::AppleNotarization,
    });
    let expected_bundles =
        BTreeSet::from([SignedArtifactBundleFormDescriptor::AppleNotarizedTicket]);
    let expected_provenances =
        BTreeSet::from([ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt]);
    let expected_oses = BTreeSet::from([ArtifactTargetOs::Macos]);
    let expected_archs: BTreeSet<ArtifactTargetArchitecture> =
        ArtifactTargetArchitecture::ALL.into_iter().collect();
    let expected_roles: BTreeSet<NativeArtifactRole> =
        NativeArtifactRole::ALL.into_iter().collect();
    let expected_channels: BTreeSet<ArtifactUpdateChannel> =
        ArtifactUpdateChannel::ALL.into_iter().collect();
    let expected_suites: BTreeSet<CompatibilitySuiteIdFormDescriptor> =
        CompatibilitySuiteIdFormDescriptor::ALL
            .into_iter()
            .collect();
    let expected_signers: BTreeSet<HandshakeKeyCommitmentFormDescriptor> =
        HandshakeKeyCommitmentFormDescriptor::ALL
            .into_iter()
            .collect();
    let expected_rotations: BTreeSet<PqKeyCommitmentFormDescriptor> =
        PqKeyCommitmentFormDescriptor::ALL.into_iter().collect();
    let expected_single_use: BTreeSet<SingleUsePayloadKind> =
        SingleUsePayloadKind::ALL.into_iter().collect();
    let expected_attestations: BTreeSet<VerifiedArtifactAttestationFormDescriptor> =
        VerifiedArtifactAttestationFormDescriptor::ALL
            .into_iter()
            .collect();
    let expected_relations: BTreeSet<ArtifactVerifierCrossSlotRelation> =
        ArtifactVerifierCrossSlotRelation::ALL.into_iter().collect();

    // Act
    let actual = AppleNotarizationMemberDeclaration::canonical_declaration();

    // Assert
    assert_eq!(actual, expected);
    assert_eq!(actual.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
    assert_eq!(actual.accepted_bundle_forms(), &expected_bundles);
    assert_eq!(actual.accepted_provenance_forms(), &expected_provenances);
    assert_eq!(actual.accepted_target_oses(), &expected_oses);
    assert!(
        !actual
            .accepted_target_oses()
            .contains(&ArtifactTargetOs::Linux)
    );
    assert!(
        !actual
            .accepted_target_oses()
            .contains(&ArtifactTargetOs::Windows)
    );
    assert_eq!(actual.accepted_target_architectures(), &expected_archs);
    assert_eq!(actual.accepted_artifact_roles(), &expected_roles);
    assert_eq!(actual.accepted_update_channels(), &expected_channels);
    assert_eq!(
        actual.accepted_compatibility_suite_forms(),
        &expected_suites
    );
    assert_eq!(actual.accepted_signer_commitment_forms(), &expected_signers);
    assert_eq!(actual.accepted_rotation_anchor_forms(), &expected_rotations);
    assert_eq!(
        actual.accepted_single_use_payload_kinds(),
        &expected_single_use
    );
    assert_eq!(actual.emitted_attestation_forms(), &expected_attestations);
    assert_eq!(
        actual.output_inheritance(),
        APPLE_NOTARIZATION_OUTPUT_INHERITANCE
    );
    assert_eq!(actual.required_cross_slot_relations(), &expected_relations);
    assert_eq!(
        actual.inner_selection_policy(),
        APPLE_NOTARIZATION_INNER_SELECTION_POLICY
    );
    assert_eq!(
        actual.side_effect_declaration(),
        APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION
    );
} // canonical_declaration_binds_macos_only_apple_notarization_profile

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-MEMBER-DECLARATION-FROM-VALIDATED-SETTINGS
/// Contract: from_validated_settings pairs the canonical static declaration with handed validated settings unchanged and exposes all read-only accessors and into_declaration.
/// Arrange: build custom validated AppleNotarizationVerifierSettings with non-default policies and byte ceiling inside AppleNotarizationMemberDeclarationParams.
/// Act: construct AppleNotarizationMemberDeclaration via from_validated_settings and query every read-only accessor plus into_declaration.
/// Assert: every accessor returns its bound Apple Notarization constant, the canonical declaration, and the handed settings unchanged, and into_declaration yields the canonical declaration.
#[test]
fn from_validated_settings_seals_canonical_declaration_and_custom_settings() {
    // Arrange
    let custom_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("apple-developer-id-custom-root-v2".to_owned()),
            stapled_ticket_policy: Some(StapledTicketPolicy::StapledOnly),
            historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
            max_artifact_bytes: Some(64_000_000),
            ..Default::default()
        },
    );
    let params = AppleNotarizationMemberDeclarationParams {
        settings: custom_settings.clone(),
    };
    let expected_declaration = AppleNotarizationMemberDeclaration::canonical_declaration();

    // Act
    let member_decl = AppleNotarizationMemberDeclaration::from_validated_settings(params);
    let identifier = member_decl.identifier();
    let target_os = member_decl.target_os();
    let bundle_form = member_decl.signed_bundle_form();
    let provenance_form = member_decl.provenance_form();
    let inner_policy = member_decl.inner_selection_policy();
    let side_effects = member_decl.side_effect_declaration();
    let borrowed_declaration = member_decl.declaration().clone();
    let borrowed_settings = member_decl.settings().clone();
    let owned_declaration = member_decl.into_declaration();

    // Assert
    assert_eq!(identifier, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
    assert_eq!(target_os, APPLE_NOTARIZATION_TARGET_OS);
    assert_eq!(bundle_form, APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM);
    assert_eq!(provenance_form, APPLE_NOTARIZATION_PROVENANCE_FORM);
    assert_eq!(inner_policy, APPLE_NOTARIZATION_INNER_SELECTION_POLICY);
    assert_eq!(side_effects, APPLE_NOTARIZATION_SIDE_EFFECT_DECLARATION);
    assert_eq!(borrowed_declaration, expected_declaration);
    assert_eq!(owned_declaration, expected_declaration);
    assert_eq!(borrowed_settings, custom_settings);
    assert_eq!(
        borrowed_settings.trusted_root_id(),
        "apple-developer-id-custom-root-v2"
    );
    assert_eq!(
        borrowed_settings.stapled_ticket_policy(),
        StapledTicketPolicy::StapledOnly
    );
    assert_eq!(
        borrowed_settings.historical_signer_policy(),
        HistoricalSignerPolicy::ActiveOnly
    );
    assert_eq!(borrowed_settings.max_artifact_bytes(), 64_000_000);
} // from_validated_settings_seals_canonical_declaration_and_custom_settings

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-DECLARE-APPLE-NOTARIZATION-VERIFIER
/// Contract: declare_apple_notarization_verifier satisfies AppleNotarizationDeclarationFn and delegates infallibly to AppleNotarizationMemberDeclaration::from_validated_settings.
/// Arrange: construct fieldless deps and params via empty(), custom validated settings in payload, and assign declare_apple_notarization_verifier to AppleNotarizationDeclarationFn.
/// Act: invoke the four-slot entrypoint through the AppleNotarizationDeclarationFn function pointer.
/// Assert: returned member declaration equals AppleNotarizationMemberDeclaration::from_validated_settings with the same settings and carries the canonical macOS-only declaration.
#[test]
fn declare_apple_notarization_verifier_delegates_four_slot_call_infallibly() {
    // Arrange
    let custom_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            max_retry_attempts: Some(4),
            max_certificate_chain_depth: Some(6),
            ..Default::default()
        },
    );
    let deps = AppleNotarizationDeclarationDeps::empty();
    let params = AppleNotarizationDeclarationParams::empty();
    let payload = AppleNotarizationDeclarationPayload {
        settings: custom_settings.clone(),
    };
    let entrypoint: AppleNotarizationDeclarationFn = declare_apple_notarization_verifier;
    let expected = AppleNotarizationMemberDeclaration::from_validated_settings(
        AppleNotarizationMemberDeclarationParams {
            settings: custom_settings.clone(),
        },
    );

    // Act
    let actual = entrypoint(&deps, params, payload);

    // Assert
    assert_eq!(actual, expected);
    assert_eq!(
        actual.identifier(),
        ArtifactVerifierIdentifier::AppleNotarization
    );
    assert_eq!(actual.target_os(), ArtifactTargetOs::Macos);
    assert_eq!(actual.settings(), &custom_settings);
    assert_eq!(
        actual.declaration(),
        &AppleNotarizationMemberDeclaration::canonical_declaration()
    );
} // declare_apple_notarization_verifier_delegates_four_slot_call_infallibly

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-DECLARE-APPLE-NOTARIZATION-VERIFIER, BRANCH-MEMBER-DECLARATION-FROM-VALIDATED-SETTINGS
/// Contract: test-support builders and mock_declare_apple_notarization_verifier satisfy AppleNotarizationDeclarationFn and preserve overrides cleanly.
/// Arrange: build default and overridden deps, params, payload, member-declaration params, and member declarations via test-support builders, and bind mock_declare_apple_notarization_verifier to AppleNotarizationDeclarationFn.
/// Act: invoke mock_declare_apple_notarization_verifier on both default and overridden payloads.
/// Assert: default and overridden mock results match the corresponding built member declarations and preserve the custom settings override.
#[test]
fn test_support_builders_and_mock_conform_to_declaration_contract() {
    // Arrange
    let deps = build_apple_notarization_declaration_deps(
        AppleNotarizationDeclarationDepsOverrides::default(),
    );
    let params = build_apple_notarization_declaration_params(
        AppleNotarizationDeclarationParamsOverrides::default(),
    );
    let default_payload = build_apple_notarization_declaration_payload(
        AppleNotarizationDeclarationPayloadOverrides::default(),
    );
    let default_decl_params = build_apple_notarization_member_declaration_params(
        AppleNotarizationMemberDeclarationParamsOverrides::default(),
    );
    let expected_default = build_apple_notarization_member_declaration(
        AppleNotarizationMemberDeclarationOverrides::default(),
    );
    let custom_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("apple-developer-id-rehearsal-root".to_owned()),
            ..Default::default()
        },
    );
    let custom_payload = build_apple_notarization_declaration_payload(
        AppleNotarizationDeclarationPayloadOverrides {
            settings: Some(custom_settings.clone()),
        },
    );
    let expected_custom =
        build_apple_notarization_member_declaration(AppleNotarizationMemberDeclarationOverrides {
            settings: Some(custom_settings.clone()),
        });
    let mock_fn: AppleNotarizationDeclarationFn = mock_declare_apple_notarization_verifier;

    // Act
    let mock_default = mock_fn(&deps, params, default_payload);
    let mock_custom = mock_fn(&deps, params, custom_payload);

    // Assert
    assert_eq!(
        AppleNotarizationMemberDeclaration::from_validated_settings(default_decl_params),
        expected_default
    );
    assert_eq!(mock_default, expected_default);
    assert_eq!(mock_custom, expected_custom);
    assert_eq!(mock_custom.settings(), &custom_settings);
} // test_support_builders_and_mock_conform_to_declaration_contract

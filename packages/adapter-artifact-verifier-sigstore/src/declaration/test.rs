//! Unit tests covering every requirement and branch contract in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, CanonicalMemberDeclarationParams,
    NativeArtifactRole, SignerKeyTrustRuleConstructorParamsOverrides, SigningKeyLifecycleState,
    TrustedSignerKeyIdConstructorParamsOverrides, VerifiedArtifactAttestationFormDescriptor,
    VerifiedAttestationSlotInheritance, build_artifact_verifier_plan_params,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};
use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::settings::{
    HistoricalSignerPolicy, SigstoreVerifierSettingsConstructorParamsOverrides,
    build_sigstore_verifier_settings,
};

use super::{
    SIGSTORE_ACCEPTED_BUNDLE_FORM, SIGSTORE_ACCEPTED_PROVENANCE_FORM,
    SIGSTORE_INNER_SELECTION_POLICY, SIGSTORE_SIDE_EFFECT_DECLARATION,
    SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration,
    SigstoreVerifierDeclarationDepsOverrides, SigstoreVerifierDeclarationFn,
    SigstoreVerifierDeclarationParamsOverrides, SigstoreVerifierDeclarationPayloadOverrides,
    ValidatedSigstoreDeclarationParamsOverrides, build_sigstore_verifier_declaration,
    build_sigstore_verifier_declaration_deps, build_sigstore_verifier_declaration_params,
    build_sigstore_verifier_declaration_payload, build_validated_sigstore_declaration_params,
    mock_sigstore_verifier_declaration, sigstore_verifier_declaration,
};

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-FROM-VALIDATED-CANONICAL-PROFILE
/// Contract: from_validated constructs the canonical Sigstore ArtifactVerifierDeclaration, seals it with validated settings, and exposes exact static accessors and owned extraction.
/// Arrange: ValidatedSigstoreDeclarationParams built with custom validated SigstoreVerifierSettings.
/// Act: construct SigstoreVerifierDeclaration via from_validated, read all accessors, and extract the owned ArtifactVerifierDeclaration via into_artifact_verifier_declaration.
/// Assert: every canonical slot set, constant, accessor, and extracted declaration matches ArtifactVerifierDeclaration::from_profile(Sigstore) and the supplied settings.
#[test]
fn from_validated_builds_canonical_sigstore_profile_and_accessors() {
    // Arrange
    let custom_settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("sigstore-custom-v1".to_owned()),
            max_trusted_signer_keys: Some(8),
            ..Default::default()
        });
    let params =
        build_validated_sigstore_declaration_params(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(custom_settings.clone()),
        });
    let expected_port_decl =
        ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams {
            identifier: ArtifactVerifierIdentifier::Sigstore,
        });

    // Act
    let declaration = SigstoreVerifierDeclaration::from_validated(params);
    let port_decl_ref = declaration.artifact_verifier_declaration().clone();
    let sealed_settings = declaration.settings().clone();
    let identifier = declaration.identifier();
    let inner_policy = declaration.inner_selection_policy();
    let side_effect = declaration.side_effect_declaration();
    let extracted_port_decl = declaration.into_artifact_verifier_declaration();

    // Assert
    assert_eq!(port_decl_ref, expected_port_decl);
    assert_eq!(extracted_port_decl, expected_port_decl);
    assert_eq!(sealed_settings, custom_settings);
    assert_eq!(identifier, SIGSTORE_VERIFIER_IDENTIFIER);
    assert_eq!(inner_policy, SIGSTORE_INNER_SELECTION_POLICY);
    assert_eq!(side_effect, SIGSTORE_SIDE_EFFECT_DECLARATION);
    assert_eq!(
        extracted_port_decl.accepted_bundle_forms(),
        &BTreeSet::from([SIGSTORE_ACCEPTED_BUNDLE_FORM])
    );
    assert_eq!(
        extracted_port_decl.accepted_provenance_forms(),
        &BTreeSet::from([SIGSTORE_ACCEPTED_PROVENANCE_FORM])
    );
    assert_eq!(
        extracted_port_decl.accepted_target_oses(),
        &ArtifactTargetOs::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.accepted_target_architectures(),
        &ArtifactTargetArchitecture::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.accepted_artifact_roles(),
        &NativeArtifactRole::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.accepted_update_channels(),
        &ArtifactUpdateChannel::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.accepted_compatibility_suite_forms(),
        &CompatibilitySuiteIdFormDescriptor::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.accepted_signer_commitment_forms(),
        &HandshakeKeyCommitmentFormDescriptor::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.accepted_rotation_anchor_forms(),
        &PqKeyCommitmentFormDescriptor::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.accepted_single_use_payload_kinds(),
        &SingleUsePayloadKind::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.emitted_attestation_forms(),
        &VerifiedArtifactAttestationFormDescriptor::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        extracted_port_decl.output_inheritance(),
        VerifiedAttestationSlotInheritance::canonical()
    );
    assert_eq!(
        extracted_port_decl.required_cross_slot_relations(),
        &ArtifactVerifierCrossSlotRelation::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
} // from_validated_builds_canonical_sigstore_profile_and_accessors

/// Covers: IC-02, S30@v2, BRANCH-ADMITS-TARGET-OS-ALLOWED
/// Contract: admits_target_os returns true when target_os is in both the canonical Sigstore matrix and validated operator settings.
/// Arrange: SigstoreVerifierDeclaration whose allowed_target_oses contains Linux and Windows.
/// Act: evaluate admits_target_os for Linux and Windows.
/// Assert: both allowed target OS values return true.
#[test]
fn admits_target_os_returns_true_for_allowed_host_oses() {
    // Arrange
    let settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            allowed_target_oses: Some(BTreeSet::from([
                ArtifactTargetOs::Linux,
                ArtifactTargetOs::Windows,
            ])),
            ..Default::default()
        });
    let declaration =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(settings),
        });

    // Act
    let linux_allowed = declaration.admits_target_os(ArtifactTargetOs::Linux);
    let windows_allowed = declaration.admits_target_os(ArtifactTargetOs::Windows);

    // Assert
    assert!(linux_allowed);
    assert!(windows_allowed);
} // admits_target_os_returns_true_for_allowed_host_oses

/// Covers: IC-02, S30@v2, BRANCH-ADMITS-TARGET-OS-DISALLOWED
/// Contract: admits_target_os returns false when target_os is excluded by validated operator settings even though canonical Sigstore supports all three OSes.
/// Arrange: SigstoreVerifierDeclaration whose allowed_target_oses contains Linux alone.
/// Act: evaluate admits_target_os for Macos and Windows.
/// Assert: both excluded target OS values return false.
#[test]
fn admits_target_os_returns_false_for_disallowed_host_oses() {
    // Arrange
    let settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            allowed_target_oses: Some(BTreeSet::from([ArtifactTargetOs::Linux])),
            ..Default::default()
        });
    let declaration =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(settings),
        });

    // Act
    let macos_allowed = declaration.admits_target_os(ArtifactTargetOs::Macos);
    let windows_allowed = declaration.admits_target_os(ArtifactTargetOs::Windows);

    // Assert
    assert!(!macos_allowed);
    assert!(!windows_allowed);
} // admits_target_os_returns_false_for_disallowed_host_oses

/// Covers: XA-08@v2, BRANCH-ADMITS-LIFECYCLE-ACTIVE
/// Contract: admits_signer_lifecycle admits SigningKeyLifecycleState::Active under both ValidityWindow and ActiveOnly policies.
/// Arrange: two SigstoreVerifierDeclaration instances configured with ValidityWindow and ActiveOnly.
/// Act: evaluate admits_signer_lifecycle(SigningKeyLifecycleState::Active) on both declarations.
/// Assert: both return true.
#[test]
fn admits_signer_lifecycle_admits_active_under_all_policies() {
    // Arrange
    let validity_window_decl =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides {
                    historical_signer_policy: Some(HistoricalSignerPolicy::ValidityWindow),
                    ..Default::default()
                },
            )),
        });
    let active_only_decl =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides {
                    historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
                    ..Default::default()
                },
            )),
        });

    // Act
    let admitted_window =
        validity_window_decl.admits_signer_lifecycle(SigningKeyLifecycleState::Active);
    let admitted_active_only =
        active_only_decl.admits_signer_lifecycle(SigningKeyLifecycleState::Active);

    // Assert
    assert!(admitted_window);
    assert!(admitted_active_only);
} // admits_signer_lifecycle_admits_active_under_all_policies

/// Covers: XA-08@v2, BRANCH-ADMITS-LIFECYCLE-HISTORICAL-VALIDITY-WINDOW
/// Contract: admits_signer_lifecycle admits SigningKeyLifecycleState::RetiredHistorical when historical_signer_policy is ValidityWindow.
/// Arrange: SigstoreVerifierDeclaration configured with HistoricalSignerPolicy::ValidityWindow.
/// Act: evaluate admits_signer_lifecycle(SigningKeyLifecycleState::RetiredHistorical).
/// Assert: returns true.
#[test]
fn admits_signer_lifecycle_admits_retired_historical_under_validity_window() {
    // Arrange
    let declaration =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides {
                    historical_signer_policy: Some(HistoricalSignerPolicy::ValidityWindow),
                    ..Default::default()
                },
            )),
        });

    // Act
    let admitted = declaration.admits_signer_lifecycle(SigningKeyLifecycleState::RetiredHistorical);

    // Assert
    assert!(admitted);
} // admits_signer_lifecycle_admits_retired_historical_under_validity_window

/// Covers: XA-08@v2, BRANCH-REFUSES-LIFECYCLE-HISTORICAL-ACTIVE-ONLY
/// Contract: admits_signer_lifecycle refuses SigningKeyLifecycleState::RetiredHistorical when historical_signer_policy is ActiveOnly.
/// Arrange: SigstoreVerifierDeclaration configured with HistoricalSignerPolicy::ActiveOnly.
/// Act: evaluate admits_signer_lifecycle(SigningKeyLifecycleState::RetiredHistorical).
/// Assert: returns false.
#[test]
fn admits_signer_lifecycle_refuses_retired_historical_under_active_only() {
    // Arrange
    let declaration =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides {
                    historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
                    ..Default::default()
                },
            )),
        });

    // Act
    let admitted = declaration.admits_signer_lifecycle(SigningKeyLifecycleState::RetiredHistorical);

    // Assert
    assert!(!admitted);
} // admits_signer_lifecycle_refuses_retired_historical_under_active_only

/// Covers: XA-08@v2, BRANCH-REFUSES-LIFECYCLE-REVOKED
/// Contract: admits_signer_lifecycle refuses SigningKeyLifecycleState::Revoked unconditionally under both ValidityWindow and ActiveOnly policies.
/// Arrange: two SigstoreVerifierDeclaration instances configured with ValidityWindow and ActiveOnly.
/// Act: evaluate admits_signer_lifecycle(SigningKeyLifecycleState::Revoked) on both declarations.
/// Assert: both return false.
#[test]
fn admits_signer_lifecycle_refuses_revoked_unconditionally() {
    // Arrange
    let validity_window_decl =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides {
                    historical_signer_policy: Some(HistoricalSignerPolicy::ValidityWindow),
                    ..Default::default()
                },
            )),
        });
    let active_only_decl =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(build_sigstore_verifier_settings(
                SigstoreVerifierSettingsConstructorParamsOverrides {
                    historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
                    ..Default::default()
                },
            )),
        });

    // Act
    let admitted_window =
        validity_window_decl.admits_signer_lifecycle(SigningKeyLifecycleState::Revoked);
    let admitted_active_only =
        active_only_decl.admits_signer_lifecycle(SigningKeyLifecycleState::Revoked);

    // Assert
    assert!(!admitted_window);
    assert!(!admitted_active_only);
} // admits_signer_lifecycle_refuses_revoked_unconditionally

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMITS-PLAN-BOUNDS-SATISFIED
/// Contract: admits_plan_bounds returns true when target_os is allowed and signer-key count plus artifact, bundle, and provenance byte ceilings are within or equal to validated settings bounds.
/// Arrange: SigstoreVerifierDeclaration with tightened bounds and an ArtifactVerifierPlanParams exactly matching those bounds.
/// Act: evaluate admits_plan_bounds(&plan_params).
/// Assert: returns true.
#[test]
fn admits_plan_bounds_returns_true_at_exact_settings_ceilings() {
    // Arrange
    let settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            allowed_target_oses: Some(BTreeSet::from([ArtifactTargetOs::Linux])),
            max_trusted_signer_keys: Some(2),
            max_artifact_bytes: Some(1_048_576),
            max_signature_bundle_bytes: Some(4_096),
            max_provenance_payload_bytes: Some(2_048),
            ..Default::default()
        });
    let declaration =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(settings),
        });
    let signers = BTreeMap::from([
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some([0x11; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        ),
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some([0x22; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        ),
    ]);
    let plan_params =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            target_os: Some(ArtifactTargetOs::Linux),
            trusted_signers: Some(signers),
            max_artifact_bytes: Some(1_048_576),
            max_signature_bundle_bytes: Some(4_096),
            max_provenance_payload_bytes: Some(2_048),
            ..Default::default()
        });

    // Act
    let admitted = declaration.admits_plan_bounds(&plan_params);

    // Assert
    assert!(admitted);
} // admits_plan_bounds_returns_true_at_exact_settings_ceilings

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-REFUSES-PLAN-BOUNDS-EXCEEDED-OR-OS-DISALLOWED
/// Contract: admits_plan_bounds returns false when target_os is disallowed or any single signer-key or pre-parse byte ceiling exceeds validated settings.
/// Arrange: tightened SigstoreVerifierDeclaration and five plan-params variants each violating exactly one bound (disallowed OS, signer count, artifact bytes, bundle bytes, provenance bytes).
/// Act: evaluate admits_plan_bounds on each violating plan-params variant.
/// Assert: every violating variant returns false.
#[test]
fn admits_plan_bounds_refuses_disallowed_os_and_each_exceeded_ceiling() {
    // Arrange
    let settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            allowed_target_oses: Some(BTreeSet::from([ArtifactTargetOs::Linux])),
            max_trusted_signer_keys: Some(1),
            max_artifact_bytes: Some(1_048_576),
            max_signature_bundle_bytes: Some(4_096),
            max_provenance_payload_bytes: Some(2_048),
            ..Default::default()
        });
    let declaration =
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(settings),
        });
    let two_signers = BTreeMap::from([
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some([0x31; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        ),
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some([0x32; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        ),
    ]);
    let cases = [
        (
            "disallowed_os",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    target_os: Some(ArtifactTargetOs::Macos),
                    max_artifact_bytes: Some(1_048_576),
                    max_signature_bundle_bytes: Some(4_096),
                    max_provenance_payload_bytes: Some(2_048),
                    ..Default::default()
                },
            ),
        ),
        (
            "excess_trusted_signers",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    target_os: Some(ArtifactTargetOs::Linux),
                    trusted_signers: Some(two_signers),
                    max_artifact_bytes: Some(1_048_576),
                    max_signature_bundle_bytes: Some(4_096),
                    max_provenance_payload_bytes: Some(2_048),
                    ..Default::default()
                },
            ),
        ),
        (
            "excess_artifact_bytes",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    target_os: Some(ArtifactTargetOs::Linux),
                    max_artifact_bytes: Some(1_048_577),
                    max_signature_bundle_bytes: Some(4_096),
                    max_provenance_payload_bytes: Some(2_048),
                    ..Default::default()
                },
            ),
        ),
        (
            "excess_bundle_bytes",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    target_os: Some(ArtifactTargetOs::Linux),
                    max_artifact_bytes: Some(1_048_576),
                    max_signature_bundle_bytes: Some(4_097),
                    max_provenance_payload_bytes: Some(2_048),
                    ..Default::default()
                },
            ),
        ),
        (
            "excess_provenance_bytes",
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    target_os: Some(ArtifactTargetOs::Linux),
                    max_artifact_bytes: Some(1_048_576),
                    max_signature_bundle_bytes: Some(4_096),
                    max_provenance_payload_bytes: Some(2_049),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let results: Vec<(&str, bool)> = cases
        .iter()
        .map(|(label, plan_params)| (*label, declaration.admits_plan_bounds(plan_params)))
        .collect();

    // Assert
    for (label, admitted) in results {
        assert!(!admitted, "expected plan bounds refusal for case {label}");
    }
} // admits_plan_bounds_refuses_disallowed_os_and_each_exceeded_ceiling

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-DECLARE-SIGSTORE-VERIFIER
/// Contract: sigstore_verifier_declaration conforms to SigstoreVerifierDeclarationFn, delegates infallibly to SigstoreVerifierDeclaration::from_validated with payload.settings, and mock_sigstore_verifier_declaration conforms to the same function pointer signature.
/// Arrange: built deps, params, custom payload, and function pointers for both production and mock standalone functions.
/// Act: invoke sigstore_verifier_declaration and mock_sigstore_verifier_declaration through SigstoreVerifierDeclarationFn.
/// Assert: production output equals from_validated(payload.settings) and mock output equals default built declaration.
#[test]
fn sigstore_verifier_declaration_standalone_fn_and_mock_conform_to_signature() {
    // Arrange
    let custom_settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("sigstore-standalone-v1".to_owned()),
            historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
            ..Default::default()
        });
    let deps = build_sigstore_verifier_declaration_deps(
        SigstoreVerifierDeclarationDepsOverrides::default(),
    );
    let params = build_sigstore_verifier_declaration_params(
        SigstoreVerifierDeclarationParamsOverrides::default(),
    );
    let payload =
        build_sigstore_verifier_declaration_payload(SigstoreVerifierDeclarationPayloadOverrides {
            settings: Some(custom_settings.clone()),
        });
    let prod_fn: SigstoreVerifierDeclarationFn = sigstore_verifier_declaration;
    let mock_fn: SigstoreVerifierDeclarationFn = mock_sigstore_verifier_declaration;

    // Act
    let prod_result = prod_fn(&deps, params, payload.clone());
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(
        prod_result,
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides {
            settings: Some(custom_settings),
        })
    );
    assert_eq!(
        mock_result,
        build_sigstore_verifier_declaration(ValidatedSigstoreDeclarationParamsOverrides::default())
    );
} // sigstore_verifier_declaration_standalone_fn_and_mock_conform_to_signature

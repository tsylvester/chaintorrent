//! Unit tests for `ArtifactVerifierInput`, `ArtifactVerifierOutput`, `ArtifactVerifierPlanParams`, and `ArtifactVerifierDeclaration` in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, build_pq_key_commitment,
};

use super::mock::{
    ArtifactInputFingerprintParamsOverrides, ArtifactVerifierInputOverrides,
    ArtifactVerifierOutputOverrides, SignerKeyTrustRuleConstructorParamsOverrides,
    TrustedSignerKeyIdConstructorParamsOverrides, VerifiedAttestationSlotInheritanceOverrides,
    build_artifact_input_fingerprint_params, build_artifact_verifier_input,
    build_artifact_verifier_output, build_signer_key_trust_rule, build_trusted_signer_key_id,
    build_verified_attestation_slot_inheritance,
};
use super::mock_plan_decl::{
    ArtifactVerifierDeclarationConstructorParamsOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    CanonicalMemberDeclarationParamsOverrides,
    build_artifact_verifier_declaration_constructor_params,
    build_artifact_verifier_plan_params_constructor_params,
    build_canonical_member_declaration_params,
};
use super::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclaration,
    ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierInputForms, ArtifactVerifierInputSlot,
    ArtifactVerifierOutputForms, ArtifactVerifierPlanParams, ArtifactVerifierRequiredSlotSet,
    ArtifactVerifierSideEffectDeclaration, DowngradeComparisonPolicy, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SIGNATURE_BUNDLE_BYTES, MAX_TRUSTED_SIGNER_KEYS, MAX_VERIFIED_ARTIFACT_BYTES,
    NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundleFormDescriptor,
    SignerKeyTrustRuleSpec, SingleUseTicketRequirement, VerifiedArtifactAttestationFormDescriptor,
    VerifiedAttestationSlotInheritance,
};

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-BOUNDARY-ENVELOPE-INSPECT-SLOT-FORMS, BRANCH-INPUT-FINGERPRINT-UPSTREAM-DIGEST-ERROR, BRANCH-INPUT-FINGERPRINT-VALID
/// Contract: input_forms and output_forms project slot descriptors non-consumingly, and compute_input_fingerprint surfaces upstream digest errors and distinguishes None vs Some optional slots.
/// Arrange: one bare ArtifactVerifierInput, one populated with rotation_anchor and single_use_ticket, one ArtifactVerifierOutput, and a SecretWrapper.
/// Act: inspect input_forms/output_forms and compute fingerprints under empty key, oversized context, and valid parameters.
/// Assert: slot forms match, invalid params fail without consuming single_use_ticket, and valid fingerprints are deterministic and distinct across None vs Some optional slots.
#[test]
fn boundary_envelopes_project_slot_forms_and_compute_injective_fingerprints() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let key = b"artifact-verifier-input-fp-key-01";
    let bare_input = build_artifact_verifier_input(ArtifactVerifierInputOverrides::default());
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let full_input = build_artifact_verifier_input(ArtifactVerifierInputOverrides {
        rotation_anchor: Some(Some(build_pq_key_commitment(
            PqKeyCommitmentConstructorParamsOverrides::default(),
        ))),
        single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: None,
            },
        ))),
        ..ArtifactVerifierInputOverrides::default()
    });
    let output = build_artifact_verifier_output(ArtifactVerifierOutputOverrides::default());
    let oversized_ctx = vec![0x99_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let bare_forms = bare_input.input_forms();
    let full_forms = full_input.input_forms();
    let out_forms = output.output_forms();
    let empty_key_err =
        full_input.compute_input_fingerprint(build_artifact_input_fingerprint_params(
            &secret,
            &[],
            b"ctx",
            ArtifactInputFingerprintParamsOverrides,
        ));
    let over_ctx_err =
        full_input.compute_input_fingerprint(build_artifact_input_fingerprint_params(
            &secret,
            key,
            &oversized_ctx,
            ArtifactInputFingerprintParamsOverrides,
        ));
    let fp_bare = bare_input
        .compute_input_fingerprint(build_artifact_input_fingerprint_params(
            &secret,
            key,
            b"ctx",
            ArtifactInputFingerprintParamsOverrides,
        ))
        .expect("bare input fingerprint");
    let fp_full = full_input
        .compute_input_fingerprint(build_artifact_input_fingerprint_params(
            &secret,
            key,
            b"ctx",
            ArtifactInputFingerprintParamsOverrides,
        ))
        .expect("full input fingerprint");
    let fp_full_repeat = full_input
        .compute_input_fingerprint(build_artifact_input_fingerprint_params(
            &secret,
            key,
            b"ctx",
            ArtifactInputFingerprintParamsOverrides,
        ))
        .expect("full input fingerprint repeat");

    // Assert
    assert_eq!(
        bare_forms,
        ArtifactVerifierInputForms {
            bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            provenance_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
            compatibility_suite_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            signer_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            rotation_anchor_form: None,
            single_use_ticket_form: None,
        }
    );
    assert_eq!(
        full_forms.rotation_anchor_form,
        Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)
    );
    assert_eq!(full_forms.single_use_ticket_form, Some(ticket_form));
    assert_eq!(
        out_forms,
        ArtifactVerifierOutputForms {
            attestation_form: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            inheritance: VerifiedAttestationSlotInheritance::canonical(),
        }
    );
    assert_eq!(
        empty_key_err,
        Err(ArtifactVerifierDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        over_ctx_err,
        Err(
            ArtifactVerifierDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            }
        )
    );
    assert_eq!(fp_full, fp_full_repeat);
    assert_ne!(fp_bare, fp_full);
    assert!(full_input.single_use_ticket.is_some());
} // boundary_envelopes_project_slot_forms_and_compute_injective_fingerprints

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-PLAN-PARAMS-STRICT-UPGRADE-WITHOUT-FLOOR, BRANCH-PLAN-PARAMS-TRUSTED-SIGNERS-BOUNDS-OR-ALL-REVOKED, BRANCH-PLAN-PARAMS-CEILING-OUT-OF-BOUNDS, BRANCH-PLAN-PARAMS-VALID
/// Contract: ArtifactVerifierPlanParams::try_new refuses strict upgrade without floor, empty/oversized/all-revoked trust maps, and out-of-bounds ceilings, and exposes exact getters and pre-fold expected attestation form.
/// Arrange: invalid constructor params for each failure branch and valid AtomicUpdatePackage plan params.
/// Act: invoke ArtifactVerifierPlanParams::try_new across all cases and inspect getters on the valid instance.
/// Assert: each invalid case returns its exact typed error; valid params expose all getters and AtomicUpgradeCutover output form.
#[test]
fn plan_params_enforces_floor_trust_store_and_ceiling_bounds() {
    // Arrange
    let mut oversized_signers = BTreeMap::new();
    for idx in 1_u8..=u8::try_from(MAX_TRUSTED_SIGNER_KEYS + 1).expect("65 fits u8") {
        let key_id = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
            key_commitment: Some([idx; BYTES64_IDENTIFIER_BYTES]),
            ..TrustedSignerKeyIdConstructorParamsOverrides::default()
        });
        oversized_signers.insert(
            key_id,
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        );
    }
    let only_revoked = BTreeMap::from([(
        build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides::default()),
        build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(SignerKeyTrustRuleSpec::Revoked {
                revoked_at_unix_millis: 1_700_000_000_000,
            }),
        }),
    )]);

    let invalid_cases = [
        (
            build_artifact_verifier_plan_params_constructor_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    downgrade_policy: Some(DowngradeComparisonPolicy::RequireStrictUpgrade),
                    installed_version_floor: Some(None),
                    ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::StrictUpgradeRequiresInstalledFloor,
        ),
        (
            build_artifact_verifier_plan_params_constructor_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    trusted_signers: Some(BTreeMap::new()),
                    ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::EmptyTrustedSignerMap,
        ),
        (
            build_artifact_verifier_plan_params_constructor_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    trusted_signers: Some(oversized_signers),
                    ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::TrustedSignerCountExceedsMaximum {
                max_keys: MAX_TRUSTED_SIGNER_KEYS,
                actual_keys: MAX_TRUSTED_SIGNER_KEYS + 1,
            },
        ),
        (
            build_artifact_verifier_plan_params_constructor_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    trusted_signers: Some(only_revoked),
                    ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::TrustedSignerMapContainsOnlyRevokedKeys,
        ),
        (
            build_artifact_verifier_plan_params_constructor_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    max_artifact_bytes: Some(0),
                    ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::PlanArtifactCeilingOutOfBounds {
                max_allowed: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            build_artifact_verifier_plan_params_constructor_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    max_signature_bundle_bytes: Some(MAX_SIGNATURE_BUNDLE_BYTES + 1),
                    ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::PlanSignatureBundleCeilingOutOfBounds {
                max_allowed: MAX_SIGNATURE_BUNDLE_BYTES,
                actual_bytes: MAX_SIGNATURE_BUNDLE_BYTES + 1,
            },
        ),
        (
            build_artifact_verifier_plan_params_constructor_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    max_provenance_payload_bytes: Some(0),
                    ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::PlanProvenanceCeilingOutOfBounds {
                max_allowed: MAX_PROVENANCE_PAYLOAD_BYTES,
                actual_bytes: 0,
            },
        ),
    ];

    // Act
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(params, expected)| (ArtifactVerifierPlanParams::try_new(params), expected))
        .collect();
    let valid = ArtifactVerifierPlanParams::try_new(
        build_artifact_verifier_plan_params_constructor_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                target_os: Some(ArtifactTargetOs::Macos),
                target_arch: Some(ArtifactTargetArchitecture::Aarch64),
                expected_artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                required_update_channel: Some(ArtifactUpdateChannel::Rehearsal),
                downgrade_policy: Some(DowngradeComparisonPolicy::RequireStrictUpgrade),
                ..ArtifactVerifierPlanParamsConstructorParamsOverrides::default()
            },
        ),
    );

    // Assert
    for (actual, expected) in invalid_results {
        assert_eq!(actual, Err(expected));
    }
    let valid = valid.expect("valid plan params");
    assert_eq!(valid.target_os(), ArtifactTargetOs::Macos);
    assert_eq!(valid.target_arch(), ArtifactTargetArchitecture::Aarch64);
    assert_eq!(
        valid.expected_artifact_role(),
        NativeArtifactRole::AtomicUpdatePackage
    );
    assert_eq!(
        valid.required_update_channel(),
        ArtifactUpdateChannel::Rehearsal
    );
    assert!(valid.installed_version_floor().is_some());
    assert_eq!(
        valid.downgrade_policy(),
        DowngradeComparisonPolicy::RequireStrictUpgrade
    );
    assert_eq!(
        valid.rotation_anchor_policy(),
        RotationAnchorRequirement::NotRequired
    );
    assert_eq!(
        valid.single_use_ticket_policy(),
        SingleUseTicketRequirement::NotRequired
    );
    assert_eq!(valid.trusted_signers().len(), 1);
    assert_eq!(valid.max_artifact_bytes(), MAX_VERIFIED_ARTIFACT_BYTES);
    assert_eq!(
        valid.max_signature_bundle_bytes(),
        MAX_SIGNATURE_BUNDLE_BYTES
    );
    assert_eq!(
        valid.max_provenance_payload_bytes(),
        MAX_PROVENANCE_PAYLOAD_BYTES
    );
    assert_eq!(
        valid.expected_output_attestation_form(),
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
    );
} // plan_params_enforces_floor_trust_store_and_ceiling_bounds

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-DECLARATION-EMPTY-REQUIRED-SLOT-SET, BRANCH-DECLARATION-VERIFIER-BUNDLE-OR-OS-INCOHERENT, BRANCH-DECLARATION-VALID-AND-CANONICAL-PROFILE
/// Contract: ArtifactVerifierDeclaration::try_new refuses every empty required slot set and every verifier/bundle/provenance/OS/inheritance incoherence, while from_profile constructs canonical coherent declarations for every verifier.
/// Arrange: all 10 empty-set overrides, incoherent verifier/bundle/provenance/OS/inheritance overrides, and all three ArtifactVerifierIdentifier profiles.
/// Act: call try_new on invalid overrides and from_profile on Sigstore, Authenticode, and AppleNotarization.
/// Assert: every invalid declaration returns its exact typed error; every canonical profile satisfies try_new equivalence and exposes exact slot sets.
#[test]
fn declaration_enforces_required_sets_coherence_and_canonical_profiles() {
    // Arrange
    let d = ArtifactVerifierDeclarationConstructorParamsOverrides::default;
    let empty_cases = [
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_bundle_forms: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedBundleForms,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_provenance_forms: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedProvenanceForms,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_target_oses: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedTargetOses,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_target_architectures: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedTargetArchitectures,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_artifact_roles: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedArtifactRoles,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_update_channels: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedUpdateChannels,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_compatibility_suite_forms: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedCompatibilitySuiteForms,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                accepted_signer_commitment_forms: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::AcceptedSignerCommitmentForms,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                emitted_attestation_forms: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::EmittedAttestationForms,
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                required_cross_slot_relations: Some(BTreeSet::new()),
                ..d()
            },
            ArtifactVerifierRequiredSlotSet::RequiredCrossSlotRelations,
        ),
    ];
    let incoherent_cases = [
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                identifier: Some(ArtifactVerifierIdentifier::Authenticode),
                accepted_bundle_forms: Some(BTreeSet::from([
                    SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                ])),
                ..d()
            },
            ArtifactVerifierDeclarationError::BundleFormBelongsToDifferentVerifier {
                declared_verifier: ArtifactVerifierIdentifier::Authenticode,
                bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            },
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                identifier: Some(ArtifactVerifierIdentifier::Sigstore),
                accepted_provenance_forms: Some(BTreeSet::from([
                    ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
                ])),
                ..d()
            },
            ArtifactVerifierDeclarationError::ProvenanceFormLacksAcceptedBundleForm {
                provenance_form: ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
                required_bundle_form: SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            },
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                accepted_target_oses: Some(BTreeSet::from([ArtifactTargetOs::Linux])),
                ..d()
            },
            ArtifactVerifierDeclarationError::TargetOsUnsupportedByVerifier {
                verifier: ArtifactVerifierIdentifier::AppleNotarization,
                target_os: ArtifactTargetOs::Linux,
            },
        ),
        (
            ArtifactVerifierDeclarationConstructorParamsOverrides {
                output_inheritance: Some(build_verified_attestation_slot_inheritance(
                    VerifiedAttestationSlotInheritanceOverrides {
                        bundle_geometry_and_digest_slot: Some(
                            ArtifactVerifierInputSlot::ProvenanceBundle,
                        ),
                        ..VerifiedAttestationSlotInheritanceOverrides::default()
                    },
                )),
                ..d()
            },
            ArtifactVerifierDeclarationError::NonCanonicalOutputInheritance,
        ),
    ];

    // Act
    let empty_results: Vec<_> = empty_cases
        .into_iter()
        .map(|(overrides, required_set)| {
            (
                ArtifactVerifierDeclaration::try_new(
                    build_artifact_verifier_declaration_constructor_params(overrides),
                ),
                required_set,
            )
        })
        .collect();
    let incoherent_results: Vec<_> = incoherent_cases
        .into_iter()
        .map(|(overrides, expected)| {
            (
                ArtifactVerifierDeclaration::try_new(
                    build_artifact_verifier_declaration_constructor_params(overrides),
                ),
                expected,
            )
        })
        .collect();
    let profile_pairs: Vec<_> = ArtifactVerifierIdentifier::ALL
        .into_iter()
        .map(|identifier| {
            let profile = ArtifactVerifierDeclaration::from_profile(
                build_canonical_member_declaration_params(
                    CanonicalMemberDeclarationParamsOverrides {
                        identifier: Some(identifier),
                    },
                ),
            );
            let reconstructed = ArtifactVerifierDeclaration::try_new(
                build_artifact_verifier_declaration_constructor_params(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..d()
                    },
                ),
            );
            (profile, reconstructed)
        })
        .collect();

    // Assert
    for (actual, required_set) in empty_results {
        assert_eq!(
            actual,
            Err(ArtifactVerifierDeclarationError::EmptyDeclarationSlotSet { required_set })
        );
    }
    for (actual, expected) in incoherent_results {
        assert_eq!(actual, Err(expected));
    }
    let expected_profiles: [(_, _, _, &[ArtifactTargetOs]); 3] = [
        (
            ArtifactVerifierIdentifier::Sigstore,
            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
            &[
                ArtifactTargetOs::Linux,
                ArtifactTargetOs::Macos,
                ArtifactTargetOs::Windows,
            ],
        ),
        (
            ArtifactVerifierIdentifier::Authenticode,
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
            &[ArtifactTargetOs::Windows],
        ),
        (
            ArtifactVerifierIdentifier::AppleNotarization,
            SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
            &[ArtifactTargetOs::Macos],
        ),
    ];
    let all_arch = BTreeSet::from(ArtifactTargetArchitecture::ALL);
    let all_roles = BTreeSet::from(NativeArtifactRole::ALL);
    let all_channels = BTreeSet::from(ArtifactUpdateChannel::ALL);
    let all_suites = BTreeSet::from(CompatibilitySuiteIdFormDescriptor::ALL);
    let all_signers = BTreeSet::from(HandshakeKeyCommitmentFormDescriptor::ALL);
    let all_rot = BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL);
    let all_tickets = BTreeSet::from(SingleUsePayloadKind::ALL);
    let all_att = BTreeSet::from(VerifiedArtifactAttestationFormDescriptor::ALL);
    let all_relations = BTreeSet::from(ArtifactVerifierCrossSlotRelation::ALL);
    for ((id, bundle, prov, oses), (profile, reconstructed)) in
        expected_profiles.into_iter().zip(profile_pairs)
    {
        assert_eq!(profile, reconstructed.expect("canonical profile try_new"));
        assert_eq!(profile.identifier(), id);
        assert_eq!(profile.accepted_bundle_forms(), &BTreeSet::from([bundle]));
        assert_eq!(profile.accepted_provenance_forms(), &BTreeSet::from([prov]));
        assert_eq!(
            profile.accepted_target_oses(),
            &oses.iter().copied().collect()
        );
        assert_eq!(profile.accepted_target_architectures(), &all_arch);
        assert_eq!(profile.accepted_artifact_roles(), &all_roles);
        assert_eq!(profile.accepted_update_channels(), &all_channels);
        assert_eq!(profile.accepted_compatibility_suite_forms(), &all_suites);
        assert_eq!(profile.accepted_signer_commitment_forms(), &all_signers);
        assert_eq!(profile.accepted_rotation_anchor_forms(), &all_rot);
        assert_eq!(profile.accepted_single_use_payload_kinds(), &all_tickets);
        assert_eq!(profile.emitted_attestation_forms(), &all_att);
        assert_eq!(
            profile.output_inheritance(),
            VerifiedAttestationSlotInheritance::canonical()
        );
        assert_eq!(profile.required_cross_slot_relations(), &all_relations);
        assert_eq!(
            profile.inner_selection_policy(),
            ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies
        );
        assert_eq!(
            profile.side_effect_declaration(),
            ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck
        );
    }
} // declaration_enforces_required_sets_coherence_and_canonical_profiles

//! Unit tests for closed identifiers, canonical `Ord`/`ALL` ordering, spellings, wire codes, and platform/form/lifecycle/policy/side-effect predicates in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use super::mock::{
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactVerifierInputFormsOverrides,
    SignerKeyTrustRuleConstructorParamsOverrides, TrustedSignerKeyIdConstructorParamsOverrides,
    build_artifact_release_version, build_artifact_verifier_input_forms,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};
use super::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierConformanceCheck, ArtifactVerifierCrashRepetition,
    ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclarationError, ArtifactVerifierDomain,
    ArtifactVerifierEncodingVersion, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierInputSlot,
    ArtifactVerifierRequiredSlotSet, ArtifactVerifierSideEffectDeclaration,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement,
    SignedArtifactBundleFormDescriptor, SignerKeyTrustRuleSpec, SignerTimestampDecision,
    SigningKeyLifecycleState, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor, VerifiedAttestationSlotInheritance,
};

fn assert_wire_coded_closed_set<T>(all: &[T], domain: ArtifactVerifierDomain)
where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = ArtifactVerifierDeclarationError>
        + TryFrom<u8, Error = ArtifactVerifierDeclarationError>,
{
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        T::try_from("nonexistent_variant_name"),
        Err(ArtifactVerifierDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "nonexistent_variant_name".to_owned(),
        })
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(ArtifactVerifierDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(ArtifactVerifierDeclarationError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

macro_rules! verify_closed_set_roundtrip {
    ($ty:ident, $domain:expr) => {{
        assert_wire_coded_closed_set(&$ty::ALL, $domain);
        let mut seen_names = BTreeSet::new();
        let mut seen_codes = BTreeSet::new();
        for (idx, variant) in $ty::ALL.into_iter().enumerate() {
            let expected_code = u8::try_from(idx.checked_add(1).expect("small enum count"))
                .expect("wire code fits u8");
            let spelling = variant.name();
            let code = variant.wire_code();
            assert!(!spelling.is_empty());
            assert_eq!(code, expected_code);
            assert!(seen_names.insert(spelling));
            assert!(seen_codes.insert(code));
            assert_eq!($ty::try_from_name(spelling), Ok(variant));
            assert_eq!($ty::try_from(spelling), Ok(variant));
            assert_eq!($ty::try_from_wire_code(code), Ok(variant));
            assert_eq!($ty::try_from(code), Ok(variant));
        }
    }};
}

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: every closed identifier and form descriptor orders ALL strictly by Ord and nonzero wire_code 1..=N, round-trips names and wire codes, and refuses unknown names and zero/unassigned wire codes with typed domain errors.
/// Arrange: all 21 wire-coded closed enums, ArtifactVerifierConformanceCheck::ALL, and composite ordered values.
/// Act: verify ALL ordering, BTreeSet iteration order, name/wire_code round-trips, unknown refusals, and composite Ord rankings.
/// Assert: every enum passes exact ascending Ord/wire_code checks, unknown inputs return typed domain errors, and composite structs rank deterministically.
#[test]
fn closed_identifiers_and_composite_types_follow_canonical_ordering_and_admissions() {
    // Arrange
    let v_low = build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
        major: Some(1),
        minor: Some(0),
        patch: Some(0),
        build_sequence: Some(1),
    });
    let v_high = build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
        major: Some(1),
        minor: Some(0),
        patch: Some(1),
        build_sequence: Some(0),
    });
    let k_low = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        key_commitment: Some([0x10_u8; 64]),
        ..TrustedSignerKeyIdConstructorParamsOverrides::default()
    });
    let k_high = build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
        key_commitment: Some([0x20_u8; 64]),
        ..TrustedSignerKeyIdConstructorParamsOverrides::default()
    });
    let rule_active = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
        spec: Some(SignerKeyTrustRuleSpec::Active {
            valid_from_unix_millis: 100,
        }),
    });
    let rule_active_later =
        build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(SignerKeyTrustRuleSpec::Active {
                valid_from_unix_millis: 200,
            }),
        });
    let rule_retired_early =
        build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                valid_from_unix_millis: 100,
                retired_at_unix_millis: 200,
            }),
        });
    let rule_retired_late =
        build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                valid_from_unix_millis: 100,
                retired_at_unix_millis: 300,
            }),
        });
    let rule_revoked = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
        spec: Some(SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 200,
        }),
    });
    let forms_sigstore = build_artifact_verifier_input_forms(ArtifactVerifierInputFormsOverrides {
        bundle_form: Some(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle),
        ..ArtifactVerifierInputFormsOverrides::default()
    });
    let forms_apple = build_artifact_verifier_input_forms(ArtifactVerifierInputFormsOverrides {
        bundle_form: Some(SignedArtifactBundleFormDescriptor::AppleNotarizedTicket),
        ..ArtifactVerifierInputFormsOverrides::default()
    });

    // Act
    let check_ordered: Vec<ArtifactVerifierConformanceCheck> =
        ArtifactVerifierConformanceCheck::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

    // Assert
    verify_closed_set_roundtrip!(ArtifactVerifierDomain, ArtifactVerifierDomain::Domain);
    verify_closed_set_roundtrip!(
        ArtifactVerifierEncodingVersion,
        ArtifactVerifierDomain::EncodingVersion
    );
    verify_closed_set_roundtrip!(
        ArtifactVerifierIdentifier,
        ArtifactVerifierDomain::MemberIdentifier
    );
    verify_closed_set_roundtrip!(ArtifactTargetOs, ArtifactVerifierDomain::TargetOs);
    verify_closed_set_roundtrip!(
        ArtifactTargetArchitecture,
        ArtifactVerifierDomain::TargetArchitecture
    );
    verify_closed_set_roundtrip!(NativeArtifactRole, ArtifactVerifierDomain::ArtifactRole);
    verify_closed_set_roundtrip!(ArtifactUpdateChannel, ArtifactVerifierDomain::UpdateChannel);
    verify_closed_set_roundtrip!(
        SigningKeyLifecycleState,
        ArtifactVerifierDomain::SigningKeyLifecycle
    );
    verify_closed_set_roundtrip!(
        SignerTimestampDecision,
        ArtifactVerifierDomain::TimestampDecision
    );
    verify_closed_set_roundtrip!(
        DowngradeComparisonPolicy,
        ArtifactVerifierDomain::DowngradePolicy
    );
    verify_closed_set_roundtrip!(
        RotationAnchorRequirement,
        ArtifactVerifierDomain::RotationAnchorPolicy
    );
    verify_closed_set_roundtrip!(
        SingleUseTicketRequirement,
        ArtifactVerifierDomain::SingleUseTicketPolicy
    );
    verify_closed_set_roundtrip!(ArtifactVerifierInputSlot, ArtifactVerifierDomain::InputSlot);
    verify_closed_set_roundtrip!(
        ArtifactVerifierRequiredSlotSet,
        ArtifactVerifierDomain::RequiredSlotSet
    );
    verify_closed_set_roundtrip!(
        ArtifactVerifierCrossSlotRelation,
        ArtifactVerifierDomain::CrossSlotRelation
    );
    verify_closed_set_roundtrip!(
        ArtifactVerifierCrashRepetition,
        ArtifactVerifierDomain::CrashRepetition
    );
    verify_closed_set_roundtrip!(
        ArtifactVerifierSideEffectDeclaration,
        ArtifactVerifierDomain::SideEffectProfile
    );
    verify_closed_set_roundtrip!(
        ArtifactVerifierInnerSelectionPolicy,
        ArtifactVerifierDomain::InnerSelectionPolicy
    );
    verify_closed_set_roundtrip!(
        SignedArtifactBundleFormDescriptor,
        ArtifactVerifierDomain::SignedBundleForm
    );
    verify_closed_set_roundtrip!(
        ArtifactProvenanceFormDescriptor,
        ArtifactVerifierDomain::ProvenanceForm
    );
    verify_closed_set_roundtrip!(
        VerifiedArtifactAttestationFormDescriptor,
        ArtifactVerifierDomain::VerifiedAttestationForm
    );

    assert_eq!(
        check_ordered.as_slice(),
        &ArtifactVerifierConformanceCheck::ALL
    );
    for pair in ArtifactVerifierConformanceCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for check in ArtifactVerifierConformanceCheck::ALL {
        assert!(!check.name().is_empty());
    }
    assert!(v_low < v_high);
    assert!(k_low < k_high);
    assert!(rule_active < rule_active_later);
    assert!(rule_active_later < rule_retired_early);
    assert!(rule_retired_early < rule_retired_late);
    assert!(rule_retired_late < rule_revoked);
    assert!(forms_sigstore < forms_apple);
} // closed_identifiers_and_composite_types_follow_canonical_ordering_and_admissions

/// Covers: IC-02, S30, BRANCH-VERIFIER-OS-MATRIX-ADMITTED, BRANCH-VERIFIER-OS-MATRIX-REFUSED, BRANCH-FORM-VERIFIER-AND-BUNDLE-PAIRING
/// Contract: verifier and bundle form OS matrices admit Sigstore on all OSes, Authenticode on Windows alone, and AppleNotarization on macOS alone, with exact form pairings.
/// Arrange: all verifier identifiers, bundle form descriptors, provenance form descriptors, and target OS values.
/// Act: evaluate admits_target_os, required_verifier, and compatible_bundle_form across the full matrix.
/// Assert: admitted pairs return true, mismatched pairs return false, and verifier/bundle/provenance pairings match exactly.
#[test]
fn verifier_os_matrix_and_form_pairings_enforce_platform_compatibility() {
    // Arrange
    let expected_matrix = [
        (
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactTargetOs::Linux,
            true,
        ),
        (
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactTargetOs::Macos,
            true,
        ),
        (
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactTargetOs::Windows,
            true,
        ),
        (
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactTargetOs::Linux,
            false,
        ),
        (
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactTargetOs::Macos,
            false,
        ),
        (
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactTargetOs::Windows,
            true,
        ),
        (
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactTargetOs::Linux,
            false,
        ),
        (
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactTargetOs::Macos,
            true,
        ),
        (
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactTargetOs::Windows,
            false,
        ),
    ];

    // Act
    let matrix_results: Vec<bool> = expected_matrix
        .iter()
        .map(|(verifier, os, _)| verifier.admits_target_os(*os))
        .collect();
    let required_verifiers = [
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle.required_verifier(),
        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary.required_verifier(),
        SignedArtifactBundleFormDescriptor::AppleNotarizedTicket.required_verifier(),
    ];
    let compatible_bundles = [
        ArtifactProvenanceFormDescriptor::TransparencyLogAttestation.compatible_bundle_form(),
        ArtifactProvenanceFormDescriptor::TimestampedCounterSignature.compatible_bundle_form(),
        ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt.compatible_bundle_form(),
    ];

    // Assert
    for ((_, _, expected), actual) in expected_matrix.iter().zip(matrix_results) {
        assert_eq!(actual, *expected);
    }
    assert_eq!(
        required_verifiers,
        [
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactVerifierIdentifier::AppleNotarization,
        ]
    );
    for bundle_form in SignedArtifactBundleFormDescriptor::ALL {
        for os in ArtifactTargetOs::ALL {
            assert_eq!(
                bundle_form.admits_target_os(os),
                bundle_form.required_verifier().admits_target_os(os)
            );
        }
    }
    assert_eq!(
        compatible_bundles,
        [
            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
        ]
    );
} // verifier_os_matrix_and_form_pairings_enforce_platform_compatibility

/// Covers: IC-02, BRANCH-ATTESTATION-FORM-FOR-INSTALL-ROLE, BRANCH-ATTESTATION-FORM-FOR-UPGRADE-ROLE
/// Contract: StandaloneExecutable and SystemInstaller map exclusively to FreshInstallActivation while AtomicUpdatePackage maps exclusively to AtomicUpgradeCutover.
/// Arrange: all three closed NativeArtifactRole variants.
/// Act: evaluate VerifiedArtifactAttestationFormDescriptor::for_artifact_role and admits_artifact_role on each role.
/// Assert: install roles map to FreshInstallActivation alone and AtomicUpdatePackage maps to AtomicUpgradeCutover alone.
#[test]
fn attestation_form_maps_deterministically_from_artifact_role() {
    // Arrange
    let install_roles = [
        NativeArtifactRole::StandaloneExecutable,
        NativeArtifactRole::SystemInstaller,
    ];
    let upgrade_role = NativeArtifactRole::AtomicUpdatePackage;

    // Act
    let install_mapped: Vec<VerifiedArtifactAttestationFormDescriptor> = install_roles
        .into_iter()
        .map(VerifiedArtifactAttestationFormDescriptor::for_artifact_role)
        .collect();
    let upgrade_mapped = VerifiedArtifactAttestationFormDescriptor::for_artifact_role(upgrade_role);

    // Assert
    for (role, mapped) in install_roles.into_iter().zip(install_mapped) {
        assert_eq!(
            mapped,
            VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
        );
        assert!(
            VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
                .admits_artifact_role(role)
        );
        assert!(
            !VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
                .admits_artifact_role(role)
        );
    }
    assert_eq!(
        upgrade_mapped,
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
    );
    assert!(
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
            .admits_artifact_role(upgrade_role)
    );
    assert!(
        !VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
            .admits_artifact_role(upgrade_role)
    );
} // attestation_form_maps_deterministically_from_artifact_role

/// Covers: XA-08, BRANCH-LIFECYCLE-ATTESTATION-ADMITS-NON-REVOKED, BRANCH-LIFECYCLE-ATTESTATION-REFUSES-REVOKED
/// Contract: SigningKeyLifecycleState::is_admitted_in_verified_attestation admits Active and RetiredHistorical and refuses Revoked.
/// Arrange: all three SigningKeyLifecycleState variants.
/// Act: call is_admitted_in_verified_attestation on Active, RetiredHistorical, and Revoked.
/// Assert: Active and RetiredHistorical return true; Revoked returns false.
#[test]
fn signing_key_lifecycle_refuses_revoked_in_verified_attestation() {
    // Arrange
    let active = SigningKeyLifecycleState::Active;
    let historical = SigningKeyLifecycleState::RetiredHistorical;
    let revoked = SigningKeyLifecycleState::Revoked;

    // Act
    let active_ok = active.is_admitted_in_verified_attestation();
    let historical_ok = historical.is_admitted_in_verified_attestation();
    let revoked_ok = revoked.is_admitted_in_verified_attestation();

    // Assert
    assert!(active_ok);
    assert!(historical_ok);
    assert!(!revoked_ok);
} // signing_key_lifecycle_refuses_revoked_in_verified_attestation

/// Covers: XA-08, BRANCH-ROTATION-POLICY-NOT-REQUIRED, BRANCH-ROTATION-POLICY-ADMITS-MATCHING-ANCHOR, BRANCH-ROTATION-POLICY-REFUSES-MISSING-OR-WEAKER-ANCHOR
/// Contract: RotationAnchorRequirement::admits_form enforces NotRequired, RequireInitialOrRotatedMlDsa87, and RequireRotationGuardedMlDsa87 over Option<PqKeyCommitmentFormDescriptor>.
/// Arrange: all three RotationAnchorRequirement variants and None/InitialMlDsa87Anchor/RotationGuardedMlDsa87 candidates.
/// Act: evaluate admits_form across every pair.
/// Assert: NotRequired admits all three; RequireInitialOrRotatedMlDsa87 admits both Some forms and refuses None; RequireRotationGuardedMlDsa87 admits RotationGuardedMlDsa87 alone.
#[test]
fn rotation_anchor_requirement_enforces_ml_dsa_87_governance_level() {
    // Arrange
    let initial = Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor);
    let rotated = Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87);

    // Act
    let not_req = [
        RotationAnchorRequirement::NotRequired.admits_form(None),
        RotationAnchorRequirement::NotRequired.admits_form(initial),
        RotationAnchorRequirement::NotRequired.admits_form(rotated),
    ];
    let init_or_rot = [
        RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87.admits_form(None),
        RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87.admits_form(initial),
        RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87.admits_form(rotated),
    ];
    let rot_only = [
        RotationAnchorRequirement::RequireRotationGuardedMlDsa87.admits_form(None),
        RotationAnchorRequirement::RequireRotationGuardedMlDsa87.admits_form(initial),
        RotationAnchorRequirement::RequireRotationGuardedMlDsa87.admits_form(rotated),
    ];

    // Assert
    assert_eq!(not_req, [true, true, true]);
    assert_eq!(init_or_rot, [false, true, true]);
    assert_eq!(rot_only, [false, false, true]);
} // rotation_anchor_requirement_enforces_ml_dsa_87_governance_level

/// Covers: SI-04, BRANCH-TICKET-POLICY-NOT-REQUIRED, BRANCH-TICKET-POLICY-ADMITS-REQUIRED-MATERIAL, BRANCH-TICKET-POLICY-REFUSES-MISSING-OR-WRONG-MATERIAL
/// Contract: SingleUseTicketRequirement::admits_form admits only Unscoped PresenceConfirmationNonce or VerificationSecret matching the policy and refuses missing, scoped, or wrong-kind tickets.
/// Arrange: unscoped presence nonce, unscoped verification secret, unscoped wrong-kind tickets, and asset-scoped secret ticket.
/// Act: evaluate admits_form across all three SingleUseTicketRequirement variants.
/// Assert: matching forms return true and missing, scoped, or wrong-kind forms return false.
#[test]
fn single_use_ticket_requirement_enforces_unscoped_material_kind() {
    // Arrange
    let presence_nonce = Some(SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    });
    let wrong_public = Some(SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    });
    let verification_secret = Some(SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    });
    let wrong_secret = Some(SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 32,
        },
    });
    let scoped_verification = Some(SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    });

    // Act
    let not_req = [
        SingleUseTicketRequirement::NotRequired.admits_form(None),
        SingleUseTicketRequirement::NotRequired.admits_form(presence_nonce),
        SingleUseTicketRequirement::NotRequired.admits_form(verification_secret),
        SingleUseTicketRequirement::NotRequired.admits_form(wrong_public),
        SingleUseTicketRequirement::NotRequired.admits_form(wrong_secret),
        SingleUseTicketRequirement::NotRequired.admits_form(scoped_verification),
    ];
    let req_nonce = [
        SingleUseTicketRequirement::RequirePresenceConfirmationNonce.admits_form(presence_nonce),
        SingleUseTicketRequirement::RequirePresenceConfirmationNonce.admits_form(None),
        SingleUseTicketRequirement::RequirePresenceConfirmationNonce
            .admits_form(verification_secret),
        SingleUseTicketRequirement::RequirePresenceConfirmationNonce.admits_form(wrong_public),
    ];
    let req_secret = [
        SingleUseTicketRequirement::RequireVerificationSecret.admits_form(verification_secret),
        SingleUseTicketRequirement::RequireVerificationSecret.admits_form(None),
        SingleUseTicketRequirement::RequireVerificationSecret.admits_form(presence_nonce),
        SingleUseTicketRequirement::RequireVerificationSecret.admits_form(wrong_secret),
        SingleUseTicketRequirement::RequireVerificationSecret.admits_form(scoped_verification),
    ];

    // Assert
    assert_eq!(not_req, [true, true, true, false, false, false]);
    assert_eq!(req_nonce, [true, false, false, false]);
    assert_eq!(req_secret, [true, false, false, false, false]);
} // single_use_ticket_requirement_enforces_unscoped_material_kind

/// Covers: SI-04, S30, BRANCH-SIDE-EFFECT-AND-INHERITANCE-DECLARATION
/// Contract: ArtifactVerifierSideEffectDeclaration reports non-irreversible stateless pre-execution predicates and VerifiedAttestationSlotInheritance::canonical binds the four required slots.
/// Arrange: ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck.
/// Act: query all four side-effect predicates and construct VerifiedAttestationSlotInheritance::canonical().
/// Assert: predicates equal (false, StatelessIdempotentVerification, true, false) and canonical inheritance binds SignedBundle, ProvenanceBundle, SignerKeyCommitment, CompatibilitySuite.
#[test]
fn side_effect_declaration_and_canonical_inheritance_return_exact_static_values() {
    // Arrange
    let profile = ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck;

    // Act
    let irreversible = profile.performs_irreversible_effect();
    let repetition = profile.crash_repetition();
    let post_admission = profile.can_raise_post_admission_refusal();
    let post_effect = profile.refusal_can_follow_own_effect();
    let inheritance = VerifiedAttestationSlotInheritance::canonical();

    // Assert
    assert!(!irreversible);
    assert_eq!(
        repetition,
        ArtifactVerifierCrashRepetition::StatelessIdempotentVerification
    );
    assert!(post_admission);
    assert!(!post_effect);
    assert_eq!(
        inheritance,
        VerifiedAttestationSlotInheritance {
            bundle_geometry_and_digest_slot: ArtifactVerifierInputSlot::SignedBundle,
            provenance_timestamp_slot: ArtifactVerifierInputSlot::ProvenanceBundle,
            signer_commitment_slot: ArtifactVerifierInputSlot::SignerKeyCommitment,
            compatibility_suite_slot: ArtifactVerifierInputSlot::CompatibilitySuite,
        }
    );
} // side_effect_declaration_and_canonical_inheritance_return_exact_static_values

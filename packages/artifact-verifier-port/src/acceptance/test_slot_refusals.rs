//! Unit tests for required slot-form and trusted-signer satisfiability refusals in [`super::admit_artifact_verifier_composition`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs,
    ArtifactVerifierDeclarationConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputFormsOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleFormDescriptor, SignerKeyTrustRuleConstructorParamsOverrides,
    SignerKeyTrustRuleSpec, TrustedSignerKeyIdConstructorParamsOverrides,
    build_artifact_verifier_declaration, build_artifact_verifier_input_forms,
    build_artifact_verifier_plan_params, build_signer_key_trust_rule, build_trusted_signer_key_id,
};

use super::{
    ArtifactVerifierAcceptanceDepsOverrides, ArtifactVerifierAcceptanceParamsOverrides,
    ArtifactVerifierAcceptancePayloadOverrides,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, admit_artifact_verifier_composition,
    build_artifact_verifier_acceptance_deps, build_artifact_verifier_acceptance_params,
    build_artifact_verifier_acceptance_payload, build_artifact_verifier_composition_refusal,
};

/// Covers: IC-05, SI-04, IC-02, S30, BRANCH-UNACCEPTED-BUNDLE-FORM
/// Contract: admit_artifact_verifier_composition refuses SignedBundle form descriptors belonging to another verifier or incompatible with target_os.
/// Arrange: table pairing Sigstore/Linux with AuthenticodeSignedBinary, Authenticode/Windows with SigstoreCosignBundle, and AppleNotarization/Macos with AuthenticodeSignedBinary.
/// Act: invoke admit_artifact_verifier_composition for each case.
/// Assert: each call returns Err(UnacceptedBundleForm) carrying the offending bundle_form and target_os.
#[test]
fn admit_refuses_unaccepted_bundle_form() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "sigstore_with_authenticode_bundle",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactTargetOs::Linux,
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
        ),
        (
            "authenticode_with_sigstore_bundle",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactTargetOs::Windows,
            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        ),
        (
            "apple_notarization_with_authenticode_bundle",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactTargetOs::Macos,
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, verifier, target_os, bundle_form)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    declaration: Some(build_artifact_verifier_declaration(
                        ArtifactVerifierDeclarationConstructorParamsOverrides {
                            identifier: Some(verifier),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_artifact_verifier_plan_params(
                        ArtifactVerifierPlanParamsConstructorParamsOverrides {
                            target_os: Some(target_os),
                            ..Default::default()
                        },
                    )),
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            bundle_form: Some(bundle_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            (
                case_name,
                verifier,
                target_os,
                bundle_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, verifier, target_os, bundle_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(verifier),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
                            bundle_form,
                            target_os,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-UNACCEPTED-BUNDLE-FORM"
        );
    }
} // admit_refuses_unaccepted_bundle_form

/// Covers: IC-05, SI-04, S30, BRANCH-UNACCEPTED-OR-INCOMPATIBLE-PROVENANCE-FORM
/// Contract: admit_artifact_verifier_composition refuses ProvenanceBundle form descriptors unaccepted by declaration or incompatible with bundle_form.
/// Arrange: table pairing each verifier's accepted bundle form with a mismatched provenance form descriptor.
/// Act: call admit_artifact_verifier_composition for each verifier/bundle/provenance combination.
/// Assert: each call returns Err(UnacceptedOrIncompatibleProvenanceForm) with the exact bundle_form and provenance_form.
#[test]
fn admit_refuses_unaccepted_or_incompatible_provenance_form() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "sigstore_with_timestamped_countersignature",
            ArtifactVerifierIdentifier::Sigstore,
            ArtifactTargetOs::Linux,
            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
        ),
        (
            "authenticode_with_transparency_log",
            ArtifactVerifierIdentifier::Authenticode,
            ArtifactTargetOs::Windows,
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
        ),
        (
            "apple_notarization_with_countersignature",
            ArtifactVerifierIdentifier::AppleNotarization,
            ArtifactTargetOs::Macos,
            SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, verifier, target_os, bundle_form, provenance_form)| {
                let params = build_artifact_verifier_acceptance_params(
                    ArtifactVerifierAcceptanceParamsOverrides {
                        declaration: Some(build_artifact_verifier_declaration(
                            ArtifactVerifierDeclarationConstructorParamsOverrides {
                                identifier: Some(verifier),
                                ..Default::default()
                            },
                        )),
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                target_os: Some(target_os),
                                ..Default::default()
                            },
                        )),
                    },
                );
                let payload = build_artifact_verifier_acceptance_payload(
                    ArtifactVerifierAcceptancePayloadOverrides {
                        input_forms: Some(build_artifact_verifier_input_forms(
                            ArtifactVerifierInputFormsOverrides {
                                bundle_form: Some(bundle_form),
                                provenance_form: Some(provenance_form),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                );
                (
                    case_name,
                    verifier,
                    bundle_form,
                    provenance_form,
                    admit_artifact_verifier_composition(&deps, params, payload),
                )
            },
        )
        .collect();

    // Assert
    for (case_name, verifier, bundle_form, provenance_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(verifier),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
                            bundle_form,
                            provenance_form,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-UNACCEPTED-OR-INCOMPATIBLE-PROVENANCE-FORM"
        );
    }
} // admit_refuses_unaccepted_or_incompatible_provenance_form

/// Covers: IC-05, XA-08, BRANCH-UNACCEPTED-SIGNER-COMMITMENT-FORM
/// Contract: admit_artifact_verifier_composition refuses signer_commitment_form excluded from declaration.accepted_signer_commitment_forms().
/// Arrange: declaration accepting only PostQuantumOrHybridHandshake paired with LaunchStageHandshake and AnySchemeSigner input forms.
/// Act: invoke admit_artifact_verifier_composition for each excluded commitment form.
/// Assert: each call returns Err(UnacceptedSignerCommitmentForm) carrying the refused signer_commitment_form.
#[test]
fn admit_refuses_unaccepted_signer_commitment_form() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "launch_stage_excluded",
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ),
        (
            "any_scheme_excluded",
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, signer_commitment_form)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    declaration: Some(build_artifact_verifier_declaration(
                        ArtifactVerifierDeclarationConstructorParamsOverrides {
                            accepted_signer_commitment_forms: Some(BTreeSet::from([
                                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                            ])),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            signer_commitment_form: Some(signer_commitment_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            (
                case_name,
                signer_commitment_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, signer_commitment_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm {
                            signer_commitment_form,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-UNACCEPTED-SIGNER-COMMITMENT-FORM"
        );
    }
} // admit_refuses_unaccepted_signer_commitment_form

/// Covers: IC-05, XA-08, BRANCH-NO-ADMITTED-TRUSTED-SIGNER-FOR-COMMITMENT-FORM
/// Contract: admit_artifact_verifier_composition refuses compositions whose non-revoked trusted signers all use schemes rejected by signer_commitment_form.
/// Arrange: table with active Ed25519 under PostQuantumOrHybridHandshake, revoked MlDsa87 plus active EcdsaP256 under LaunchStageHandshake, and retired Secp256k1 under LaunchStageHandshake.
/// Act: call admit_artifact_verifier_composition for each trust-store/commitment-form pair.
/// Assert: each call returns Err(NoAdmittedTrustedSignerForCommitmentForm) carrying signer_commitment_form.
#[test]
fn admit_refuses_when_no_non_revoked_trusted_signer_matches_commitment_form() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "active_ed25519_under_pq_or_hybrid",
            BTreeMap::from([(
                build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    ..Default::default()
                }),
                build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
            )]),
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        ),
        (
            "revoked_mldsa87_and_active_ecdsa_p256_under_launch_stage",
            BTreeMap::from([
                (
                    build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                        scheme_id: Some(SignatureSchemeId::MlDsa87),
                        ..Default::default()
                    }),
                    build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                        spec: Some(SignerKeyTrustRuleSpec::Revoked {
                            revoked_at_unix_millis: 1_700_000_050_000,
                        }),
                    }),
                ),
                (
                    build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                        scheme_id: Some(SignatureSchemeId::EcdsaP256),
                        ..Default::default()
                    }),
                    build_signer_key_trust_rule(
                        SignerKeyTrustRuleConstructorParamsOverrides::default(),
                    ),
                ),
            ]),
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ),
        (
            "retired_secp256k1_under_launch_stage",
            BTreeMap::from([(
                build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    ..Default::default()
                }),
                build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                    spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                        valid_from_unix_millis: 1_700_000_000_000,
                        retired_at_unix_millis: 1_700_000_090_000,
                    }),
                }),
            )]),
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, trusted_signers, signer_commitment_form)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    plan_params: Some(build_artifact_verifier_plan_params(
                        ArtifactVerifierPlanParamsConstructorParamsOverrides {
                            trusted_signers: Some(trusted_signers),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            signer_commitment_form: Some(signer_commitment_form),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            (
                case_name,
                signer_commitment_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, signer_commitment_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm {
                            signer_commitment_form,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-NO-ADMITTED-TRUSTED-SIGNER-FOR-COMMITMENT-FORM"
        );
    }
} // admit_refuses_when_no_non_revoked_trusted_signer_matches_commitment_form

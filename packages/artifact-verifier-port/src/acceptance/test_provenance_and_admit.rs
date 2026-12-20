//! Unit tests for pre-fold DAG provenance refusals, unemitted output attestation refusals, and admitted compositions in [`super::admit_artifact_verifier_composition`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation,
    ArtifactVerifierDeclarationConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputFormsOverrides, ArtifactVerifierOutputForms,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundleFormDescriptor,
    SignerKeyTrustRuleConstructorParamsOverrides, SignerKeyTrustRuleSpec,
    SingleUseTicketRequirement, TrustedSignerKeyIdConstructorParamsOverrides,
    VerifiedArtifactAttestationFormDescriptor, VerifiedAttestationSlotInheritance,
    build_artifact_verifier_declaration, build_artifact_verifier_input_forms,
    build_artifact_verifier_plan_params, build_signer_key_trust_rule, build_trusted_signer_key_id,
};

use super::{
    ArtifactCrossSlotLineageOverrides, ArtifactVerifierAcceptanceDepsOverrides,
    ArtifactVerifierAcceptanceParamsOverrides, ArtifactVerifierAcceptancePayloadOverrides,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, ArtifactVerifierDagProvenanceOverrides,
    admit_artifact_verifier_composition, build_artifact_cross_slot_lineage,
    build_artifact_verifier_acceptance_deps, build_artifact_verifier_acceptance_params,
    build_artifact_verifier_acceptance_payload, build_artifact_verifier_composition_refusal,
    build_artifact_verifier_dag_provenance,
};

/// Covers: IC-05, SI-04, BRANCH-DAG-PROVENANCE-ZERO-DIGEST-REFUSED
/// Contract: admit_artifact_verifier_composition refuses any present ArtifactCrossSlotLineage carrying an all-zero 64-byte producer digest in canonical relation order before checking non-zero mismatches.
/// Arrange: table covering zero primary digest on bundle_and_provenance, zero peer digest on signer_and_bundle, zero primary digest on suite_and_provenance, and non-zero mismatch on bundle_and_provenance combined with zero digest on suite_and_provenance.
/// Act: invoke admit_artifact_verifier_composition for each provenance case.
/// Assert: each call returns Err(ZeroDagProvenanceDigest) naming the offending relation.
#[test]
fn admit_refuses_zero_dag_provenance_digest_in_canonical_order() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let zero_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let cases = [
        (
            "zero_primary_bundle_and_provenance",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                bundle_and_provenance_lineage: Some(Some(build_artifact_cross_slot_lineage(
                    ArtifactCrossSlotLineageOverrides {
                        primary_slot_producer_digest: Some(zero_digest),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        ),
        (
            "zero_peer_signer_and_bundle",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                signer_and_bundle_lineage: Some(Some(build_artifact_cross_slot_lineage(
                    ArtifactCrossSlotLineageOverrides {
                        peer_expected_producer_digest: Some(zero_digest),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        ),
        (
            "zero_primary_suite_and_provenance",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                suite_and_provenance_lineage: Some(Some(build_artifact_cross_slot_lineage(
                    ArtifactCrossSlotLineageOverrides {
                        primary_slot_producer_digest: Some(zero_digest),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
        ),
        (
            "zero_digest_takes_precedence_over_earlier_nonzero_mismatch",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                bundle_and_provenance_lineage: Some(Some(build_artifact_cross_slot_lineage(
                    ArtifactCrossSlotLineageOverrides {
                        primary_slot_producer_digest: Some(
                            [0x11_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                        ),
                        peer_expected_producer_digest: Some(
                            [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                        ),
                    },
                ))),
                suite_and_provenance_lineage: Some(Some(build_artifact_cross_slot_lineage(
                    ArtifactCrossSlotLineageOverrides {
                        peer_expected_producer_digest: Some(zero_digest),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, provenance, expected_relation)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides::default(),
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    declared_provenance: Some(Some(provenance)),
                    ..Default::default()
                },
            );
            (
                case_name,
                expected_relation,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, expected_relation, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest {
                            relation: expected_relation,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-DAG-PROVENANCE-ZERO-DIGEST-REFUSED"
        );
    }
} // admit_refuses_zero_dag_provenance_digest_in_canonical_order

/// Covers: IC-05, SI-04, XA-08, BRANCH-DAG-PROVENANCE-LINEAGE-MISMATCH-REFUSED
/// Contract: admit_artifact_verifier_composition refuses disagreeing non-zero upstream producer digests across present DAG provenance lineages in canonical relation order.
/// Arrange: table covering single mismatches on each of the three inter-product lineages plus a dual mismatch on signer_and_bundle and suite_and_provenance.
/// Act: invoke admit_artifact_verifier_composition for each provenance mismatch case.
/// Assert: each call returns Err(DagProvenanceLineageMismatch) naming the first mismatching relation in canonical order.
#[test]
fn admit_refuses_dag_provenance_lineage_mismatch_in_canonical_order() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let mismatched_lineage = build_artifact_cross_slot_lineage(ArtifactCrossSlotLineageOverrides {
        primary_slot_producer_digest: Some([0x31_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        peer_expected_producer_digest: Some([0x32_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
    });
    let cases = [
        (
            "mismatch_bundle_and_provenance",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                bundle_and_provenance_lineage: Some(Some(mismatched_lineage)),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        ),
        (
            "mismatch_signer_and_bundle",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                signer_and_bundle_lineage: Some(Some(mismatched_lineage)),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        ),
        (
            "mismatch_suite_and_provenance",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                suite_and_provenance_lineage: Some(Some(mismatched_lineage)),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
        ),
        (
            "dual_mismatch_reports_first_canonical_relation",
            build_artifact_verifier_dag_provenance(ArtifactVerifierDagProvenanceOverrides {
                signer_and_bundle_lineage: Some(Some(mismatched_lineage)),
                suite_and_provenance_lineage: Some(Some(mismatched_lineage)),
                ..Default::default()
            }),
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, provenance, expected_relation)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides::default(),
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    declared_provenance: Some(Some(provenance)),
                    ..Default::default()
                },
            );
            (
                case_name,
                expected_relation,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, expected_relation, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch {
                            relation: expected_relation,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-DAG-PROVENANCE-LINEAGE-MISMATCH-REFUSED"
        );
    }
} // admit_refuses_dag_provenance_lineage_mismatch_in_canonical_order

/// Covers: IC-05, IC-02, BRANCH-UNEMITTED-OUTPUT-ATTESTATION-FORM
/// Contract: admit_artifact_verifier_composition refuses compositions whose deterministically projected output attestation form is absent from declaration.emitted_attestation_forms().
/// Arrange: table pairing StandaloneExecutable against AtomicUpgradeCutover-only declaration and AtomicUpdatePackage against FreshInstallActivation-only declaration.
/// Act: invoke admit_artifact_verifier_composition for both unemitted attestation cases.
/// Assert: each call returns Err(UnemittedOutputAttestationForm) carrying expected_attestation_form and artifact_role.
#[test]
fn admit_refuses_unemitted_output_attestation_form() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "fresh_install_unemitted_for_standalone_executable",
            NativeArtifactRole::StandaloneExecutable,
            BTreeSet::from([VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover]),
            VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
        ),
        (
            "atomic_upgrade_unemitted_for_atomic_update_package",
            NativeArtifactRole::AtomicUpdatePackage,
            BTreeSet::from([VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation]),
            VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, artifact_role, emitted_forms, expected_attestation_form)| {
                let params = build_artifact_verifier_acceptance_params(
                    ArtifactVerifierAcceptanceParamsOverrides {
                        declaration: Some(build_artifact_verifier_declaration(
                            ArtifactVerifierDeclarationConstructorParamsOverrides {
                                emitted_attestation_forms: Some(emitted_forms),
                                ..Default::default()
                            },
                        )),
                        plan_params: Some(build_artifact_verifier_plan_params(
                            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                                expected_artifact_role: Some(artifact_role),
                                ..Default::default()
                            },
                        )),
                    },
                );
                let payload = build_artifact_verifier_acceptance_payload(
                    ArtifactVerifierAcceptancePayloadOverrides::default(),
                );
                (
                    case_name,
                    artifact_role,
                    expected_attestation_form,
                    admit_artifact_verifier_composition(&deps, params, payload),
                )
            },
        )
        .collect();

    // Assert
    for (case_name, artifact_role, expected_attestation_form, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::UnemittedOutputAttestationForm {
                            expected_attestation_form,
                            artifact_role,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-UNEMITTED-OUTPUT-ATTESTATION-FORM"
        );
    }
} // admit_refuses_unemitted_output_attestation_form

/// Covers: IC-05, SI-04, IC-02, XA-08, S30, BRANCH-COMPOSITION-ADMITTED
/// Contract: admit_artifact_verifier_composition admits valid Sigstore, Authenticode, and AppleNotarization compositions across StageExecution and InnerFamilyCall, optional rotation anchors, boundary-length single-use tickets, and matching DAG provenance, emitting deterministic ArtifactVerifierOutputForms.
/// Arrange: table covering Sigstore/Linux fresh install, Authenticode/Windows installer with RetiredHistorical Ed25519 + InitialMlDsa87Anchor + 1-byte presence nonce + full DAG provenance, and AppleNotarization/Macos atomic update with RotationGuardedMlDsa87 + max-byte verification secret + partial DAG provenance.
/// Act: invoke admit_artifact_verifier_composition for each valid composition.
/// Assert: each call returns Ok(ArtifactVerifierOutputForms) matching expected attestation_form and canonical inheritance.
#[test]
fn admit_succeeds_across_verifiers_scopes_roles_optional_slots_and_provenance() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "sigstore_linux_standalone_stage_execution_no_provenance",
            build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides::default(),
            ),
            build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides::default(),
            ),
            VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
        ),
        (
            "authenticode_windows_installer_inner_call_full_provenance_and_min_nonce",
            build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
                declaration: Some(build_artifact_verifier_declaration(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        identifier: Some(ArtifactVerifierIdentifier::Authenticode),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        target_os: Some(ArtifactTargetOs::Windows),
                        target_arch: Some(ArtifactTargetArchitecture::X86_64),
                        expected_artifact_role: Some(NativeArtifactRole::SystemInstaller),
                        required_update_channel: Some(ArtifactUpdateChannel::Candidate),
                        rotation_anchor_policy: Some(
                            RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                        ),
                        single_use_ticket_policy: Some(
                            SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
                        ),
                        trusted_signers: Some(BTreeMap::from([(
                            build_trusted_signer_key_id(
                                TrustedSignerKeyIdConstructorParamsOverrides {
                                    scheme_id: Some(SignatureSchemeId::Ed25519),
                                    ..Default::default()
                                },
                            ),
                            build_signer_key_trust_rule(
                                SignerKeyTrustRuleConstructorParamsOverrides {
                                    spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                                        valid_from_unix_millis: 1_700_000_000_000,
                                        retired_at_unix_millis: 1_700_000_090_000,
                                    }),
                                },
                            ),
                        )])),
                        ..Default::default()
                    },
                )),
            }),
            build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            bundle_form: Some(
                                SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                            ),
                            provenance_form: Some(
                                ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
                            ),
                            signer_commitment_form: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            rotation_anchor_form: Some(Some(
                                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            )),
                            single_use_ticket_form: Some(Some(
                                SingleUseFormDescriptor::PublicUnscoped {
                                    material_kind:
                                        PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                    declared_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    execution_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
                    declared_provenance: Some(Some(build_artifact_verifier_dag_provenance(
                        ArtifactVerifierDagProvenanceOverrides::default(),
                    ))),
                },
            ),
            VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
        ),
        (
            "apple_notarization_macos_atomic_update_rehearsal_max_secret_partial_provenance",
            build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
                declaration: Some(build_artifact_verifier_declaration(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        target_os: Some(ArtifactTargetOs::Macos),
                        target_arch: Some(ArtifactTargetArchitecture::Aarch64),
                        expected_artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                        required_update_channel: Some(ArtifactUpdateChannel::Rehearsal),
                        rotation_anchor_policy: Some(
                            RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
                        ),
                        single_use_ticket_policy: Some(
                            SingleUseTicketRequirement::RequireVerificationSecret,
                        ),
                        ..Default::default()
                    },
                )),
            }),
            build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    input_forms: Some(build_artifact_verifier_input_forms(
                        ArtifactVerifierInputFormsOverrides {
                            bundle_form: Some(
                                SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
                            ),
                            provenance_form: Some(
                                ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
                            ),
                            rotation_anchor_form: Some(Some(
                                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                            )),
                            single_use_ticket_form: Some(Some(SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::VerificationSecret {
                                    declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
                                },
                            })),
                            ..Default::default()
                        },
                    )),
                    execution_scope: Some(IdempotencyScopeKind::StageExecution),
                    declared_provenance: Some(Some(build_artifact_verifier_dag_provenance(
                        ArtifactVerifierDagProvenanceOverrides {
                            signer_and_bundle_lineage: Some(None),
                            suite_and_provenance_lineage: Some(None),
                            ..Default::default()
                        },
                    ))),
                },
            ),
            VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, payload, expected_attestation_form)| {
            (
                case_name,
                expected_attestation_form,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, expected_attestation_form, outcome) in results {
        assert_eq!(
            outcome,
            Ok(ArtifactVerifierOutputForms {
                attestation_form: expected_attestation_form,
                inheritance: VerifiedAttestationSlotInheritance::canonical(),
            }),
            "{case_name}: BRANCH-COMPOSITION-ADMITTED"
        );
    }
} // admit_succeeds_across_verifiers_scopes_roles_optional_slots_and_provenance

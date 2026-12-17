//! Unit tests for `accept_kdf` compatibility-suite coherence, member KDF agreement, pairwise session isolation, and `FirstFinderEscrow` lineage discipline.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    CustomDomainLabelConstructorParamsOverrides, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES,
    KdfContextFormDescriptor, KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier,
    KdfKeyInputFormDescriptor, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, KdfSlotFormsOverrides, build_custom_domain_label,
    build_kdf_plan_params, build_kdf_slot_forms,
};

use super::{
    KdfAcceptanceDepsOverrides, KdfAcceptanceParamsOverrides, KdfAcceptancePayloadOverrides,
    KdfCompositionRefusal, KdfSuitePostureOverrides, accept_kdf, build_kdf_acceptance_deps,
    build_kdf_acceptance_params, build_kdf_acceptance_payload, build_kdf_suite_posture,
};

/// Covers: IC-05, CR-05, CR-11, BRANCH-SUITE-POSTURE-INCOHERENT, BRANCH-SUITE-KDF-MEMBER-MISMATCH, BRANCH-PAIRWISE-PROFILE-DISALLOWED-IN-DEPLOYMENT-SUITE, BRANCH-FIRST-FINDER-ESCROW-POLICY-VIOLATION
/// Contract: accept_kdf refuses incoherent KdfSuitePosture fields, KDF member vs suite_kdf disagreement, Q17g pairwise profiles bound to a deployment suite, and FirstFinderEscrow deterministic publisher-hierarchy or entitlement-scoped plans.
/// Arrange: table covering statement_form/capability_choice/credential_form/suite_kdf incoherences, Kmac256 vs Blake3Keyed suite mismatch, PairingKemHedgeSeed/Q17gHybridKem/Q17gEnvelopeWrapKey under a coherent suite, and FirstFinderEscrow publisher-hierarchy, entitlement-posture, and entitlement-slot violations.
/// Act: evaluate accept_kdf across all eleven suite-posture and FirstFinderEscrow refusal cases.
/// Assert: each case returns IncoherentSuitePosture, SuiteKdfMemberMismatch, PairwiseProfileDisallowedInDeploymentSuite, or FirstFinderEscrowPolicyViolation.
#[test]
fn accept_kdf_enforces_suite_posture_coherence_member_agreement_pairwise_isolation_and_first_finder_escrow_policy()
 {
    // Arrange
    let deps = build_kdf_acceptance_deps(KdfAcceptanceDepsOverrides);
    let coherent_pq_posture = build_kdf_suite_posture(KdfSuitePostureOverrides::default());
    let first_finder_asset_posture = build_kdf_suite_posture(KdfSuitePostureOverrides {
        authority_posture: Some(Some(DeploymentAuthorityPosture::FirstFinderEscrow)),
        ..KdfSuitePostureOverrides::default()
    });
    let cases = [
        (
            "BRANCH-SUITE-POSTURE-INCOHERENT: incoherent_statement_form_for_capability_choice",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::IncoherentSuitePosture {
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "BRANCH-SUITE-POSTURE-INCOHERENT: incoherent_credential_form_for_capability_choice",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    credential_form: Some(CredentialForm::C12MpCat3Asset),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::IncoherentSuitePosture {
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                credential_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "BRANCH-SUITE-POSTURE-INCOHERENT: incoherent_blake3_suite_kdf_with_lattice_capability",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    suite_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::IncoherentSuitePosture {
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "BRANCH-SUITE-KDF-MEMBER-MISMATCH: kmac256_member_disagrees_with_classical_blake3_suite_kdf",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    suite_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
                    capability_choice: Some(AlgebraicCapabilityChoice::Bls12_381),
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::SuiteKdfMemberMismatch {
                member: KdfIdentifier::Kmac256,
                expected_suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
        ),
        (
            "BRANCH-PAIRWISE-PROFILE-DISALLOWED-IN-DEPLOYMENT-SUITE: pairing_kem_hedge_seed_disallowed_in_deployment_suite",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::PairingKemHedgeSeed),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(coherent_pq_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite {
                domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
            },
        ),
        (
            "BRANCH-PAIRWISE-PROFILE-DISALLOWED-IN-DEPLOYMENT-SUITE: q17g_hybrid_kem_disallowed_in_deployment_suite",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        operation_mode: Some(KdfOperationMode::DualPrfCombine),
                        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(coherent_pq_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    secondary_key: Some(Some(KdfKeyInputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: KDF_OUTPUT_384_BYTES,
                        },
                    })),
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                })),
            }),
            KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            },
        ),
        (
            "BRANCH-PAIRWISE-PROFILE-DISALLOWED-IN-DEPLOYMENT-SUITE: q17g_envelope_wrap_disallowed_in_deployment_suite",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::Q17gEnvelopeWrapKey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(coherent_pq_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::PairwiseSessionTranscript),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite {
                domain_profile: KdfDomainProfile::Q17gEnvelopeWrapKey,
            },
        ),
        (
            "BRANCH-FIRST-FINDER-ESCROW-POLICY-VIOLATION: first_finder_escrow_refuses_publisher_root_hierarchy",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                suite_posture: Some(Some(first_finder_asset_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
                domain_profile: KdfDomainProfile::PublisherRoot,
                credential_form: CredentialForm::C12MpCat5Asset,
                attempted_scope: None,
            },
        ),
        (
            "BRANCH-FIRST-FINDER-ESCROW-POLICY-VIOLATION: first_finder_escrow_refuses_publisher_piece_group_key_hierarchy",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(first_finder_asset_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    derivation_context: Some(KdfContextFormDescriptor::DeploymentPieceGroup {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        group_index_form: GroupIndexForm::EvmAbi,
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
                domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
                credential_form: CredentialForm::C12MpCat5Asset,
                attempted_scope: None,
            },
        ),
        (
            "BRANCH-FIRST-FINDER-ESCROW-POLICY-VIOLATION: first_finder_escrow_refuses_entitlement_credential_form_posture",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::PlaintextRootVerificationKey),
                        output_width: Some(KdfOutputWidthDescriptor::Bits256),
                        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        }),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(build_kdf_suite_posture(KdfSuitePostureOverrides {
                    statement_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                    capability_choice: Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381),
                    credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    authority_posture: Some(Some(DeploymentAuthorityPosture::FirstFinderEscrow)),
                    ..KdfSuitePostureOverrides::default()
                }))),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides::default()),
            KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
                domain_profile: KdfDomainProfile::PlaintextRootVerificationKey,
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                attempted_scope: Some(IdentityScope::Entitlement),
            },
        ),
        (
            "BRANCH-FIRST-FINDER-ESCROW-POLICY-VIOLATION: first_finder_escrow_refuses_entitlement_scoped_input_slot",
            build_kdf_acceptance_params(KdfAcceptanceParamsOverrides {
                plan_params: Some(build_kdf_plan_params(
                    KdfPlanParamsConstructorParamsOverrides {
                        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
                        customization_policy: Some(KdfCustomizationPolicy::Custom(
                            build_custom_domain_label(
                                CustomDomainLabelConstructorParamsOverrides::default(),
                            ),
                        )),
                        ..KdfPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                suite_posture: Some(Some(first_finder_asset_posture)),
                ..KdfAcceptanceParamsOverrides::default()
            }),
            build_kdf_acceptance_payload(KdfAcceptancePayloadOverrides {
                slot_forms: Some(build_kdf_slot_forms(KdfSlotFormsOverrides {
                    primary_key: Some(KdfKeyInputFormDescriptor::SingleUseSecret {
                        single_use_form: SingleUseFormDescriptor::EntitlementScoped {
                            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: KDF_OUTPUT_256_BYTES,
                            },
                        },
                    }),
                    ..KdfSlotFormsOverrides::default()
                })),
            }),
            KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
                credential_form: CredentialForm::C12MpCat5Asset,
                attempted_scope: Some(IdentityScope::Entitlement),
            },
        ),
    ];

    for (case_name, params, payload, expected_refusal) in cases {
        // Act
        let outcome = accept_kdf(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "{case_name}");
    }
} // accept_kdf_enforces_suite_posture_coherence_member_agreement_pairwise_isolation_and_first_finder_escrow_policy

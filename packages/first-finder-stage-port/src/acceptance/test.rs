//! Unit tests for collaborator sets, composition admission happy paths, and accepted output projection in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialProductFormDescriptor,
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    DeploymentBootstrapInputFormOverrides, EscrowKemAndDeliveryInputFormOverrides,
    FirstFinderBootstrapOrigin, FirstFinderInnerFamilySelection,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageIdentifier,
    FirstFinderStageMemberDeclaration, FirstFinderStageMemberDeclarationOverrides,
    FirstFinderStageOutputForm, FirstFinderStagePlanParametersOverrides,
    RegistrationAndSeedingInputFormOverrides, build_deployment_bootstrap_input_form,
    build_escrow_kem_and_delivery_input_form, build_first_finder_stage_member_declaration,
    build_first_finder_stage_plan_parameters, build_registration_and_seeding_input_form,
};

use super::admit_first_finder_stage_composition;
use super::interface::{AdmitFirstFinderStageCompositionFn, FirstFinderStageCollaboratorSet};
use super::mock::{
    FirstFinderStageAcceptanceParamsOverrides, FirstFinderStageAcceptedOutputFormsOverrides,
    FirstFinderStageCollaboratorSetParamsOverrides, FirstFinderStageFinalityWiringOverrides,
    FirstFinderStageInputFormBundleOverrides, build_first_finder_stage_acceptance_params,
    build_first_finder_stage_accepted_output_forms,
    build_first_finder_stage_collaborator_set_params, build_first_finder_stage_finality_wiring,
    build_first_finder_stage_input_form_bundle,
};

/// Covers: IC-05, BRANCH-COLLABORATOR-SET-FROM-SELECTIONS
/// Contract: FirstFinderStageCollaboratorSet::from_selections preserves empty, partial, and complete closed selection sets in canonical Ord order with exact membership and cardinality.
/// Arrange: empty, partial two-element, and complete 19-element BTreeSets of FirstFinderInnerFamilySelection.
/// Act: construct FirstFinderStageCollaboratorSet via from_selections and inspect selections(), contains(), len(), and is_empty().
/// Assert: each set exposes exact membership, cardinality, emptiness flag, and strictly ascending canonical Ord order.
#[test]
fn collaborator_set_from_selections_preserves_empty_partial_and_complete_sets() {
    // Arrange
    let empty_selections = BTreeSet::new();
    let partial_selections = BTreeSet::from([
        FirstFinderInnerFamilySelection::IdempotencyStore,
        FirstFinderInnerFamilySelection::Ingest,
    ]);
    let full_selections = BTreeSet::from(FirstFinderInnerFamilySelection::ALL);

    // Act
    let empty = FirstFinderStageCollaboratorSet::from_selections(
        build_first_finder_stage_collaborator_set_params(
            FirstFinderStageCollaboratorSetParamsOverrides {
                selections: Some(empty_selections.clone()),
            },
        ),
    );
    let partial = FirstFinderStageCollaboratorSet::from_selections(
        build_first_finder_stage_collaborator_set_params(
            FirstFinderStageCollaboratorSetParamsOverrides {
                selections: Some(partial_selections.clone()),
            },
        ),
    );
    let complete = FirstFinderStageCollaboratorSet::from_selections(
        build_first_finder_stage_collaborator_set_params(
            FirstFinderStageCollaboratorSetParamsOverrides {
                selections: Some(full_selections.clone()),
            },
        ),
    );

    // Assert
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.selections(), &empty_selections);
    assert!(!empty.contains(FirstFinderInnerFamilySelection::Ingest));

    assert!(!partial.is_empty());
    assert_eq!(partial.len(), 2);
    assert_eq!(partial.selections(), &partial_selections);
    assert!(partial.contains(FirstFinderInnerFamilySelection::Ingest));
    assert!(partial.contains(FirstFinderInnerFamilySelection::IdempotencyStore));
    assert!(!partial.contains(FirstFinderInnerFamilySelection::Custody));
    let partial_order: Vec<FirstFinderInnerFamilySelection> =
        partial.selections().iter().copied().collect();
    assert_eq!(
        partial_order,
        vec![
            FirstFinderInnerFamilySelection::Ingest,
            FirstFinderInnerFamilySelection::IdempotencyStore,
        ]
    );

    assert!(!complete.is_empty());
    assert_eq!(complete.len(), 19);
    assert_eq!(complete.selections(), &full_selections);
} // collaborator_set_from_selections_preserves_empty_partial_and_complete_sets

/// Covers: IC-05, BRANCH-COLLABORATOR-SET-CANONICAL-BOOTSTRAP
/// Contract: FirstFinderStageCollaboratorSet::canonical_bootstrap populates all 19 FirstFinderInnerFamilySelection::ALL variants matching canonical_bootstrap_declaration().inner_family_selections().
/// Arrange: canonical FirstFinderStageMemberDeclaration for Bootstrap.
/// Act: invoke FirstFinderStageCollaboratorSet::canonical_bootstrap().
/// Assert: returned set has len 19, is non-empty, equals declaration.inner_family_selections(), and iterates in exact FirstFinderInnerFamilySelection::ALL order.
#[test]
fn collaborator_set_canonical_bootstrap_populates_all_nineteen_inner_families() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();

    // Act
    let collaborators = FirstFinderStageCollaboratorSet::canonical_bootstrap();

    // Assert
    assert!(!collaborators.is_empty());
    assert_eq!(collaborators.len(), 19);
    assert_eq!(
        collaborators.selections(),
        declaration.inner_family_selections()
    );
    let ordered: Vec<FirstFinderInnerFamilySelection> =
        collaborators.selections().iter().copied().collect();
    assert_eq!(ordered.as_slice(), &FirstFinderInnerFamilySelection::ALL);
    for selection in FirstFinderInnerFamilySelection::ALL {
        assert!(collaborators.contains(selection));
    }
} // collaborator_set_canonical_bootstrap_populates_all_nineteen_inner_families

/// Covers: IC-05, FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-ACCEPT-COMPOSITION-ADMITTED, BRANCH-ACCEPTED-OUTPUT-FORMS-PROJECTION
/// Contract: admit_first_finder_stage_composition admits aligned PQ DirectOnMiss and ClassicalPairingLaunch Evm ExplicitPublisherDependencyClosure compositions, admits upstream non-compensable stages when post-admission refusal is false, and projects all metadata and 3 deterministic output forms.
/// Arrange: canonical Bootstrap declaration for DirectOnMiss/PurePostQuantumLattice/ChainPq, IdempotentCheckpointResume declaration for ExplicitPublisherDependencyClosure/ClassicalPairingLaunch/Evm/Blake3Bao1k/NinetySixIvThirtyTwo/Blake3KeyedClassical/Settled, and a non-refusal-capable declaration with upstream_non_compensable_irreversible_stage_present=true.
/// Act: invoke admit_first_finder_stage_composition through AdmitFirstFinderStageCompositionFn on each valid composition and inspect all accessors plus output_forms().
/// Assert: every valid composition returns Ok with exact metadata, exact three inherited output forms matching build_first_finder_stage_accepted_output_forms on defaults, and a 3-element canonical Ord BTreeSet.
#[test]
fn admit_composition_admits_canonical_pq_direct_and_explicit_closure_and_projects_outputs() {
    // Arrange
    let admit_fn: AdmitFirstFinderStageCompositionFn = admit_first_finder_stage_composition;
    let canonical_declaration =
        FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let default_params =
        build_first_finder_stage_acceptance_params(&canonical_declaration, Default::default());
    let expected_default_output =
        build_first_finder_stage_accepted_output_forms(Default::default());

    let classical_declaration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            crash_repetition_policy: Some(
                FirstFinderStageCrashRepetitionPolicy::IdempotentCheckpointResume,
            ),
            ..Default::default()
        });
    let classical_plan =
        build_first_finder_stage_plan_parameters(FirstFinderStagePlanParametersOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            min_settlement_tier: Some(SettlementTierIdentifier::Hard),
            ..Default::default()
        });
    let classical_inputs = build_first_finder_stage_input_form_bundle(
        FirstFinderStageInputFormBundleOverrides {
            deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                DeploymentBootstrapInputFormOverrides {
                    origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
                    compatibility_statement_form: Some(
                        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    ),
                    piece_geometry_form: Some(PieceGeometryForm::FieldFrame {
                        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                        extent_width: ExtentWireWidth::TwoFiftySix,
                    }),
                    group_index_form: Some(GroupIndexForm::FieldFrame),
                    ciphertext_root_form: Some(MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    sidecar_root_form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                    trapdoor_intermediate_secret_form: Some(None),
                    ..Default::default()
                },
            )),
            escrow_kem_and_delivery: Some(build_escrow_kem_and_delivery_input_form(
                EscrowKemAndDeliveryInputFormOverrides {
                    parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
                    issuance_secret_form: Some(
                        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    issuance_secret_custody_form: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::IssuanceSecret {
                            declared_byte_length: BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
                        },
                    }),
                    credential_product_form: Some(
                        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    reissue_witness_form: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                    ),
                    capsule_form: Some(
                        protocol_products::capsule_and_key_forms::CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    encapsulated_key_form: Some(
                        protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    wrapped_piece_group_key_form: Some(
                        WrappedPieceGroupKeyFormDescriptor::Blake3KeyedNinetySixIvThirtyTwo,
                    ),
                    sidecar_entry_form: Some(
                        SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
                    ),
                    finder_envelope_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    self_grant_envelope_form: Some(
                        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                    ),
                    self_grant_wrap_coins_form: Some(
                        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                    ),
                    self_grant_statement_form: Some(
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                    ),
                    self_grant_proof_form: Some(
                        DeliveryProofFormDescriptor::SchnorrG2DirectMint,
                    ),
                    ..Default::default()
                },
            )),
            registration_and_seeding: Some(build_registration_and_seeding_input_form(
                RegistrationAndSeedingInputFormOverrides {
                    principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                    min_settlement_tier: Some(SettlementTierIdentifier::Settled),
                    handshake_key_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    ciphertext_locator_form: Some(
                        SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                            scheme_id: CommitmentSchemeId::Blake3Bao1k,
                            codec_kind: SwarmCodecKind::FieldFrame,
                        },
                    ),
                    sidecar_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let classical_params = build_first_finder_stage_acceptance_params(
        &classical_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            plan_parameters: Some(classical_plan),
            input_forms: Some(classical_inputs),
            ..Default::default()
        },
    );

    let non_refusal_declaration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            can_raise_post_admission_refusal: Some(false),
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        });
    let non_refusal_params = build_first_finder_stage_acceptance_params(
        &non_refusal_declaration,
        FirstFinderStageAcceptanceParamsOverrides {
            finality_wiring: Some(build_first_finder_stage_finality_wiring(
                FirstFinderStageFinalityWiringOverrides {
                    upstream_non_compensable_irreversible_stage_present: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let default_result = admit_fn(default_params);
    let classical_result = admit_fn(classical_params);
    let non_refusal_result = admit_fn(non_refusal_params);

    // Assert
    assert_eq!(default_result, Ok(expected_default_output));
    assert_eq!(
        expected_default_output.member(),
        FirstFinderStageIdentifier::Bootstrap
    );
    assert_eq!(
        expected_default_output.origin(),
        FirstFinderBootstrapOrigin::DirectOnMiss
    );
    assert_eq!(
        expected_default_output.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert_eq!(
        expected_default_output.commitment_scheme_id(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        expected_default_output.counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
    assert_eq!(
        expected_default_output.wrap_suite(),
        SidecarWrapSuiteIdentifier::Kmac256OptionH1
    );
    assert_eq!(
        expected_default_output.chain_forms(),
        SuiteChainFormsIdentifier::ChainPq
    );
    let expected_default_set = BTreeSet::from([
        expected_default_output.foreground_cas_served(),
        expected_default_output.bootstrap_completed(),
        expected_default_output.bootstrap_checkpoint_recorded(),
    ]);
    assert_eq!(expected_default_set.len(), 3);
    assert_eq!(expected_default_output.output_forms(), expected_default_set);

    let expected_classical_output = build_first_finder_stage_accepted_output_forms(
        FirstFinderStageAcceptedOutputFormsOverrides {
            origin: Some(FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure),
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            foreground_cas_served: Some(FirstFinderStageOutputForm::ForegroundCasServed {
                plaintext_root_form: classical_inputs.foreground_ingest.plaintext_root_form(),
                upstream_attestation_presence: classical_inputs
                    .foreground_ingest
                    .upstream_attestation_presence(),
            }),
            bootstrap_completed: Some(FirstFinderStageOutputForm::BootstrapCompleted {
                deployment_id_form: classical_inputs.deployment_bootstrap.deployment_id_form(),
                hash_card_form: classical_inputs.registration_and_seeding.hash_card_form(),
                ciphertext_root_form: classical_inputs.deployment_bootstrap.ciphertext_root_form(),
                sidecar_root_form: classical_inputs.deployment_bootstrap.sidecar_root_form(),
                ciphertext_locator_form: classical_inputs
                    .registration_and_seeding
                    .ciphertext_locator_form(),
                sidecar_locator_form: classical_inputs
                    .registration_and_seeding
                    .sidecar_locator_form(),
                self_grant_envelope_form: classical_inputs
                    .escrow_kem_and_delivery
                    .self_grant_envelope_form(),
                self_grant_interval_form: classical_inputs
                    .escrow_kem_and_delivery
                    .self_grant_interval_form(),
            }),
            bootstrap_checkpoint_recorded: Some(
                FirstFinderStageOutputForm::BootstrapCheckpointRecorded {
                    outcome_record_version: classical_inputs
                        .registration_and_seeding
                        .outcome_record_version(),
                    idempotency_scope: classical_inputs
                        .registration_and_seeding
                        .idempotency_scope(),
                    output_slot_custody_mode: classical_inputs
                        .registration_and_seeding
                        .output_slot_custody_mode(),
                },
            ),
            ..Default::default()
        },
    );
    assert_eq!(classical_result, Ok(expected_classical_output));
    assert_eq!(expected_classical_output.output_forms().len(), 3);

    assert_eq!(non_refusal_result, Ok(expected_default_output));
} // admit_composition_admits_canonical_pq_direct_and_explicit_closure_and_projects_outputs

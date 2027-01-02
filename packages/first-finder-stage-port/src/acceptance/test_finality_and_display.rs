//! Unit tests for crash-repetition policy, finality-wiring, undeclared computed-output refusals, and secret-free Display/Error formatting in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::num::NonZeroU64;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};

use crate::declaration::{
    ContentByteLimitPolicy, DeploymentBootstrapInputFormOverrides, FirstFinderBootstrapOrigin,
    FirstFinderDeclaredSlotKind, FirstFinderInnerFamilySelection,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageInputForm,
    FirstFinderStageMemberDeclaration, FirstFinderStageMemberDeclarationOverrides,
    FirstFinderStageOutputForm, build_deployment_bootstrap_input_form,
    build_first_finder_stage_member_declaration,
};

use super::admit_first_finder_stage_composition;
use super::interface::FirstFinderStageCompositionRefusal;
use super::mock::{
    FirstFinderStageAcceptanceParamsOverrides, FirstFinderStageFinalityWiringOverrides,
    FirstFinderStageInputFormBundleOverrides, build_first_finder_stage_acceptance_params,
    build_first_finder_stage_accepted_output_forms, build_first_finder_stage_finality_wiring,
    build_first_finder_stage_input_form_bundle,
};

/// Covers: FF-03, FF-07, BRANCH-ACCEPT-CRASH-REPETITION-UNSUPPORTED
/// Contract: admit_first_finder_stage_composition refuses declarations with FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit.
/// Arrange: valid declaration overridden with crash_repetition_policy = AtomicSingleCommit.
/// Act: invoke admit_first_finder_stage_composition.
/// Assert: returns Err(UnsupportedCrashRepetitionPolicy { actual_policy: AtomicSingleCommit }).
#[test]
fn admit_composition_refuses_atomic_single_commit_crash_repetition_policy() {
    // Arrange
    let declaration =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            crash_repetition_policy: Some(
                FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit,
            ),
            ..Default::default()
        });
    let params = build_first_finder_stage_acceptance_params(&declaration, Default::default());

    // Act
    let result = admit_first_finder_stage_composition(params);

    // Assert
    assert_eq!(
        result,
        Err(
            FirstFinderStageCompositionRefusal::UnsupportedCrashRepetitionPolicy {
                actual_policy: FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit,
            }
        )
    );
} // admit_composition_refuses_atomic_single_commit_crash_repetition_policy

/// Covers: IC-05, FF-03, FF-05, FF-06, FF-07, BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION
/// Contract: admit_first_finder_stage_composition refuses missing compensable finalizer or compensation, missing lease-fenced reconciliation, upstream non-compensable stage ahead of refusal-capable member, and downstream refusal-capable stage after Terminal commit.
/// Arrange: canonical declaration paired with each finality-wiring defect across all six failure combinations.
/// Act: invoke admit_first_finder_stage_composition for each defective finality wiring.
/// Assert: returns exact IncompleteCompensableWiring, MissingLeaseFencedReconciliation, UpstreamNonCompensableStage, and DownstreamRefusalAfterTerminal refusals.
#[test]
fn admit_composition_refuses_finality_wiring_violations() {
    // Arrange
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let cases = [
        (
            "BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION: missing compensable finalizer",
            build_first_finder_stage_acceptance_params(
                &canonical,
                FirstFinderStageAcceptanceParamsOverrides {
                    finality_wiring: Some(build_first_finder_stage_finality_wiring(
                        FirstFinderStageFinalityWiringOverrides {
                            compensable_finalizer_wired: Some(false),
                            compensable_compensation_wired: Some(true),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStageCompositionRefusal::IncompleteCompensableWiring {
                finalizer_wired: false,
                compensation_wired: true,
            },
        ),
        (
            "BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION: missing compensable compensation",
            build_first_finder_stage_acceptance_params(
                &canonical,
                FirstFinderStageAcceptanceParamsOverrides {
                    finality_wiring: Some(build_first_finder_stage_finality_wiring(
                        FirstFinderStageFinalityWiringOverrides {
                            compensable_finalizer_wired: Some(true),
                            compensable_compensation_wired: Some(false),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStageCompositionRefusal::IncompleteCompensableWiring {
                finalizer_wired: true,
                compensation_wired: false,
            },
        ),
        (
            "BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION: missing both compensable finalizer and compensation",
            build_first_finder_stage_acceptance_params(
                &canonical,
                FirstFinderStageAcceptanceParamsOverrides {
                    finality_wiring: Some(build_first_finder_stage_finality_wiring(
                        FirstFinderStageFinalityWiringOverrides {
                            compensable_finalizer_wired: Some(false),
                            compensable_compensation_wired: Some(false),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStageCompositionRefusal::IncompleteCompensableWiring {
                finalizer_wired: false,
                compensation_wired: false,
            },
        ),
        (
            "BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION: missing lease-fenced reconciliation",
            build_first_finder_stage_acceptance_params(
                &canonical,
                FirstFinderStageAcceptanceParamsOverrides {
                    finality_wiring: Some(build_first_finder_stage_finality_wiring(
                        FirstFinderStageFinalityWiringOverrides {
                            lease_fenced_reconciliation_wired: Some(false),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStageCompositionRefusal::MissingLeaseFencedReconciliation,
        ),
        (
            "BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION: upstream non-compensable stage",
            build_first_finder_stage_acceptance_params(
                &canonical,
                FirstFinderStageAcceptanceParamsOverrides {
                    finality_wiring: Some(build_first_finder_stage_finality_wiring(
                        FirstFinderStageFinalityWiringOverrides {
                            upstream_non_compensable_irreversible_stage_present: Some(true),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStageCompositionRefusal::UpstreamNonCompensableStage,
        ),
        (
            "BRANCH-ACCEPT-FINALITY-WIRING-VIOLATION: downstream refusal after terminal",
            build_first_finder_stage_acceptance_params(
                &canonical,
                FirstFinderStageAcceptanceParamsOverrides {
                    finality_wiring: Some(build_first_finder_stage_finality_wiring(
                        FirstFinderStageFinalityWiringOverrides {
                            downstream_refusal_capable_stage_after_terminal: Some(true),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            FirstFinderStageCompositionRefusal::DownstreamRefusalAfterTerminal,
        ),
    ];

    for (case_name, params, expected_refusal) in cases {
        // Act
        let result = admit_first_finder_stage_composition(params);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }
} // admit_composition_refuses_finality_wiring_violations

/// Covers: IC-05, FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, BRANCH-ACCEPT-COMPUTED-OUTPUT-UNDECLARED
/// Contract: admit_first_finder_stage_composition fails closed with ComputedOutputNotDeclared whenever ForegroundCasServed, BootstrapCompleted, or BootstrapCheckpointRecorded is absent from declaration.emitted_output_forms().
/// Arrange: declarations omitting ForegroundCasServed and BootstrapCheckpointRecorded respectively, plus canonical declaration fed FieldFrame bootstrap roots paired with EvmAbi locators so computed BootstrapCompleted is undeclared.
/// Act: invoke admit_first_finder_stage_composition on all three cases.
/// Assert: each call returns Err(ComputedOutputNotDeclared { computed_form }) holding the exact undeclared computed output form.
#[test]
fn admit_composition_refuses_undeclared_computed_output_forms() {
    // Arrange
    let canonical = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let expected_default = build_first_finder_stage_accepted_output_forms(Default::default());

    let mut without_foreground = canonical.emitted_output_forms().clone();
    without_foreground.remove(&expected_default.foreground_cas_served());
    let decl_without_foreground =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            emitted_output_forms: Some(without_foreground),
            ..Default::default()
        });

    let mut without_checkpoint = canonical.emitted_output_forms().clone();
    without_checkpoint.remove(&expected_default.bootstrap_checkpoint_recorded());
    let decl_without_checkpoint =
        build_first_finder_stage_member_declaration(FirstFinderStageMemberDeclarationOverrides {
            emitted_output_forms: Some(without_checkpoint),
            ..Default::default()
        });

    let field_frame_bootstrap =
        build_deployment_bootstrap_input_form(DeploymentBootstrapInputFormOverrides {
            piece_geometry_form: Some(PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
            group_index_form: Some(GroupIndexForm::FieldFrame),
            ciphertext_root_form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            sidecar_root_form: Some(MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            ..Default::default()
        });
    let mixed_codec_inputs =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            deployment_bootstrap: Some(field_frame_bootstrap),
            ..Default::default()
        });
    let expected_undeclared_completed = FirstFinderStageOutputForm::BootstrapCompleted {
        deployment_id_form: mixed_codec_inputs.deployment_bootstrap.deployment_id_form(),
        hash_card_form: mixed_codec_inputs.registration_and_seeding.hash_card_form(),
        ciphertext_root_form: mixed_codec_inputs
            .deployment_bootstrap
            .ciphertext_root_form(),
        sidecar_root_form: mixed_codec_inputs.deployment_bootstrap.sidecar_root_form(),
        ciphertext_locator_form: mixed_codec_inputs
            .registration_and_seeding
            .ciphertext_locator_form(),
        sidecar_locator_form: mixed_codec_inputs
            .registration_and_seeding
            .sidecar_locator_form(),
        self_grant_envelope_form: mixed_codec_inputs
            .escrow_kem_and_delivery
            .self_grant_envelope_form(),
        self_grant_interval_form: mixed_codec_inputs
            .escrow_kem_and_delivery
            .self_grant_interval_form(),
    };

    // Act
    let res_missing_foreground = admit_first_finder_stage_composition(
        build_first_finder_stage_acceptance_params(&decl_without_foreground, Default::default()),
    );
    let res_missing_completed =
        admit_first_finder_stage_composition(build_first_finder_stage_acceptance_params(
            &canonical,
            FirstFinderStageAcceptanceParamsOverrides {
                input_forms: Some(mixed_codec_inputs),
                ..Default::default()
            },
        ));
    let res_missing_checkpoint = admit_first_finder_stage_composition(
        build_first_finder_stage_acceptance_params(&decl_without_checkpoint, Default::default()),
    );

    // Assert
    assert_eq!(
        res_missing_foreground,
        Err(
            FirstFinderStageCompositionRefusal::ComputedOutputNotDeclared {
                computed_form: Box::new(expected_default.foreground_cas_served()),
            }
        )
    );
    assert_eq!(
        res_missing_completed,
        Err(
            FirstFinderStageCompositionRefusal::ComputedOutputNotDeclared {
                computed_form: Box::new(expected_undeclared_completed),
            }
        )
    );
    assert_eq!(
        res_missing_checkpoint,
        Err(
            FirstFinderStageCompositionRefusal::ComputedOutputNotDeclared {
                computed_form: Box::new(expected_default.bootstrap_checkpoint_recorded()),
            }
        )
    );
} // admit_composition_refuses_undeclared_computed_output_forms

/// Covers: IC-05, FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: FirstFinderStageCompositionRefusal implements Send + Sync + 'static + std::error::Error with source() == None and secret-free Display rendering canonical names, descriptors, and bounds across all 22 variants.
/// Arrange: all 22 FirstFinderStageCompositionRefusal variants with distinct expected canonical tokens.
/// Act: format each variant via Display, inspect std::error::Error::source, and verify thread-safety trait bounds.
/// Assert: every variant returns source() == None, produces a non-empty unique diagnostic containing its expected canonical spelling or integer bound, and satisfies Send + Sync + 'static.
#[test]
fn composition_refusal_display_and_error_surface_is_secret_free_and_thread_safe() {
    fn assert_thread_safe_error<T: Error + Send + Sync + 'static>() {}
    assert_thread_safe_error::<FirstFinderStageCompositionRefusal>();

    // Arrange
    let inputs = build_first_finder_stage_input_form_bundle(Default::default());
    let outputs = build_first_finder_stage_accepted_output_forms(Default::default());
    let bounded_8k = ContentByteLimitPolicy::Bounded {
        max_object_bytes: NonZeroU64::new(8_192).unwrap_or(NonZeroU64::MIN),
    };
    let variants: [(&str, FirstFinderStageCompositionRefusal, &str); 22] = [
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: MissingCollaboratorSelections",
            FirstFinderStageCompositionRefusal::MissingCollaboratorSelections {
                missing: BTreeSet::from([
                    FirstFinderInnerFamilySelection::Custody,
                    FirstFinderInnerFamilySelection::IdempotencyStore,
                ]),
            },
            FirstFinderInnerFamilySelection::Custody.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: OriginNotAdmitted",
            FirstFinderStageCompositionRefusal::OriginNotAdmitted {
                origin: FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
            },
            FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: BootstrapOriginConflict",
            FirstFinderStageCompositionRefusal::BootstrapOriginConflict {
                plan_origin: FirstFinderBootstrapOrigin::DirectOnMiss,
                slot_origin: FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
            },
            FirstFinderBootstrapOrigin::DirectOnMiss.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: SlotFormNotAccepted",
            FirstFinderStageCompositionRefusal::SlotFormNotAccepted {
                slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
                actual_form: Box::new(FirstFinderStageInputForm::ForegroundIngest(
                    inputs.foreground_ingest,
                )),
            },
            FirstFinderDeclaredSlotKind::ForegroundIngest.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: ContentByteLimitPolicyExceeded",
            FirstFinderStageCompositionRefusal::ContentByteLimitPolicyExceeded {
                effective_policy: bounded_8k,
                actual_policy: ContentByteLimitPolicy::Unbounded,
            },
            "Unbounded",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: StreamingFrameLimitOutOfRange",
            FirstFinderStageCompositionRefusal::StreamingFrameLimitOutOfRange {
                declared_max_slice_bytes: 4_096,
                declared_max_frame_bytes: 8_192,
                actual_slice_bytes: 16_384,
                actual_frame_bytes: 32_768,
            },
            "16384",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: CompatibilityStatementConflict",
            FirstFinderStageCompositionRefusal::CompatibilityStatementConflict {
                plan_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                bootstrap_statement_form:
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: CredentialStatementIncompatibility",
            FirstFinderStageCompositionRefusal::CredentialStatementIncompatibility {
                plan_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                derived_statement_form:
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            CredentialForm::BonehBoyenBls12_381Asset.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: ChainFormsCapabilityRefusal",
            FirstFinderStageCompositionRefusal::ChainFormsCapabilityRefusal {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
            AlgebraicCapabilityChoice::Bls12_381.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: BootstrapCommitmentSchemeConflict",
            FirstFinderStageCompositionRefusal::BootstrapCommitmentSchemeConflict {
                plan_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                slot_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            CommitmentSchemeId::Blake3Bao1k.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: LocatorCommitmentSchemeConflict",
            FirstFinderStageCompositionRefusal::LocatorCommitmentSchemeConflict {
                plan_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            CommitmentSchemeId::CtMerkle512_4kV1.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: CounterLayoutConflict",
            FirstFinderStageCompositionRefusal::CounterLayoutConflict {
                slot_kind: FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
                plan_layout: CounterLayout::SixtyFourIvSixtyFour,
                slot_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            CounterLayout::NinetySixIvThirtyTwo.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: SidecarWrapSuiteConflict",
            FirstFinderStageCompositionRefusal::SidecarWrapSuiteConflict {
                plan_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                slot_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: SignedIntentFormConflict",
            FirstFinderStageCompositionRefusal::SignedIntentFormConflict {
                plan_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                slot_intent_form: SignedIntentFormDescriptor::EvmEip712,
            },
            SignedIntentFormDescriptor::EvmEip712.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: EntitlementFormConflict",
            FirstFinderStageCompositionRefusal::EntitlementFormConflict {
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            },
            EntitlementIdFormDescriptor::EvmUint256.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: SettlementTierBelowMinimum",
            FirstFinderStageCompositionRefusal::SettlementTierBelowMinimum {
                plan_minimum_tier: SettlementTierIdentifier::Settled,
                slot_tier: SettlementTierIdentifier::Hard,
            },
            SettlementTierIdentifier::Settled.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: UnsupportedCrashRepetitionPolicy",
            FirstFinderStageCompositionRefusal::UnsupportedCrashRepetitionPolicy {
                actual_policy: FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit,
            },
            FirstFinderStageCrashRepetitionPolicy::AtomicSingleCommit.name(),
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: IncompleteCompensableWiring",
            FirstFinderStageCompositionRefusal::IncompleteCompensableWiring {
                finalizer_wired: false,
                compensation_wired: true,
            },
            "finalizer_wired=false",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: MissingLeaseFencedReconciliation",
            FirstFinderStageCompositionRefusal::MissingLeaseFencedReconciliation,
            "lease-fenced",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: UpstreamNonCompensableStage",
            FirstFinderStageCompositionRefusal::UpstreamNonCompensableStage,
            "upstream",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: DownstreamRefusalAfterTerminal",
            FirstFinderStageCompositionRefusal::DownstreamRefusalAfterTerminal,
            "terminal",
        ),
        (
            "BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE: ComputedOutputNotDeclared",
            FirstFinderStageCompositionRefusal::ComputedOutputNotDeclared {
                computed_form: Box::new(outputs.foreground_cas_served()),
            },
            "ForegroundCasServed",
        ),
    ];

    // Act
    let mut rendered_messages = BTreeSet::new();
    for (case_name, refusal, expected_token) in &variants {
        let message = refusal.to_string();
        let source_is_none = refusal.source().is_none();

        // Assert
        assert!(source_is_none, "{case_name}: source() must be None");
        assert!(
            !message.is_empty(),
            "{case_name}: Display must be non-empty"
        );
        assert!(
            message.contains(expected_token),
            "{case_name}: expected '{expected_token}' in '{message}'"
        );
        assert!(
            rendered_messages.insert(message),
            "{case_name}: Display message must be unique across variants"
        );
    }
    assert_eq!(rendered_messages.len(), 22);
} // composition_refusal_display_and_error_surface_is_secret_free_and_thread_safe

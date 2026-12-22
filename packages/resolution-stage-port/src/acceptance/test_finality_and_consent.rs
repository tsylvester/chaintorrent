//! Unit tests proving finality, crash-repetition, `SI-20` consent gates, and emitted output-form membership for [`super`].

use std::collections::BTreeSet;

use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    ResolutionConsentStateConstructorParamsOverrides, ResolutionCrashRepetitionPolicy,
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageIdentifier,
    ResolutionStageInputForm, ResolutionStageInputSlot,
    ResolutionStageMemberDeclarationConstructorParamsOverrides, ResolutionStageOperationKind,
    ResolutionStageOutputForm, ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_consent_state, build_resolution_stage_member_declaration,
    build_resolution_stage_plan_parameters,
};

use super::admit_resolution_stage_composition;
use super::interface::ResolutionStageCompositionRefusal;
use super::mock::{
    ResolutionStageAcceptanceParamsOverrides, build_resolution_stage_acceptance_params,
};

/// Covers: IC-05, BRANCH-ACCEPT-FINALITY-AND-CRASH-REPETITION-REFUSED
/// Contract: admit_resolution_stage_composition refuses composition when declaration.supported_finality_modes omits plan_parameters.finality_mode.
/// Arrange: member declaration supporting only Compensable finality paired with a Resumable SynthesizeOutagePackument plan.
/// Act: invoke admit_resolution_stage_composition.
/// Assert: returns Err(UnsupportedFinalityMode) carrying member_id and Resumable.
#[test]
fn unsupported_finality_mode_is_refused() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            supported_finality_modes: Some(BTreeSet::from([
                ResolutionStageFinalityMode::Compensable,
            ])),
            ..Default::default()
        },
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::SynthesizeOutagePackument),
            finality_mode: Some(ResolutionStageFinalityMode::Resumable),
            ..Default::default()
        },
    );

    // Act
    let result = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
        &declaration,
        &plan,
        ResolutionStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        result,
        Err(ResolutionStageCompositionRefusal::UnsupportedFinalityMode {
            member_id: ResolutionStageIdentifier::HedgedResolution,
            finality_mode: ResolutionStageFinalityMode::Resumable,
        })
    );
} // unsupported_finality_mode_is_refused

/// Covers: IC-05, PR-10, PR-11, LC-12, BRANCH-ACCEPT-FINALITY-AND-CRASH-REPETITION-REFUSED
/// Contract: admit_resolution_stage_composition refuses EnqueueGrantRequestBatch and PrefetchSetMatch input forms whose declared_finality_mode disagrees with plan_parameters.finality_mode.
/// Arrange: canonical declaration, Compensable plans for EnqueueGrantRequestBatch and PrefetchSetMatch, and Resumable input forms for each slot.
/// Act: invoke admit_resolution_stage_composition on both mismatched slots.
/// Assert: both return Err(InputFormFinalityModeMismatch) carrying Compensable, Resumable, and the matching input_slot.
#[test]
fn input_form_finality_mode_mismatch_is_refused_for_lease_fenced_slots() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let grant_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            finality_mode: Some(ResolutionStageFinalityMode::Compensable),
            ..Default::default()
        },
    );
    let prefetch_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            finality_mode: Some(ResolutionStageFinalityMode::Compensable),
            ..Default::default()
        },
    );

    // Act
    let grant_result =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &grant_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::EnqueueGrantRequestBatch {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                    caip2_namespace: Caip2ChainNamespace::Eip155,
                    finality_mode: ResolutionStageFinalityMode::Resumable,
                }),
            },
        ));
    let prefetch_result =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &prefetch_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::PrefetchSetMatch {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                    credential_form: CredentialForm::C12MpCat5Asset,
                    finality_mode: ResolutionStageFinalityMode::Resumable,
                }),
            },
        ));

    // Assert
    assert_eq!(
        grant_result,
        Err(
            ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch {
                plan_finality_mode: ResolutionStageFinalityMode::Compensable,
                slot_finality_mode: ResolutionStageFinalityMode::Resumable,
                input_slot: ResolutionStageInputSlot::GrantRequestBatch,
            }
        )
    );
    assert_eq!(
        prefetch_result,
        Err(
            ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch {
                plan_finality_mode: ResolutionStageFinalityMode::Compensable,
                slot_finality_mode: ResolutionStageFinalityMode::Resumable,
                input_slot: ResolutionStageInputSlot::SetMatchPrefetch,
            }
        )
    );
} // input_form_finality_mode_mismatch_is_refused_for_lease_fenced_slots

/// Covers: IC-05, PR-03, PR-10, PR-11, BRANCH-ACCEPT-FINALITY-AND-CRASH-REPETITION-REFUSED
/// Contract: admit_resolution_stage_composition refuses any irreversible operation against a declaration claiming performs_irreversible_side_effect == false.
/// Arrange: member declaration with performs_irreversible_side_effect set to false paired with ResolvePackage, EnqueueGrantRequestBatch, and PrefetchSetMatch plans.
/// Act: invoke admit_resolution_stage_composition for all three irreversible operations.
/// Assert: each returns Err(IrreversibleEffectDeclarationMismatch) naming member_id and the planned operation_kind.
#[test]
fn irreversible_effect_declaration_mismatch_is_refused() {
    // Arrange
    let read_only_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            performs_irreversible_side_effect: Some(false),
            ..Default::default()
        },
    );
    let irreversible_ops = [
        ResolutionStageOperationKind::ResolvePackage,
        ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        ResolutionStageOperationKind::PrefetchSetMatch,
    ];

    // Act
    for operation_kind in irreversible_ops {
        let plan = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(operation_kind),
                ..Default::default()
            },
        );
        let result = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &read_only_decl,
            &plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));

        // Assert
        assert_eq!(
            result,
            Err(
                ResolutionStageCompositionRefusal::IrreversibleEffectDeclarationMismatch {
                    member_id: ResolutionStageIdentifier::HedgedResolution,
                    operation_kind,
                }
            )
        );
    }
} // irreversible_effect_declaration_mismatch_is_refused

/// Covers: IC-05, PR-10, PR-11, LC-12, BRANCH-ACCEPT-FINALITY-AND-CRASH-REPETITION-REFUSED, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: EnqueueGrantRequestBatch and PrefetchSetMatch refuse PureRetryableProbe crash-repetition policy, whereas ResolvePackage, SynthesizeOutagePackument, and EvaluateIndependenceHealth admit it.
/// Arrange: member declaration with PureRetryableProbe paired with all five DefaultHedged operations.
/// Act: invoke admit_resolution_stage_composition for each operation.
/// Assert: EnqueueGrantRequestBatch and PrefetchSetMatch return Err(IncompatibleCrashRepetitionPolicy); the remaining three operations return Ok.
#[test]
fn incompatible_crash_repetition_policy_refuses_lease_fenced_write_ops_only() {
    // Arrange
    let probe_only_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            crash_repetition_policy: Some(ResolutionCrashRepetitionPolicy::PureRetryableProbe),
            ..Default::default()
        },
    );

    // Act
    for operation_kind in [
        ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        ResolutionStageOperationKind::PrefetchSetMatch,
    ] {
        let plan = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(operation_kind),
                ..Default::default()
            },
        );
        let result = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &probe_only_decl,
            &plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));

        // Assert
        assert_eq!(
            result,
            Err(
                ResolutionStageCompositionRefusal::IncompatibleCrashRepetitionPolicy {
                    member_id: ResolutionStageIdentifier::HedgedResolution,
                    operation_kind,
                    actual_policy: ResolutionCrashRepetitionPolicy::PureRetryableProbe,
                }
            )
        );
    }

    for operation_kind in [
        ResolutionStageOperationKind::ResolvePackage,
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        ResolutionStageOperationKind::EvaluateIndependenceHealth,
    ] {
        let plan = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(operation_kind),
                ..Default::default()
            },
        );
        assert!(
            admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                &probe_only_decl,
                &plan,
                ResolutionStageAcceptanceParamsOverrides::default(),
            ))
            .is_ok()
        );
    }
} // incompatible_crash_repetition_policy_refuses_lease_fenced_write_ops_only

/// Covers: IC-05, PR-03, PR-09, PR-10, PR-11, PR-12, BRANCH-ACCEPT-FINALITY-AND-CRASH-REPETITION-REFUSED, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: irreversible operations whose declaration can raise a post-effect refusal reject Resumable finality, while read-only operations and declarations with refusal_can_follow_own_effect == false admit Resumable.
/// Arrange: canonical declaration (refusal_can_follow_own_effect == true) and a declaration with refusal_can_follow_own_effect == false, paired with Resumable plans across all five operations.
/// Act: invoke admit_resolution_stage_composition across both declarations and all operations.
/// Assert: canonical declaration refuses Resumable on ResolvePackage, EnqueueGrantRequestBatch, and PrefetchSetMatch with CompensableFinalityRequiredAfterEffect, admits Resumable on read-only operations, and non-post-effect-refusal declaration admits Resumable on all three irreversible operations.
#[test]
fn compensable_finality_required_after_effect_and_resumable_exceptions() {
    // Arrange
    let post_effect_refusal_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let no_post_effect_refusal_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        },
    );

    // Act
    for operation_kind in [
        ResolutionStageOperationKind::ResolvePackage,
        ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        ResolutionStageOperationKind::PrefetchSetMatch,
    ] {
        let plan = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(operation_kind),
                finality_mode: Some(ResolutionStageFinalityMode::Resumable),
                ..Default::default()
            },
        );
        let refused = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &post_effect_refusal_decl,
            &plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));
        let admitted =
            admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                &no_post_effect_refusal_decl,
                &plan,
                ResolutionStageAcceptanceParamsOverrides::default(),
            ));

        // Assert
        assert_eq!(
            refused,
            Err(
                ResolutionStageCompositionRefusal::CompensableFinalityRequiredAfterEffect {
                    member_id: ResolutionStageIdentifier::HedgedResolution,
                    operation_kind,
                    actual_finality_mode: ResolutionStageFinalityMode::Resumable,
                }
            )
        );
        assert!(admitted.is_ok());
    }

    for read_only_op in [
        ResolutionStageOperationKind::SynthesizeOutagePackument,
        ResolutionStageOperationKind::EvaluateIndependenceHealth,
    ] {
        let plan = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(read_only_op),
                finality_mode: Some(ResolutionStageFinalityMode::Resumable),
                ..Default::default()
            },
        );
        assert!(
            admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                &post_effect_refusal_decl,
                &plan,
                ResolutionStageAcceptanceParamsOverrides::default(),
            ))
            .is_ok()
        );
    }
} // compensable_finality_required_after_effect_and_resumable_exceptions

/// Covers: IC-05, PR-10, PR-11, LC-12, SI-20, BRANCH-ACCEPT-CONSENT-REQUIRED-FOR-OPERATION, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: SI-20 consent gates refuse EnqueueGrantRequestBatch when automatic_grant_requests_consented is false and PrefetchSetMatch when ciphertext_prefetch_consented is false, while admitting non-gated operations with both disabled.
/// Arrange: canonical declaration paired with plans disabling grant-request consent, prefetch consent, or both across operations.
/// Act: invoke admit_resolution_stage_composition on each plan.
/// Assert: unconsented EnqueueGrantRequestBatch and PrefetchSetMatch return Err(ConsentRequiredForOperation); non-gated operations return Ok.
#[test]
fn si20_consent_gates_refuse_unconsented_grant_batch_and_prefetch() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let no_grant_consent =
        build_resolution_consent_state(ResolutionConsentStateConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            automatic_grant_requests_consented: Some(false),
            ciphertext_prefetch_consented: Some(true),
            first_run_doubling_disclosed: Some(true),
        });
    let no_prefetch_consent =
        build_resolution_consent_state(ResolutionConsentStateConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            automatic_grant_requests_consented: Some(true),
            ciphertext_prefetch_consented: Some(false),
            first_run_doubling_disclosed: Some(true),
        });
    let zero_consent =
        build_resolution_consent_state(ResolutionConsentStateConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            automatic_grant_requests_consented: Some(false),
            ciphertext_prefetch_consented: Some(false),
            first_run_doubling_disclosed: Some(false),
        });
    let grant_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            consent_state: Some(no_grant_consent),
            ..Default::default()
        },
    );
    let prefetch_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            consent_state: Some(no_prefetch_consent),
            ..Default::default()
        },
    );
    let resolve_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            consent_state: Some(zero_consent),
            ..Default::default()
        },
    );

    // Act
    let grant_refused =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &grant_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));
    let prefetch_refused =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &prefetch_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));
    let resolve_admitted =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &resolve_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        grant_refused,
        Err(
            ResolutionStageCompositionRefusal::ConsentRequiredForOperation {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            }
        )
    );
    assert_eq!(
        prefetch_refused,
        Err(
            ResolutionStageCompositionRefusal::ConsentRequiredForOperation {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
            }
        )
    );
    assert!(resolve_admitted.is_ok());
} // si20_consent_gates_refuse_unconsented_grant_batch_and_prefetch

/// Covers: IC-05, BRANCH-ACCEPT-UNDECLARED-EMITTED-OUTPUT-FORM
/// Contract: admit_resolution_stage_composition fails closed when declaration.emitted_output_forms omits the deterministically computed ResolutionStageOutputForm.
/// Arrange: member declaration emitting only ResolvedPackageCacheOnly paired with a DefaultHedged ResolvePackage plan.
/// Act: invoke admit_resolution_stage_composition.
/// Assert: returns Err(UndeclaredEmittedOutputForm) carrying member_id and the exact computed ResolvedPackageHedged output form.
#[test]
fn undeclared_emitted_output_form_is_refused() {
    // Arrange
    let cache_output = ResolutionStageOutputForm::ResolvedPackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    };
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_forms: Some(BTreeSet::from([cache_output])),
            ..Default::default()
        },
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    );

    // Act
    let result = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
        &declaration,
        &plan,
        ResolutionStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        result,
        Err(
            ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                output_form: ResolutionStageOutputForm::ResolvedPackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    non_blocking_upstream_serve: true,
                },
            }
        )
    );
} // undeclared_emitted_output_form_is_refused

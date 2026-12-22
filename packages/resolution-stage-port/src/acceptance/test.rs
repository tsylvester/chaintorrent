//! Unit tests proving member capability, input-slot alignment, and mock surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageIdentifier,
    ResolutionStageInputForm, ResolutionStageInputSlot,
    ResolutionStageMemberDeclarationConstructorParamsOverrides, ResolutionStageOperationKind,
    ResolutionStageOutputForm, ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_stage_member_declaration, build_resolution_stage_plan_parameters,
};

use super::admit_resolution_stage_composition;
use super::interface::{AdmitResolutionStageCompositionFn, ResolutionStageCompositionRefusal};
use super::mock::{
    ResolutionStageAcceptanceParamsOverrides, build_resolution_stage_acceptance_params,
    mock_admit_resolution_stage_composition,
};

/// Covers: IC-05, SI-20, BRANCH-ACCEPT-UNSUPPORTED-OPERATING-MODE
/// Contract: admit_resolution_stage_composition refuses composition when the member declaration omits the planned operating mode.
/// Arrange: a DefaultHedged-only member declaration paired with a CacheOnly plan and a CacheOnly-only declaration paired with a DefaultHedged plan.
/// Act: invoke admit_resolution_stage_composition on both mismatched pairs.
/// Assert: both calls return Err(UnsupportedOperatingMode) naming the member_id and planned operating_mode.
#[test]
fn unsupported_operating_mode_refuses_both_modes() {
    // Arrange
    let hedged_only_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            supported_operating_modes: Some(BTreeSet::from([
                ResolutionOperatingMode::DefaultHedged,
            ])),
            ..Default::default()
        },
    );
    let cache_only_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            ..Default::default()
        },
    );
    let cache_only_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            supported_operating_modes: Some(BTreeSet::from([ResolutionOperatingMode::CacheOnly])),
            ..Default::default()
        },
    );
    let hedged_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    );

    // Act
    let cache_refused =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &hedged_only_decl,
            &cache_only_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));
    let hedged_refused =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &cache_only_decl,
            &hedged_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        cache_refused,
        Err(
            ResolutionStageCompositionRefusal::UnsupportedOperatingMode {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operating_mode: ResolutionOperatingMode::CacheOnly,
            }
        )
    );
    assert_eq!(
        hedged_refused,
        Err(
            ResolutionStageCompositionRefusal::UnsupportedOperatingMode {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            }
        )
    );
} // unsupported_operating_mode_refuses_both_modes

/// Covers: IC-05, PR-03, PR-10, BRANCH-ACCEPT-UNSUPPORTED-OPERATION-KIND
/// Contract: admit_resolution_stage_composition refuses composition when the member declaration omits the planned operation kind.
/// Arrange: a member declaration supporting only ResolvePackage paired with an EnqueueGrantRequestBatch plan.
/// Act: invoke admit_resolution_stage_composition.
/// Assert: returns Err(UnsupportedOperationKind) naming member_id and EnqueueGrantRequestBatch.
#[test]
fn unsupported_operation_kind_is_refused() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                ResolutionStageOperationKind::ResolvePackage,
            ])),
            ..Default::default()
        },
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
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
        Err(
            ResolutionStageCompositionRefusal::UnsupportedOperationKind {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            }
        )
    );
} // unsupported_operation_kind_is_refused

/// Covers: IC-05, BRANCH-ACCEPT-INPUT-FORM-OPERATION-MISMATCH
/// Contract: admit_resolution_stage_composition refuses an input form descriptor whose operation_kind disagrees with plan_parameters.operation_kind.
/// Arrange: canonical member declaration, ResolvePackage plan, and a SynthesizeOutagePackument input form descriptor.
/// Act: invoke admit_resolution_stage_composition.
/// Assert: returns Err(InputFormOperationMismatch) with ResolvePackage expected, SynthesizeOutagePackument actual, and OutageAliasQuery slot.
#[test]
fn input_form_operation_mismatch_is_refused() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            ..Default::default()
        },
    );
    let wrong_form = ResolutionStageInputForm::SynthesizeOutagePackument {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };

    // Act
    let result = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
        &declaration,
        &plan,
        ResolutionStageAcceptanceParamsOverrides {
            input_form: Some(wrong_form),
        },
    ));

    // Assert
    assert_eq!(
        result,
        Err(
            ResolutionStageCompositionRefusal::InputFormOperationMismatch {
                expected_operation: ResolutionStageOperationKind::ResolvePackage,
                actual_operation: ResolutionStageOperationKind::SynthesizeOutagePackument,
                input_slot: ResolutionStageInputSlot::OutageAliasQuery,
            }
        )
    );
} // input_form_operation_mismatch_is_refused

/// Covers: IC-05, SI-20, BRANCH-ACCEPT-INPUT-FORM-OPERATING-MODE-MISMATCH
/// Contract: admit_resolution_stage_composition refuses ResolvePackageHedged in CacheOnly, ResolvePackageCacheOnly in DefaultHedged, and EvaluateIndependenceHealth with mismatched operating_mode.
/// Arrange: canonical declaration, DefaultHedged and CacheOnly plans for ResolvePackage and EvaluateIndependenceHealth, and mode-inverted input forms.
/// Act: invoke admit_resolution_stage_composition on all three mode-mismatch cases.
/// Assert: each call returns Err(InputFormOperatingModeMismatch) naming expected_mode, required_mode, and input_slot.
#[test]
fn input_form_operating_mode_mismatch_refuses_package_and_health_slots() {
    // Arrange
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let cache_resolve_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            ..Default::default()
        },
    );
    let hedged_resolve_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    );
    let cache_health_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
            ..Default::default()
        },
    );

    // Act
    let hedged_in_cache =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &cache_resolve_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageHedged {
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                }),
            },
        ));
    let cache_in_hedged =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &hedged_resolve_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::ResolvePackageCacheOnly {
                    plaintext_root_form: MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    },
                }),
            },
        ));
    let health_mode_mismatch =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &declaration,
            &cache_health_plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(ResolutionStageInputForm::EvaluateIndependenceHealth {
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                    tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    secret_custody_class: SecretCustodyClass::MemoryOnly,
                }),
            },
        ));

    // Assert
    assert_eq!(
        hedged_in_cache,
        Err(
            ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch {
                expected_mode: ResolutionOperatingMode::CacheOnly,
                required_mode: ResolutionOperatingMode::DefaultHedged,
                input_slot: ResolutionStageInputSlot::PackageRequest,
            }
        )
    );
    assert_eq!(
        cache_in_hedged,
        Err(
            ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch {
                expected_mode: ResolutionOperatingMode::DefaultHedged,
                required_mode: ResolutionOperatingMode::CacheOnly,
                input_slot: ResolutionStageInputSlot::PackageRequest,
            }
        )
    );
    assert_eq!(
        health_mode_mismatch,
        Err(
            ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch {
                expected_mode: ResolutionOperatingMode::CacheOnly,
                required_mode: ResolutionOperatingMode::DefaultHedged,
                input_slot: ResolutionStageInputSlot::HealthProbeQuery,
            }
        )
    );
} // input_form_operating_mode_mismatch_refuses_package_and_health_slots

/// Covers: IC-05, BRANCH-ACCEPT-UNACCEPTED-INPUT-FORM
/// Contract: admit_resolution_stage_composition fails closed when declaration.accepted_input_forms omits the candidate input_form.
/// Arrange: member declaration accepting only ResolvePackageCacheOnly paired with a DefaultHedged ResolvePackage plan and ResolvePackageHedged input form.
/// Act: invoke admit_resolution_stage_composition.
/// Assert: returns Err(UnacceptedInputForm) carrying member_id, PackageRequest, and the exact candidate input_form.
#[test]
fn unaccepted_input_form_is_refused() {
    // Arrange
    let accepted_only_cache = ResolutionStageInputForm::ResolvePackageCacheOnly {
        plaintext_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    };
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(BTreeSet::from([accepted_only_cache])),
            ..Default::default()
        },
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    );
    let candidate = ResolutionStageInputForm::ResolvePackageHedged {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };

    // Act
    let result = admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
        &declaration,
        &plan,
        ResolutionStageAcceptanceParamsOverrides {
            input_form: Some(candidate),
        },
    ));

    // Assert
    assert_eq!(
        result,
        Err(ResolutionStageCompositionRefusal::UnacceptedInputForm {
            member_id: ResolutionStageIdentifier::HedgedResolution,
            input_slot: ResolutionStageInputSlot::PackageRequest,
            input_form: candidate,
        })
    );
} // unaccepted_input_form_is_refused

/// Covers: IC-05, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: admit_resolution_stage_composition and mock_admit_resolution_stage_composition satisfy AdmitResolutionStageCompositionFn and the mock projects all six ResolutionStageInputForm variants into matching output forms.
/// Arrange: canonical declaration, default hedged plan, AdmitResolutionStageCompositionFn function pointers for production and mock, and all six input form variants.
/// Act: invoke mock_admit_resolution_stage_composition across all six input forms and real_fn on default params.
/// Assert: both coerce to AdmitResolutionStageCompositionFn and return the exact expected ResolutionStageOutputForm variants.
#[test]
fn function_pointer_alias_and_mock_cover_all_input_forms() {
    // Arrange
    let real_fn: AdmitResolutionStageCompositionFn = admit_resolution_stage_composition;
    let mock_fn: AdmitResolutionStageCompositionFn = mock_admit_resolution_stage_composition;
    let declaration = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    );
    let inputs = [
        (
            ResolutionStageInputForm::ResolvePackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
        (
            ResolutionStageInputForm::ResolvePackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            ResolutionStageOutputForm::ResolvedPackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                non_blocking_upstream_serve: true,
            },
        ),
        (
            ResolutionStageInputForm::SynthesizeOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            ResolutionStageOutputForm::SynthesizedOutagePackument {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                dist_tags_best_effort: true,
            },
        ),
        (
            ResolutionStageInputForm::EnqueueGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
            },
            ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
                open_request_authorizes_nothing: true,
            },
        ),
        (
            ResolutionStageInputForm::PrefetchSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            },
            ResolutionStageOutputForm::PrefetchedSetMatch {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                credential_form: CredentialForm::C12MpCat5Asset,
                finality_mode: ResolutionStageFinalityMode::Resumable,
            },
        ),
        (
            ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                secret_custody_class: SecretCustodyClass::MemoryOnly,
            },
            ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                active_probe_verified: true,
            },
        ),
    ];

    // Act
    let real_outcome = real_fn(build_resolution_stage_acceptance_params(
        &declaration,
        &plan,
        ResolutionStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(real_outcome, Ok(inputs[1].1));
    for (input_form, expected_output) in inputs {
        let mock_outcome = mock_fn(build_resolution_stage_acceptance_params(
            &declaration,
            &plan,
            ResolutionStageAcceptanceParamsOverrides {
                input_form: Some(input_form),
            },
        ));
        assert_eq!(mock_outcome, Ok(expected_output));
    }
} // function_pointer_alias_and_mock_cover_all_input_forms

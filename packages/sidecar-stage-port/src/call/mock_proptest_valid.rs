//! Multi-sample deterministic seeded `proptest` valid call-parameter and relational valid-case strategies for [`super`].

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use proptest::sample::select;
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, ExtentWireWidth,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::acceptance::{
    SidecarGeometryPlanPolicy, SidecarParameterSetLivenessPolicy, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParams, SidecarStageAcceptancePayload, accept_sidecar_stage_forms,
};
use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarBuildPlanParams, SidecarBuildSourceMode,
    SidecarCapsuleDerivationMode, SidecarLocatorSetKind, SidecarReleaseAdmissionPolicy,
    SidecarStageMemberDeclaration, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarUnwrapPlanParams, SidecarUnwrapSourceKind, SidecarValidatePlanParams,
    SidecarValidationTargetScope, SidecarWrapPlanParams, build_sidecar_stage_member_declaration,
};

use super::interface::SidecarStageCallParams;
use super::interface_contract::{SidecarStageCallCaseStrategy, SidecarStageCallParamsStrategy};
use super::mock_fixtures_bundle::synthesized_input_form_for_plan;
use super::mock_fixtures_ops::build_aligned_call_case_for_params;

fn plan_is_accepted_by_declaration(
    declaration: &SidecarStageMemberDeclaration,
    plan_params: SidecarStagePlanParams,
) -> bool {
    if !declaration
        .accepted_operations()
        .contains(&plan_params.operation_kind())
    {
        return false;
    }
    let Some(input_form) = synthesized_input_form_for_plan(plan_params) else {
        return false;
    };
    accept_sidecar_stage_forms(
        &SidecarStageAcceptanceDeps,
        SidecarStageAcceptanceParams {
            stage_plan_params: plan_params,
            liveness_policy: SidecarParameterSetLivenessPolicy::SingleTargetActiveSet,
            geometry_policy: SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly,
        },
        SidecarStageAcceptancePayload {
            declaration,
            input_form,
        },
    )
    .is_ok()
}

pub(super) fn admitted_plan_params_for_declaration(
    declaration: &SidecarStageMemberDeclaration,
) -> Vec<SidecarStagePlanParams> {
    let mut plans = Vec::new();
    let postures: Vec<DeploymentAuthorityPosture> = declaration
        .accepted_authority_postures()
        .iter()
        .copied()
        .collect();
    let layouts: Vec<CounterLayout> = declaration
        .accepted_counter_layouts()
        .iter()
        .copied()
        .collect();
    let schemes: Vec<CommitmentSchemeId> = declaration
        .accepted_commitment_schemes()
        .iter()
        .copied()
        .collect();
    let disclosures: Vec<PlaintextRootDisclosureMode> = declaration
        .accepted_plaintext_disclosure_modes()
        .iter()
        .copied()
        .collect();
    let merkle_codecs: Vec<MerkleCodecKind> = declaration
        .accepted_merkle_codecs()
        .iter()
        .copied()
        .collect();
    let geom_encodings: Vec<PieceGeometryWireEncoding> = declaration
        .accepted_geometry_wire_encodings()
        .iter()
        .copied()
        .collect();
    let extent_widths: Vec<ExtentWireWidth> = declaration
        .accepted_extent_wire_widths()
        .iter()
        .copied()
        .collect();

    for entry_form in SidecarEntryFormDescriptor::ALL {
        let cf = entry_form.credential_form();
        let ws = entry_form.wrap_suite();
        if !declaration.accepted_credential_forms().contains(&cf)
            || !declaration.accepted_wrap_suites().contains(&ws)
        {
            continue;
        }
        for &posture in &postures {
            for &layout in &layouts {
                for &scheme in &schemes {
                    for &disclosure in &disclosures {
                        if declaration
                            .accepted_operations()
                            .contains(&SidecarStageOperationKind::WrapPieceGroupKey)
                        {
                            for enc_c in KeyCustodyLifecycleMode::ALL {
                                for pgk_c in KeyCustodyLifecycleMode::ALL {
                                    let candidate = SidecarStagePlanParams::WrapPieceGroupKey(
                                        SidecarWrapPlanParams {
                                            authority_posture: posture,
                                            credential_form: cf,
                                            wrap_suite: ws,
                                            counter_layout: layout,
                                            deployment_commitment_scheme: scheme,
                                            plaintext_disclosure_mode: disclosure,
                                            encapsulated_key_custody: enc_c,
                                            piece_group_key_custody: pgk_c,
                                        },
                                    );
                                    if candidate.validate().is_ok()
                                        && plan_is_accepted_by_declaration(declaration, candidate)
                                    {
                                        plans.push(candidate);
                                    }
                                }
                            }
                        }

                        if declaration
                            .accepted_operations()
                            .contains(&SidecarStageOperationKind::UnwrapPieceGroupKey)
                        {
                            for src_k in SidecarUnwrapSourceKind::ALL {
                                for out_c in KeyCustodyLifecycleMode::ALL {
                                    let candidate = SidecarStagePlanParams::UnwrapPieceGroupKey(
                                        SidecarUnwrapPlanParams {
                                            authority_posture: posture,
                                            credential_form: cf,
                                            wrap_suite: ws,
                                            counter_layout: layout,
                                            deployment_commitment_scheme: scheme,
                                            plaintext_disclosure_mode: disclosure,
                                            encapsulated_key_custody: out_c,
                                            unwrap_source_kind: src_k,
                                            emitted_piece_group_key_custody: out_c,
                                        },
                                    );
                                    if candidate.validate().is_ok()
                                        && plan_is_accepted_by_declaration(declaration, candidate)
                                    {
                                        plans.push(candidate);
                                    }
                                }
                            }
                        }

                        if declaration
                            .accepted_operations()
                            .contains(&SidecarStageOperationKind::BuildHeaderSidecar)
                        {
                            let Some(&geom_enc) = geom_encodings.first() else {
                                continue;
                            };
                            let Some(&ext_w) = extent_widths.first() else {
                                continue;
                            };
                            let Some(&mc) = merkle_codecs.first() else {
                                continue;
                            };
                            let cap_mode = match posture {
                                DeploymentAuthorityPosture::FirstFinderEscrow => {
                                    SidecarCapsuleDerivationMode::KemEncapsulation
                                }
                                DeploymentAuthorityPosture::ExplicitPublisher => {
                                    SidecarCapsuleDerivationMode::PublisherCapsuleCoins
                                }
                            };
                            for src_mode in SidecarBuildSourceMode::ALL {
                                for pgk_c in KeyCustodyLifecycleMode::ALL {
                                    let candidate = SidecarStagePlanParams::BuildHeaderSidecar(
                                        SidecarBuildPlanParams {
                                            authority_posture: posture,
                                            credential_form: cf,
                                            wrap_suite: ws,
                                            counter_layout: layout,
                                            geometry_wire_encoding: geom_enc,
                                            extent_wire_width: ext_w,
                                            deployment_commitment_scheme: scheme,
                                            merkle_codec_kind: mc,
                                            plaintext_disclosure_mode: disclosure,
                                            build_source_mode: src_mode,
                                            piece_group_key_custody: pgk_c,
                                            capsule_derivation_mode: cap_mode,
                                        },
                                    );
                                    if candidate.validate().is_ok()
                                        && plan_is_accepted_by_declaration(declaration, candidate)
                                    {
                                        plans.push(candidate);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if declaration
        .accepted_operations()
        .contains(&SidecarStageOperationKind::ValidateManifestAndSidecar)
    {
        let Some(&geom_enc) = geom_encodings.first() else {
            return plans;
        };
        let Some(&ext_w) = extent_widths.first() else {
            return plans;
        };
        let Some(&mc) = merkle_codecs.first() else {
            return plans;
        };
        let mut policies = vec![SidecarReleaseAdmissionPolicy::StandaloneStatement];
        for rf in declaration.accepted_release_set_forms() {
            policies.push(SidecarReleaseAdmissionPolicy::EnforceReleaseSet(*rf));
        }
        let hc_forms: Vec<DeploymentHashCardFormDescriptor> = declaration
            .accepted_hash_card_forms()
            .iter()
            .copied()
            .collect();
        for entry_form in SidecarEntryFormDescriptor::ALL {
            let cf = entry_form.credential_form();
            let ws = entry_form.wrap_suite();
            if !declaration.accepted_credential_forms().contains(&cf)
                || !declaration.accepted_wrap_suites().contains(&ws)
            {
                continue;
            }
            for &hc in &hc_forms {
                for &layout in &layouts {
                    for &scheme in &schemes {
                        for &disclosure in &disclosures {
                            for &policy in &policies {
                                for loc_kind in SidecarLocatorSetKind::ALL {
                                    for scope in SidecarValidationTargetScope::ALL {
                                        let candidate =
                                            SidecarStagePlanParams::ValidateManifestAndSidecar(
                                                SidecarValidatePlanParams {
                                                    hash_card_form: hc,
                                                    release_admission_policy: policy,
                                                    credential_form: cf,
                                                    wrap_suite: ws,
                                                    counter_layout: layout,
                                                    geometry_wire_encoding: geom_enc,
                                                    extent_wire_width: ext_w,
                                                    deployment_commitment_scheme: scheme,
                                                    merkle_codec_kind: mc,
                                                    swarm_codec_kind: SwarmCodecKind::EvmAbi,
                                                    plaintext_disclosure_mode: disclosure,
                                                    locator_set_kind: loc_kind,
                                                    target_scope: scope,
                                                },
                                            );
                                        if candidate.validate().is_ok()
                                            && plan_is_accepted_by_declaration(
                                                declaration,
                                                candidate,
                                            )
                                        {
                                            plans.push(candidate);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    plans
}

pub(super) fn admitted_plan_params_for_operation(
    declaration: &SidecarStageMemberDeclaration,
    operation: SidecarStageOperationKind,
) -> Vec<SidecarStagePlanParams> {
    admitted_plan_params_for_declaration(declaration)
        .into_iter()
        .filter(|plan| plan.operation_kind() == operation)
        .collect()
}

/// Multi-sample deterministic seeded `proptest` strategy emitting accepted [`SidecarStageCallParams`] for `declaration`.
pub fn arb_sidecar_stage_call_params_for_declaration(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarStageCallParamsStrategy {
    let identifier = declaration.identifier();
    let admitted = admitted_plan_params_for_declaration(declaration);
    if admitted.is_empty() {
        return Just(SidecarStageCallParams {
            identifier,
            plan_params: SidecarStagePlanParams::WrapPieceGroupKey(
                crate::declaration::build_sidecar_wrap_plan_params(Default::default()),
            ),
        })
        .boxed();
    }
    select(admitted)
        .prop_map(move |plan_params| SidecarStageCallParams {
            identifier,
            plan_params,
        })
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` strategy emitting accepted [`SidecarStageCallParams`] across the default member declaration.
pub fn arb_sidecar_stage_call_params() -> SidecarStageCallParamsStrategy {
    let declaration = build_sidecar_stage_member_declaration(Default::default());
    arb_sidecar_stage_call_params_for_declaration(&declaration)
}

/// Multi-sample deterministic seeded `proptest` strategy emitting valid relational [`super::SidecarStageCallCase`] tuples aligned to `params`.
pub fn arb_valid_sidecar_stage_call_case_for_params(
    params: SidecarStageCallParams,
) -> SidecarStageCallCaseStrategy {
    let geom_choice = prop_oneof![
        Just((CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 1_u64)),
        Just((PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 1_u64)),
        Just((PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 2_u64)),
        Just((CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0_u64)),
    ];
    (geom_choice, 0x20_u8..=0xDF_u8)
        .prop_map(move |((group_bytes, raw_groups), seed)| {
            let group_count = match params.plan_params {
                SidecarStagePlanParams::ValidateManifestAndSidecar(vp)
                    if vp.target_scope
                        == SidecarValidationTargetScope::SingleGroupVerifiedSlice =>
                {
                    raw_groups.max(1)
                }
                SidecarStagePlanParams::WrapPieceGroupKey(_)
                | SidecarStagePlanParams::UnwrapPieceGroupKey(_)
                | SidecarStagePlanParams::BuildHeaderSidecar(_)
                | SidecarStagePlanParams::ValidateManifestAndSidecar(_) => raw_groups,
            };
            build_aligned_call_case_for_params(params, group_bytes, group_count, seed)
        })
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` strategy emitting valid relational [`super::SidecarStageCallCase`] tuples accepted by `declaration`.
pub fn arb_valid_sidecar_stage_call_case_for_declaration(
    declaration: &SidecarStageMemberDeclaration,
) -> SidecarStageCallCaseStrategy {
    arb_sidecar_stage_call_params_for_declaration(declaration)
        .prop_flat_map(arb_valid_sidecar_stage_call_case_for_params)
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` strategy emitting valid relational [`super::SidecarStageCallCase`] tuples across the default member declaration.
pub fn arb_valid_sidecar_stage_call_case() -> SidecarStageCallCaseStrategy {
    let declaration = build_sidecar_stage_member_declaration(Default::default());
    arb_valid_sidecar_stage_call_case_for_declaration(&declaration)
}

pub(super) fn arb_valid_case_for_declaration_and_operation(
    declaration: &SidecarStageMemberDeclaration,
    operation: SidecarStageOperationKind,
) -> Option<SidecarStageCallCaseStrategy> {
    let identifier = declaration.identifier();
    let plans = admitted_plan_params_for_operation(declaration, operation);
    if plans.is_empty() {
        return None;
    }
    Some(
        select(plans)
            .prop_map(move |plan_params| SidecarStageCallParams {
                identifier,
                plan_params,
            })
            .prop_flat_map(arb_valid_sidecar_stage_call_case_for_params)
            .boxed(),
    )
}
